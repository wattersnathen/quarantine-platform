package runner

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

// ansiEscapeRe matches ECMA-48 CSI (0x30-0x3F params), OSC, and 2-byte ANSI/VT100 terminal
// escape sequences emitted by Playwright and other test runners in JSON error messages.
var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-9:;<=>?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// stripANSI removes terminal color/cursor escape sequences and normalizes carriage returns.
func stripANSI(s string) string {
	if s == "" {
		return ""
	}
	cleaned := ansiEscapeRe.ReplaceAllString(s, "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	return cleaned
}

// sanitizeMarkdownCodeSpan keeps untrusted runner messages on one line without backticks
// so they cannot break out of inline Markdown code spans in GitHub Check Run summaries.
func sanitizeMarkdownCodeSpan(s string, maxChars int) string {
	cleaned := stripANSI(s)
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	cleaned = strings.ReplaceAll(cleaned, "`", "'")
	cleaned = strings.TrimSpace(cleaned)
	return truncateSnippet(cleaned, maxChars)
}

type classifiedResult struct {
	Item        IngestResultItem
	Observation *report.TestObservation
}

func classifyResults(resp *IngestRunResponse, observations []report.TestObservation) (blocking, masked, drift, skippedByManifest []classifiedResult) {
	if resp == nil {
		return nil, nil, nil, nil
	}
	for i, item := range resp.Results {
		cr := classifiedResult{
			Item:        item,
			Observation: matchObservation(item, i, observations),
		}
		switch item.EffectiveOutcome {
		case EffectiveUnquarFail, EffectiveRegEscFail:
			blocking = append(blocking, cr)
		case EffectiveQuarKnown:
			masked = append(masked, cr)
		case EffectiveQuarDrift:
			drift = append(drift, cr)
		case EffectiveSkippedMan:
			skippedByManifest = append(skippedByManifest, cr)
		}
	}
	return blocking, masked, drift, skippedByManifest
}

func matchObservation(item IngestResultItem, idx int, observations []report.TestObservation) *report.TestObservation {
	if idx >= 0 && idx < len(observations) {
		obs := &observations[idx]
		canon := fingerprint.CanonicalName(obs.DescribeHierarchy, obs.TestTitle)
		if canon == item.CanonicalName && strings.TrimSpace(obs.Variant) == strings.TrimSpace(item.VariantKey) {
			return obs
		}
		// Fallback check when DescribeHierarchy wasn't populated in unit test fixtures.
		if strings.TrimSpace(obs.TestTitle) != "" && strings.HasSuffix(item.CanonicalName, obs.TestTitle) {
			return obs
		}
	}
	for i := range observations {
		obs := &observations[i]
		canon := fingerprint.CanonicalName(obs.DescribeHierarchy, obs.TestTitle)
		if canon == item.CanonicalName && strings.TrimSpace(obs.Variant) == strings.TrimSpace(item.VariantKey) {
			return obs
		}
	}
	return nil
}

// FormatTerminalSummary renders a concise, developer-friendly CLI summary clearly
// separating blocking failures from masked soft_fail flakes, drift warnings, and
// manifest-skipped specs.
func FormatTerminalSummary(resp *IngestRunResponse, observations []report.TestObservation) string {
	if resp == nil {
		return ""
	}
	blocking, masked, drift, skippedMan := classifyResults(resp, observations)

	var b strings.Builder
	verdictLabel := "PASS"
	if resp.CIVerdict != VerdictPass {
		verdictLabel = "FAIL"
	}

	fmt.Fprintf(&b, "\n=== Quarantine Guard Verdict: %s ===\n", verdictLabel)
	fmt.Fprintf(&b, "Run ID: %s | Total: %d | Passed: %d | Blocking: %d | Masked (soft_fail): %d | Drift: %d | Skipped (manifest): %d",
		resp.RunID,
		resp.Summary.Total,
		resp.Summary.Passed,
		resp.Summary.UnquarantinedFailures+resp.Summary.RegressionEscalatedFailures,
		resp.Summary.QuarantinedKnown,
		resp.Summary.QuarantinedDrift,
		resp.Summary.SkippedByManifest,
	)
	if resp.Summary.RunErrors > 0 {
		fmt.Fprintf(&b, " | Run Errors: %d", resp.Summary.RunErrors)
	}
	b.WriteString("\n")

	if len(resp.PolicyOverridesActive.NonDefaultKeys) > 0 {
		rev := resp.PolicyOverridesActive.ConfigRevision
		if rev == "" {
			rev = "custom"
		}
		fmt.Fprintf(&b, "Policy overrides active (%s): %s\n",
			rev, strings.Join(resp.PolicyOverridesActive.NonDefaultKeys, ", "))
	}

	if len(blocking) > 0 {
		fmt.Fprintf(&b, "\nBlocking Failures (%d):\n", len(blocking))
		for _, cr := range blocking {
			fmt.Fprintf(&b, "  [FAIL] %s%s (%s)\n",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
			if msg := firstLineError(cr.Observation); msg != "" {
				fmt.Fprintf(&b, "         %s\n", msg)
			}
		}
	}

	if len(resp.RunErrors) > 0 {
		fmt.Fprintf(&b, "\nRunner Errors (%d):\n", len(resp.RunErrors))
		for _, re := range resp.RunErrors {
			fmt.Fprintf(&b, "  [ERR]  %s\n", truncateSnippet(strings.TrimSpace(stripANSI(re.Message)), 200))
		}
	}

	if len(drift) > 0 {
		fmt.Fprintf(&b, "\nDrift Warnings (%d):\n", len(drift))
		for _, cr := range drift {
			fmt.Fprintf(&b, "  [DRIFT] %s%s (%s) — new unrecognized failure signature\n",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
			if msg := firstLineError(cr.Observation); msg != "" {
				fmt.Fprintf(&b, "          %s\n", msg)
			}
		}
	}

	if len(masked) > 0 {
		fmt.Fprintf(&b, "\nMasked Quarantined Failures (soft_fail) (%d):\n", len(masked))
		for _, cr := range masked {
			fmt.Fprintf(&b, "  [MASKED] %s%s (%s)\n",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
		}
	}

	if len(skippedMan) > 0 {
		mv := ""
		if resp.ManifestVersion != nil && *resp.ManifestVersion != "" {
			mv = fmt.Sprintf(" [manifest %s]", *resp.ManifestVersion)
		}
		fmt.Fprintf(&b, "\nSkipped by Manifest (%d)%s:\n", len(skippedMan), mv)
		for _, cr := range skippedMan {
			fmt.Fprintf(&b, "  [SKIP] %s%s (%s)\n",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
		}
	}

	return b.String()
}

// FormatMarkdownSummary renders GitHub-flavored Markdown for both GitHub Check Runs
// and $GITHUB_STEP_SUMMARY, keeping masked known flakes collapsed inside <details>.
func FormatMarkdownSummary(resp *IngestRunResponse, observations []report.TestObservation, dashboardURL string) (title, summary, text string) {
	if resp == nil {
		return "Quarantine Guard", "", ""
	}
	blocking, masked, drift, skippedMan := classifyResults(resp, observations)
	blockingCount := len(blocking) + len(resp.RunErrors)

	if resp.CIVerdict == VerdictPass {
		title = fmt.Sprintf("Passed — %d passed", resp.Summary.Passed)
		if resp.Summary.QuarantinedKnown > 0 {
			title += fmt.Sprintf(", %d quarantined masked", resp.Summary.QuarantinedKnown)
		}
		if resp.Summary.SkippedByManifest > 0 {
			title += fmt.Sprintf(", %d skipped by manifest", resp.Summary.SkippedByManifest)
		}
	} else {
		title = fmt.Sprintf("Failed — %d blocking", blockingCount)
		if resp.Summary.QuarantinedDrift > 0 && blockingCount == 0 {
			title = fmt.Sprintf("Failed — %d drift failure(s) blocked CI", resp.Summary.QuarantinedDrift)
		}
		if resp.Summary.QuarantinedKnown > 0 {
			title += fmt.Sprintf(", %d quarantined masked", resp.Summary.QuarantinedKnown)
		}
	}

	var sum strings.Builder
	verdictBadge := "**PASS**"
	if resp.CIVerdict != VerdictPass {
		verdictBadge = "**FAIL**"
	}
	fmt.Fprintf(&sum, "### Quarantine Guard: %s\n\n", verdictBadge)
	sum.WriteString("| Passed | Blocking Failures | Masked (`soft_fail`) | Drift Warnings | Skipped by Manifest | Run Errors |\n")
	sum.WriteString("| :---: | :---: | :---: | :---: | :---: | :---: |\n")
	fmt.Fprintf(&sum, "| %d | %d | %d | %d | %d | %d |\n",
		resp.Summary.Passed,
		resp.Summary.UnquarantinedFailures+resp.Summary.RegressionEscalatedFailures,
		resp.Summary.QuarantinedKnown,
		resp.Summary.QuarantinedDrift,
		resp.Summary.SkippedByManifest,
		resp.Summary.RunErrors,
	)

	if len(resp.PolicyOverridesActive.NonDefaultKeys) > 0 {
		rev := resp.PolicyOverridesActive.ConfigRevision
		if rev == "" {
			rev = "custom"
		}
		fmt.Fprintf(&sum, "\n> **Policy overrides active** (`%s`): `%s`\n",
			rev, strings.Join(resp.PolicyOverridesActive.NonDefaultKeys, "`, `"))
	}

	safeBase := sanitizeDashboardBaseURL(dashboardURL)
	if resp.ShadowMode {
		sum.WriteString("\n> **Shadow Mode Active**: CI exit verdict mirrored native test execution while counterfactual noise savings were recorded.\n")
	}
	if resp.PendingApprovalsCount > 0 {
		plural := "proposals"
		if resp.PendingApprovalsCount == 1 {
			plural = "proposal"
		}
		if safeBase != "" {
			fmt.Fprintf(&sum, "\n> **Pending Approvals**: [%d %s awaiting human review](%s/approvals)\n",
				resp.PendingApprovalsCount, plural, safeBase)
		} else {
			fmt.Fprintf(&sum, "\n> **Pending Approvals**: %d %s awaiting human review.\n",
				resp.PendingApprovalsCount, plural)
		}
	}
	if detailsURL := buildDashboardDetailsURL(dashboardURL, resp); detailsURL != "" {
		fmt.Fprintf(&sum, "\n[Open Quarantine Platform](%s) · Run `%s`\n", detailsURL, resp.RunID)
	}

	if len(blocking) > 0 {
		sum.WriteString("\n#### Blocking Failures\n\n")
		for _, cr := range blocking {
			msg := firstLineError(cr.Observation)
			specLink := formatSpecInspectLink(safeBase, cr.Item.TestSpecID)
			if msg != "" {
				fmt.Fprintf(&sum, "- **%s**%s (`%s`)%s: %s\n",
					cr.Item.CanonicalName,
					formatVariantSuffix(cr.Item.VariantKey),
					nonEmptyFilePath(cr.Item, cr.Observation),
					specLink,
					msg,
				)
			} else {
				fmt.Fprintf(&sum, "- **%s**%s (`%s`)%s\n",
					cr.Item.CanonicalName,
					formatVariantSuffix(cr.Item.VariantKey),
					nonEmptyFilePath(cr.Item, cr.Observation),
					specLink,
				)
			}
		}
	}

	if len(resp.RunErrors) > 0 {
		sum.WriteString("\n#### Runner Errors\n\n")
		for _, re := range resp.RunErrors {
			fmt.Fprintf(&sum, "- `%s`\n", sanitizeMarkdownCodeSpan(re.Message, 240))
		}
	}

	var details strings.Builder

	if len(drift) > 0 {
		fmt.Fprintf(&details, "<details open>\n<summary>Drift Warnings (%d) — New Unrecognized Failure Signature</summary>\n\n", len(drift))
		for _, cr := range drift {
			specLink := formatSpecInspectLink(safeBase, cr.Item.TestSpecID)
			fmt.Fprintf(&details, "- **%s**%s (`%s`)%s",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
				specLink,
			)
			if msg := firstLineError(cr.Observation); msg != "" {
				fmt.Fprintf(&details, ": %s", msg)
			}
			details.WriteString("\n")
		}
		details.WriteString("\n</details>\n\n")
	}

	if len(masked) > 0 {
		fmt.Fprintf(&details, "<details>\n<summary>Masked Quarantined Failures (%d)</summary>\n\n", len(masked))
		for _, cr := range masked {
			fmt.Fprintf(&details, "- `%s`%s (`%s`)",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
			if msg := firstLineError(cr.Observation); msg != "" {
				fmt.Fprintf(&details, " — %s", msg)
			}
			details.WriteString("\n")
		}
		details.WriteString("\n</details>\n\n")
	}

	if len(skippedMan) > 0 {
		mv := ""
		if resp.ManifestVersion != nil && *resp.ManifestVersion != "" {
			mv = fmt.Sprintf(" (`%s`)", *resp.ManifestVersion)
		}
		fmt.Fprintf(&details, "<details>\n<summary>Skipped by Quarantine Manifest (%d)%s</summary>\n\n", len(skippedMan), mv)
		for _, cr := range skippedMan {
			fmt.Fprintf(&details, "- `%s`%s (`%s`)\n",
				cr.Item.CanonicalName,
				formatVariantSuffix(cr.Item.VariantKey),
				nonEmptyFilePath(cr.Item, cr.Observation),
			)
		}
		details.WriteString("\n</details>\n")
	}

	return title, strings.TrimSpace(sum.String()), strings.TrimSpace(details.String())
}

func formatVariantSuffix(variant string) string {
	v := strings.TrimSpace(variant)
	if v == "" || v == "*" {
		return ""
	}
	return " [" + v + "]"
}

func nonEmptyFilePath(item IngestResultItem, obs *report.TestObservation) string {
	if strings.TrimSpace(item.FilePath) != "" {
		return item.FilePath
	}
	if obs != nil && strings.TrimSpace(obs.FilePath) != "" {
		return obs.FilePath
	}
	return "unknown"
}

func firstLineError(obs *report.TestObservation) string {
	if obs == nil {
		return ""
	}
	msg := strings.TrimSpace(stripANSI(obs.ErrorMessage))
	if msg == "" {
		return ""
	}
	if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
		msg = strings.TrimSpace(msg[:nl])
	}
	return truncateSnippet(msg, 180)
}

func sanitizeDashboardBaseURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n()?#<>\"'[]\\`") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return trimmed
	}
	if scheme == "http" && isLoopbackHost(strings.ToLower(u.Hostname())) {
		return trimmed
	}
	return ""
}

// buildDashboardDetailsURL resolves a real Web UI route for GitHub Check Run deep links:
//   - Single blocking failure with TestSpecID -> /specs/{id} (direct 1-click quarantine view)
//   - Drift warnings with zero blocking failures -> /drift (Drift Workbench)
//   - Otherwise -> /specs (Specs Explorer)
func buildDashboardDetailsURL(dashboardURL string, resp *IngestRunResponse) string {
	base := sanitizeDashboardBaseURL(dashboardURL)
	if base == "" || resp == nil {
		return ""
	}
	blocking, _, drift, _ := classifyResults(resp, nil)
	if len(blocking) == 1 && blocking[0].Item.TestSpecID != uuid.Nil {
		return base + "/specs/" + blocking[0].Item.TestSpecID.String()
	}
	if len(blocking) == 0 && len(drift) > 0 {
		return base + "/drift"
	}
	return base + "/specs"
}

func formatSpecInspectLink(safeBase string, specID uuid.UUID) string {
	if safeBase == "" || specID == uuid.Nil {
		return ""
	}
	return fmt.Sprintf(" ([inspect](%s/specs/%s))", safeBase, specID.String())
}
