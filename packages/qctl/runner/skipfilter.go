package runner

import (
	"regexp"
	"strings"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

// SplitCanonicalName splits a legacy canonical_name ("Describe > Nested > title")
// into describe hierarchy and test title. Prefer structured ManifestItem.DescribeHierarchy
// and ManifestItem.TestTitle whenever available.
func SplitCanonicalName(canonicalName string) ([]string, string) {
	trimmed := strings.TrimSpace(canonicalName)
	if trimmed == "" {
		return nil, ""
	}
	parts := strings.Split(trimmed, " > ")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return nil, ""
	}
	if len(clean) == 1 {
		return nil, clean[0]
	}
	return clean[:len(clean)-1], clean[len(clean)-1]
}

// resolveItemIdentity returns structured (describe_hierarchy, test_title) from a ManifestItem,
// falling back to SplitCanonicalName only for legacy payloads missing test_title.
func resolveItemIdentity(item ManifestItem) ([]string, string) {
	if title := strings.TrimSpace(item.TestTitle); title != "" {
		desc := make([]string, 0, len(item.DescribeHierarchy))
		for _, d := range item.DescribeHierarchy {
			if s := strings.TrimSpace(d); s != "" {
				desc = append(desc, s)
			}
		}
		if len(desc) == 0 {
			return nil, title
		}
		return desc, title
	}
	return SplitCanonicalName(item.CanonicalName)
}

// PlanPlaywrightDiscoverySkip computes discovery-time --grep-invert exclusions for
// Playwright test commands so skip-mode specs are excluded before execution and do
// not clutter native Playwright reports with skipped rows.
func PlanPlaywrightDiscoverySkip(cmd []string, suite string, items []ManifestItem) SkipPlan {
	outCmd := append([]string(nil), cmd...)
	plan := SkipPlan{Command: outCmd}

	normSuite := strings.TrimSpace(suite)
	if normSuite == "" {
		normSuite = DefaultSuite
	}

	// Collect all matching skip-mode items for this suite first.
	var suiteSkipItems []ManifestItem
	for _, item := range items {
		if strings.TrimSpace(item.EnforcementMode) != "skip" {
			continue
		}
		itemSuite := strings.TrimSpace(item.Suite)
		if itemSuite == "" {
			itemSuite = DefaultSuite
		}
		if itemSuite != normSuite {
			continue
		}
		suiteSkipItems = append(suiteSkipItems, item)
	}
	if len(suiteSkipItems) == 0 {
		return plan
	}

	// If the command narrows test discovery (explicit file filters, --shard, --grep,
	// --last-failed, --only-changed), defer CLI discovery-time skip synthesis so we never
	// fabricate skipped_by_manifest observations for unselected files/shards.
	if filtered, reason := hasPlaywrightScopeFilter(cmd); filtered {
		plan.DeferredItems = append(plan.DeferredItems, suiteSkipItems...)
		plan.SkippedBecauseFiltered = true
		plan.FilterReason = reason
		return plan
	}

	targetedProjects, projectAmbiguous := extractPlaywrightProjects(cmd)
	var patterns []string

	for _, item := range suiteSkipItems {
		variant := strings.TrimSpace(item.VariantKey)
		if variant != "" && variant != "*" {
			// Single-project skip item: only safe for CLI --grep-invert when the command
			// unambiguously targets that exact single project; otherwise defer so other browsers still run.
			if projectAmbiguous || len(targetedProjects) != 1 || targetedProjects[0] != variant {
				plan.DeferredItems = append(plan.DeferredItems, item)
				continue
			}
		}

		pat := buildPlaywrightSpecPattern(item)
		if pat == "" {
			plan.DeferredItems = append(plan.DeferredItems, item)
			continue
		}
		plan.ExcludedItems = append(plan.ExcludedItems, item)
		patterns = append(patterns, pat)
	}

	if len(patterns) == 0 {
		return plan
	}

	skipExpr := strings.Join(patterns, "|")
	mergedCmd, finalExpr := injectOrMergeGrepInvert(outCmd, skipExpr)
	plan.Command = mergedCmd
	plan.GrepInvertExpr = finalExpr
	return plan
}

// SynthesizeSkippedObservations creates skipped_by_manifest raw observations for
// excluded manifest items that did not appear in the runner's parsed report.
func SynthesizeSkippedObservations(excluded []ManifestItem, observed []report.TestObservation) []report.TestObservation {
	if len(excluded) == 0 {
		return nil
	}

	seen := make(map[string]bool, len(observed))
	seenAnyVariant := make(map[string]bool, len(observed))
	for _, obs := range observed {
		suite := strings.TrimSpace(obs.Suite)
		if suite == "" {
			suite = DefaultSuite
		}
		normFile := fingerprint.NormalizeFilePath(obs.FilePath)
		canon := fingerprint.CanonicalName(obs.DescribeHierarchy, obs.TestTitle)
		variant := strings.TrimSpace(obs.Variant)
		seen[obsDedupKey(suite, normFile, canon, variant)] = true
		seenAnyVariant[obsDedupKey(suite, normFile, canon, "*")] = true
	}

	synthesized := make([]report.TestObservation, 0, len(excluded))
	for _, item := range excluded {
		suite := strings.TrimSpace(item.Suite)
		if suite == "" {
			suite = DefaultSuite
		}
		normFile := fingerprint.NormalizeFilePath(item.FilePath)
		variant := strings.TrimSpace(item.VariantKey)
		desc, title := resolveItemIdentity(item)
		if title == "" {
			continue
		}
		canon := fingerprint.CanonicalName(desc, title)

		if variant == "" || variant == "*" {
			if seenAnyVariant[obsDedupKey(suite, normFile, canon, "*")] {
				continue
			}
		} else if seen[obsDedupKey(suite, normFile, canon, variant)] {
			continue
		}

		synthesized = append(synthesized, report.TestObservation{
			Suite:             suite,
			FilePath:          normFile,
			DescribeHierarchy: desc,
			TestTitle:         title,
			Variant:           variant,
			RawOutcome:        report.OutcomeSkippedByManifest,
		})
	}
	return synthesized
}

func obsDedupKey(suite, filePath, canonicalName, variant string) string {
	return suite + "\x00" + filePath + "\x00" + canonicalName + "\x00" + variant
}

// buildPlaywrightSpecPattern builds an exact Playwright --grep-invert regex for a single spec.
// It strictly matches the exact normalized file_path (never falling back to basename so distinct
// files sharing a basename can never be accidentally excluded) and permits optional Playwright
// @tags after describe blocks and test titles.
func buildPlaywrightSpecPattern(item ManifestItem) string {
	desc, title := resolveItemIdentity(item)
	if title == "" {
		return ""
	}
	normFile := fingerprint.NormalizeFilePath(item.FilePath)
	if normFile == "" {
		return ""
	}

	segments := make([]string, 0, len(desc)+1)
	for _, d := range desc {
		segments = append(segments, regexp.QuoteMeta(d))
	}
	segments = append(segments, regexp.QuoteMeta(title))

	// Playwright inserts describe-level tags after describe titles and test-level tags
	// at the end (e.g. "login.spec.ts Auth @smoke logs in @critical").
	titlePattern := strings.Join(segments, `(?:\s+@\S+)*\s+`)

	// Anchor strictly at start or whitespace (NOT '/') so "a/login.spec.ts" never matches "b/a/login.spec.ts"
	// and "login.spec.ts" never matches "other/login.spec.ts".
	return `(?:^|\s)` + regexp.QuoteMeta(normFile) + `\s+` + titlePattern + `(?:\s+@\S+)*$`
}

// extractPlaywrightProjects parses all --project values, including variadic forms such as
// "--project webkit chromium" and repeated "--project=webkit --project=chromium".
func extractPlaywrightProjects(cmd []string) (projects []string, ambiguous bool) {
	for i := 0; i < len(cmd); i++ {
		arg := cmd[i]
		if arg == "--" {
			break
		}
		switch {
		case arg == "--project":
			consumed := 0
			for j := i + 1; j < len(cmd); j++ {
				next := cmd[j]
				if next == "--" || strings.HasPrefix(next, "-") {
					break
				}
				if p := strings.TrimSpace(next); p != "" {
					projects = append(projects, p)
					consumed++
				}
			}
			if consumed == 0 {
				ambiguous = true
			}
			i += consumed
		case strings.HasPrefix(arg, "--project="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--project="))
			if val == "" {
				ambiguous = true
			} else {
				projects = append(projects, val)
			}
		}
	}
	return projects, ambiguous
}

// playwrightValueFlags enumerates Playwright CLI flags that consume a single following value token.
var playwrightValueFlags = map[string]bool{
	"--config":         true,
	"-c":               true,
	"--grep-invert":    true,
	"--max-failures":   true,
	"-x":               true,
	"--output":         true,
	"--repeat-each":    true,
	"--reporter":       true,
	"--retries":        true,
	"--timeout":        true,
	"--trace":          true,
	"--tsconfig":       true,
	"--workers":        true,
	"-j":               true,
	"--global-timeout": true,
	"--ui-host":        true,
	"--ui-port":        true,
}

// hasPlaywrightScopeFilter reports whether the command narrows discovery via --shard, --grep,
// --last-failed, --only-changed, or positional file/test filters.
func hasPlaywrightScopeFilter(cmd []string) (bool, string) {
	startIdx := 0
	for i, arg := range cmd {
		if arg == "test" {
			startIdx = i + 1
			break
		}
	}
	// If "test" wasn't found in cmd (e.g. a wrapper script), inspect from index 1.
	if startIdx == 0 && len(cmd) > 1 {
		startIdx = 1
	}

	for i := startIdx; i < len(cmd); i++ {
		arg := cmd[i]
		if arg == "--" {
			if i+1 < len(cmd) {
				return true, "positional test filter"
			}
			break
		}
		switch {
		case arg == "--shard" || strings.HasPrefix(arg, "--shard="):
			return true, "--shard"
		case arg == "--grep" || arg == "-g" || strings.HasPrefix(arg, "--grep="):
			return true, "--grep"
		case arg == "--last-failed":
			return true, "--last-failed"
		case arg == "--only-changed" || strings.HasPrefix(arg, "--only-changed="):
			return true, "--only-changed"
		case arg == "--project":
			// First non-flag token is the project name; subsequent non-flag tokens may be
			// variadic project names OR positional file/line filters (e.g. "tests/search.spec.ts").
			if i+1 < len(cmd) && !strings.HasPrefix(cmd[i+1], "-") {
				i++
				for i+1 < len(cmd) && !strings.HasPrefix(cmd[i+1], "-") {
					next := cmd[i+1]
					if strings.ContainsAny(next, `/\.:`) {
						return true, "positional test filter (" + next + ")"
					}
					i++
				}
			}
		case strings.HasPrefix(arg, "--project="):
			continue
		case playwrightValueFlags[arg]:
			if i+1 < len(cmd) {
				i++
			}
		case strings.HasPrefix(arg, "-"):
			continue
		default:
			// Positional test file/directory/title filter (e.g. "tests/search.spec.ts").
			return true, "positional test filter (" + arg + ")"
		}
	}
	return false, ""
}

func injectOrMergeGrepInvert(cmd []string, skipExpr string) ([]string, string) {
	result := make([]string, 0, len(cmd)+2)
	merged := false
	finalExpr := skipExpr

	for i := 0; i < len(cmd); i++ {
		arg := cmd[i]
		if arg == "--grep-invert" && i+1 < len(cmd) {
			existing := cmd[i+1]
			if !merged {
				finalExpr = combineRegex(existing, skipExpr)
				result = append(result, "--grep-invert", finalExpr)
				merged = true
			} else {
				result = append(result, arg, existing)
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "--grep-invert=") {
			existing := strings.TrimPrefix(arg, "--grep-invert=")
			if !merged {
				finalExpr = combineRegex(existing, skipExpr)
				result = append(result, "--grep-invert="+finalExpr)
				merged = true
			} else {
				result = append(result, arg)
			}
			continue
		}
		result = append(result, arg)
	}

	if !merged {
		result = append(result, "--grep-invert", finalExpr)
	}
	return result, finalExpr
}

func combineRegex(existing, addition string) string {
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return addition
	}
	return "(?:" + existing + ")|(?:" + addition + ")"
}
