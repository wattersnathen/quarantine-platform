package runner

import (
	"path"
	"regexp"
	"strings"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

// SplitCanonicalName splits a server canonical_name ("Describe > Nested > title")
// back into its describe hierarchy and test title.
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

	targetedProjects := extractPlaywrightProjects(cmd)
	var patterns []string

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

		variant := strings.TrimSpace(item.VariantKey)
		if variant != "" && variant != "*" {
			// Single-project skip item: only safe for CLI --grep-invert when the command
			// targets that exact single project; otherwise defer so other browsers still run.
			if len(targetedProjects) != 1 || targetedProjects[0] != variant {
				plan.DeferredItems = append(plan.DeferredItems, item)
				continue
			}
		}

		pat := buildPlaywrightSpecPattern(item)
		if pat == "" {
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
		canon := strings.TrimSpace(item.CanonicalName)

		if variant == "" || variant == "*" {
			if seenAnyVariant[obsDedupKey(suite, normFile, canon, "*")] {
				continue
			}
		} else if seen[obsDedupKey(suite, normFile, canon, variant)] {
			continue
		}

		desc, title := SplitCanonicalName(canon)
		if title == "" {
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

func buildPlaywrightSpecPattern(item ManifestItem) string {
	desc, title := SplitCanonicalName(item.CanonicalName)
	if title == "" {
		return ""
	}

	segments := make([]string, 0, len(desc)+1)
	for _, d := range desc {
		segments = append(segments, regexp.QuoteMeta(d))
	}
	segments = append(segments, regexp.QuoteMeta(title))
	titlePattern := strings.Join(segments, `\s+`)

	normFile := fingerprint.NormalizeFilePath(item.FilePath)
	if normFile == "" {
		return `(?:^|\s)` + titlePattern + `(?:\s+@\S+)*$`
	}

	base := path.Base(normFile)
	filePattern := regexp.QuoteMeta(normFile)
	if base != "" && base != normFile && base != "." {
		filePattern = `(?:` + regexp.QuoteMeta(normFile) + `|` + regexp.QuoteMeta(base) + `)`
	}

	// Matches Playwright's titlePath string: "<relative-or-base-file> <describe...> <title> [@tags...]".
	return `(?:^|[\s/])` + filePattern + `\s+` + titlePattern + `(?:\s+@\S+)*$`
}

func extractPlaywrightProjects(cmd []string) []string {
	var projects []string
	for i := 0; i < len(cmd); i++ {
		arg := cmd[i]
		switch {
		case arg == "--project" && i+1 < len(cmd):
			if p := strings.TrimSpace(cmd[i+1]); p != "" {
				projects = append(projects, p)
			}
			i++
		case strings.HasPrefix(arg, "--project="):
			if p := strings.TrimSpace(strings.TrimPrefix(arg, "--project=")); p != "" {
				projects = append(projects, p)
			}
		}
	}
	return projects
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
