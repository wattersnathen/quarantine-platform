package relevance

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	maxRecordedStackFiles = 50
	maxAnalyzedStackFiles = 2000
	maxRecordedPRFiles    = 50
)

var (
	ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

	// JS/TS frames:
	//   `at Func (/path/to/file.ts:42:18)`
	//   `at async CheckoutPage.submit (/path/to/file.ts:42:18)`
	//   `at new PaymentClient (/path/to/file.ts:42:18)`
	//   `at Proxy.click [as submit] (/path/to/file.ts:42:18)`
	//   `at async /path/to/file.ts:42:18`
	jsFrameWithFuncRe = regexp.MustCompile(`^\s*at\s+[^()]+\((.+?)(?::\d+:\d+|:\d+)?\)\s*$`)
	jsFramePathOnlyRe = regexp.MustCompile(`^\s*at\s+(?:async\s+)?([^\s()]+?)(?::\d+:\d+|:\d+)?\s*$`)
	// Python frames: `File "/app/src/views.py", line 42, in checkout`
	pythonFrameRe = regexp.MustCompile(`File\s+"([^"]+)",\s*line\s+\d+`)
	// Generic file:line frames (Go, Swift, Ruby, Rust, Java, etc.)
	genericFileLineRe = regexp.MustCompile(`([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+):\d+(?::\d+)?`)

	// Common CI workspace root prefixes stripped before matching root-level files (e.g. main.go).
	ciWorkspaceRootRe = regexp.MustCompile(`^/?(?:home/runner/work/[^/]+/[^/]+|github/workspace|workspace/[^/]+|workspaces/[^/]+)/`)
)

// workspaceMarkers are common repository root subdirectories stripped when CI runners
// embed absolute workspace paths (e.g. /home/runner/work/repo/repo/src/pay.ts -> src/pay.ts).
var workspaceMarkers = []string{
	"/tests/",
	"/test/",
	"/e2e/",
	"/spec/",
	"/specs/",
	"/src/",
	"/apps/",
	"/packages/",
	"/pkg/",
	"/internal/",
	"/cmd/",
	"/lib/",
	"/app/",
	"/services/",
}

// frameworkPathMarkers identify third-party / runtime stack frames that are NOT in-repo source files.
// Node built-in modules (`internal/process/`, `internal/modules/`) are matched strictly as
// prefix-scoped runtime frames (not arbitrary substrings) so repository files like
// `src/internal/process/worker.ts` are never filtered out.
var frameworkPathMarkers = []string{
	"node_modules/",
	"playwright-core/",
	"@playwright/",
	"/go/pkg/mod/",
	"/usr/local/go/src/",
	"/usr/lib/python",
	"site-packages/",
	"dist-packages/",
	"<anonymous>",
}

// EvaluateDeterministicOverlap enforces Invariant #17 in pure Go (zero LLM involvement):
// it compares all PR changed/renamed files against the failing spec file (including optional
// runner path_prefixes) and every in-repo stack-trace source file.
//
// If the PR file list is empty, EmptyDiff is true and HasOverlap is false (callers must
// treat empty/unverified diffs fail-closed).
func EvaluateDeterministicOverlap(
	specFilePath string,
	pathPrefixes []string,
	stackTraces []string,
	prFiles []github.PullRequestFile,
) DeterministicOverlapResult {
	res := DeterministicOverlapResult{
		OverlappingSpecFiles:  []string{},
		OverlappingStackFiles: []string{},
		CheckedPRFiles:        []string{},
		CheckedStackFiles:     []string{},
	}

	if len(prFiles) == 0 {
		res.EmptyDiff = true
		return res
	}

	cleanPrefixes := normalizePathPrefixes(pathPrefixes)
	specCandidates := buildSpecCandidates(specFilePath, cleanPrefixes)
	stackFiles, stackTruncated := extractInRepoStackFilesBounded(stackTraces)
	res.StackTruncated = stackTruncated
	if len(stackFiles) <= maxRecordedStackFiles {
		res.CheckedStackFiles = append(res.CheckedStackFiles, stackFiles...)
	} else {
		res.CheckedStackFiles = append(res.CheckedStackFiles, stackFiles[:maxRecordedStackFiles]...)
	}

	// Collect all unique normalized PR changed paths (both Filename and PreviousFilename for renames).
	prPathSet := make(map[string]struct{}, len(prFiles)*2)
	prPaths := make([]string, 0, len(prFiles)*2)
	addPRPath := func(raw string) {
		norm := normalizeRepoPath(raw)
		if norm == "" {
			return
		}
		if _, dup := prPathSet[norm]; dup {
			return
		}
		prPathSet[norm] = struct{}{}
		prPaths = append(prPaths, norm)
	}
	for _, f := range prFiles {
		addPRPath(f.Filename)
		addPRPath(f.PreviousFilename)
	}
	sort.Strings(prPaths)

	if len(prPaths) == 0 {
		res.EmptyDiff = true
		return res
	}

	if len(prPaths) <= maxRecordedPRFiles {
		res.CheckedPRFiles = append(res.CheckedPRFiles, prPaths...)
	} else {
		res.CheckedPRFiles = append(res.CheckedPRFiles, prPaths[:maxRecordedPRFiles]...)
	}

	specOverlapSet := make(map[string]struct{})
	stackOverlapSet := make(map[string]struct{})

	for _, prPath := range prPaths {
		prVariants := buildPRPathVariants(prPath, cleanPrefixes)

		// 1. Direct failing spec file overlap.
		if matchesAnySpecCandidate(prVariants, specCandidates) {
			specOverlapSet[prPath] = struct{}{}
		}

		// 2. Direct in-repo stack-frame file overlap.
		if matchesAnyStackFile(prVariants, stackFiles) {
			stackOverlapSet[prPath] = struct{}{}
		}
	}

	for p := range specOverlapSet {
		res.OverlappingSpecFiles = append(res.OverlappingSpecFiles, p)
	}
	sort.Strings(res.OverlappingSpecFiles)

	for p := range stackOverlapSet {
		res.OverlappingStackFiles = append(res.OverlappingStackFiles, p)
	}
	sort.Strings(res.OverlappingStackFiles)

	res.SpecOverlap = len(res.OverlappingSpecFiles) > 0
	res.StackOverlap = len(res.OverlappingStackFiles) > 0
	res.HasOverlap = res.SpecOverlap || res.StackOverlap
	return res
}

// ExtractInRepoStackFiles extracts normalized, deduplicated in-repo source file paths
// from raw stack traces, excluding third-party framework/runtime frames.
func ExtractInRepoStackFiles(stackTraces []string) []string {
	files, _ := extractInRepoStackFilesBounded(stackTraces)
	return files
}

func extractInRepoStackFilesBounded(stackTraces []string) ([]string, bool) {
	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	truncated := false

	addFrame := func(rawPath string) {
		cleaned := strings.TrimSpace(rawPath)
		cleaned = strings.TrimPrefix(cleaned, "file://")
		cleaned = strings.ReplaceAll(cleaned, "\\", "/")
		if cleaned == "" || isFrameworkOrExternalPath(cleaned) {
			return
		}
		// Strip known CI workspace roots and repo directory markers so both root-level files
		// (e.g. /home/runner/work/repo/repo/main.go -> main.go) and nested files normalize cleanly.
		candidate := stripWorkspacePrefix(cleaned)
		norm := normalizeRepoPath(candidate)
		if norm == "" {
			return
		}
		if _, dup := seen[norm]; dup {
			return
		}
		if len(out) >= maxAnalyzedStackFiles {
			truncated = true
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}

	for _, trace := range stackTraces {
		if strings.TrimSpace(trace) == "" {
			continue
		}
		cleanTrace := ansiEscapeRe.ReplaceAllString(trace, "")
		for _, line := range strings.Split(cleanTrace, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if m := jsFrameWithFuncRe.FindStringSubmatch(trimmed); len(m) == 2 {
				addFrame(m[1])
				continue
			}
			if m := jsFramePathOnlyRe.FindStringSubmatch(trimmed); len(m) == 2 {
				addFrame(m[1])
				continue
			}
			if m := pythonFrameRe.FindStringSubmatch(trimmed); len(m) == 2 {
				addFrame(m[1])
				continue
			}
			for _, m := range genericFileLineRe.FindAllStringSubmatch(trimmed, 8) {
				if len(m) == 2 {
					addFrame(m[1])
				}
			}
		}
	}

	sort.Strings(out)
	return out, truncated
}

func buildSpecCandidates(specFilePath string, prefixes []string) []string {
	norm := normalizeRepoPath(specFilePath)
	if norm == "" {
		return nil
	}
	seen := map[string]struct{}{norm: {}}
	out := []string{norm}

	for _, pref := range prefixes {
		joined := normalizeRepoPath(pref + "/" + norm)
		if joined != "" {
			if _, ok := seen[joined]; !ok {
				seen[joined] = struct{}{}
				out = append(out, joined)
			}
		}
		if strings.HasPrefix(norm, pref+"/") {
			stripped := normalizeRepoPath(strings.TrimPrefix(norm, pref+"/"))
			if stripped != "" {
				if _, ok := seen[stripped]; !ok {
					seen[stripped] = struct{}{}
					out = append(out, stripped)
				}
			}
		}
	}
	return out
}

func buildPRPathVariants(prPath string, prefixes []string) []string {
	out := []string{prPath}
	for _, pref := range prefixes {
		if strings.HasPrefix(prPath, pref+"/") {
			stripped := normalizeRepoPath(strings.TrimPrefix(prPath, pref+"/"))
			if stripped != "" && stripped != prPath {
				out = append(out, stripped)
			}
		}
	}
	return out
}

func matchesAnySpecCandidate(prVariants, specCandidates []string) bool {
	for _, pr := range prVariants {
		for _, spec := range specCandidates {
			if pathsMatchAtBoundary(pr, spec) {
				return true
			}
		}
	}
	return false
}

func matchesAnyStackFile(prVariants, stackFiles []string) bool {
	for _, pr := range prVariants {
		for _, frame := range stackFiles {
			if pathsMatchAtBoundary(pr, frame) {
				return true
			}
		}
	}
	return false
}

// pathsMatchAtBoundary matches two normalized repository/stack paths safely on slash
// boundaries (never matching "ba.ts" against "a.ts"):
//   - Exact match (`a == b`), OR
//   - Multi-segment suffix match (`strings.HasSuffix(a, "/"+b)` or `strings.HasSuffix(b, "/"+a)`)
//     when the shorter path contains a directory separator OR is a test spec/relative path.
//     For single-segment root-level PR files (e.g. `index.ts`), only exact match or a frame
//     whose stripped path equals `index.ts` matches to avoid matching `src/sub/index.ts`.
func pathsMatchAtBoundary(prPath, targetPath string) bool {
	if prPath == "" || targetPath == "" {
		return false
	}
	if prPath == targetPath {
		return true
	}
	// If targetPath is a runner-relative spec/stack path (e.g. `checkout.spec.ts` or
	// `e2e/checkout.spec.ts`) and prPath is a nested repo path (`apps/web/e2e/checkout.spec.ts`),
	// match when prPath ends with "/" + targetPath.
	if strings.HasSuffix(prPath, "/"+targetPath) {
		// Guard against generic bare filenames like "index.ts" matching unrelated subdirs
		// unless targetPath contains a slash OR looks like a spec/test file.
		if strings.Contains(targetPath, "/") || looksLikeTestSpecFile(targetPath) {
			return true
		}
	}
	// If targetPath is an unstripped CI runner absolute path (`home/runner/work/app/app/src/pay.ts`
	// or `/Users/dev/myrepo/main.go`) and prPath is repo-relative (`src/pay.ts` or root-level `main.go`),
	// match when targetPath ends with "/" + prPath:
	// - Multi-segment prPath (`src/pay.ts`): always matches on slash boundary.
	// - Root-level single-segment prPath (`main.go`): conservatively matches unstripped workspace
	//   frames that do not begin with a recognized repo subdirectory marker (preventing a false
	//   non-overlap on modified root-level source files while avoiding `src/sub/index.ts` vs `index.ts`).
	if strings.HasSuffix(targetPath, "/"+prPath) {
		if strings.Contains(prPath, "/") || !hasLeadingRepoSubdir(targetPath) {
			return true
		}
	}
	return false
}

func hasLeadingRepoSubdir(normPath string) bool {
	for _, marker := range workspaceMarkers {
		prefix := strings.TrimPrefix(marker, "/")
		if strings.HasPrefix(normPath, prefix) {
			return true
		}
	}
	return false
}

func looksLikeTestSpecFile(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{".spec.", ".test.", "_test.", "tests.swift", "test.py", "_spec."} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func stripWorkspacePrefix(p string) string {
	// First strip known CI runner workspace roots (e.g. /home/runner/work/org/repo/main.go -> main.go).
	if stripped := ciWorkspaceRootRe.ReplaceAllString(p, ""); stripped != p && stripped != "" {
		return stripped
	}
	for _, marker := range workspaceMarkers {
		if idx := strings.Index(p, marker); idx >= 0 {
			return p[idx+1:]
		}
	}
	return p
}

func isFrameworkOrExternalPath(p string) bool {
	lower := strings.TrimSpace(strings.ToLower(p))
	if strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "node:") ||
		strings.HasPrefix(lower, "internal/process/") ||
		strings.HasPrefix(lower, "internal/modules/") {
		return true
	}
	for _, m := range frameworkPathMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func normalizePathPrefixes(prefixes []string) []string {
	seen := make(map[string]struct{}, len(prefixes))
	out := make([]string, 0, len(prefixes))
	for _, raw := range prefixes {
		norm := normalizeRepoPath(raw)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func normalizeRepoPath(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if s == "" {
		return ""
	}
	// Delegate to canonical path normalizer and clean residual leading slashes/dots.
	norm := fingerprint.NormalizeFilePath(s)
	norm = strings.TrimPrefix(path.Clean(norm), "/")
	if norm == "." || norm == "" || strings.HasPrefix(norm, "../") || norm == ".." {
		return ""
	}
	return norm
}
