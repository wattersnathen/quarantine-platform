package ownership

import (
	"errors"
	"strings"
)

const (
	SourceManual     = "manual"
	SourceCodeowners = "codeowners"
	SourceGitBlame   = "git_blame"

	// GitHub CODEOWNERS hard file limit is 3 MB; never silently truncate rules (which would
	// drop winning last-match rules at the bottom of the file).
	MaxCodeownersBytes = 3 * 1024 * 1024
	maxCodeownersRules = 5000
	maxPatternLength   = 512
	maxTargetPathBytes = 4096
	maxPathSegments    = 64
	maxTotalMatchCells = 1_000_000 // CWE-400 total DP work budget across all rules per Match call
)

// ErrCodeownersTooLarge is returned when a CODEOWNERS file exceeds GitHub's supported size cap
// or rule budget so callers never silently resolve ownership from a truncated rule prefix.
var ErrCodeownersTooLarge = errors.New("CODEOWNERS file exceeds maximum supported size or rule count")

// Rule represents one parsed CODEOWNERS pattern -> owners entry.
type Rule struct {
	Pattern string
	Owners  []string
}

// Codeowners holds ordered CODEOWNERS rules evaluated with GitHub's last-match-wins precedence.
type Codeowners struct {
	Rules []Rule
}

// MatchResult summarizes the resolved owner handle and team from CODEOWNERS.
type MatchResult struct {
	Matched     bool
	Pattern     string
	Owners      []string
	OwnerHandle string
	OwnerTeam   string
}

// ParseCodeowners parses GitHub CODEOWNERS file content according to GitHub's syntax:
//   - blank lines, `#` comments, and section headers (`[Section]`) are ignored,
//   - escaped spaces (`\ `) inside patterns are supported,
//   - unsupported GitHub CODEOWNERS syntax (bracket character ranges `[a-z]`, negation `!`,
//     brace expansion `{a,b}`) is ignored per GitHub docs,
//   - oversized files return ErrCodeownersTooLarge instead of silently dropping trailing rules.
func ParseCodeowners(raw string) (Codeowners, error) {
	if len(raw) > MaxCodeownersBytes {
		return Codeowners{}, ErrCodeownersTooLarge
	}
	lines := strings.Split(raw, "\n")
	rules := make([]Rule, 0, min(len(lines), maxCodeownersRules))

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Skip GitHub section headers like `[Checkout]` or `^[Payments][2]`.
		if isSectionHeader(trimmed) {
			continue
		}

		pattern, rest := splitPatternAndRest(trimmed)
		if pattern == "" || len(pattern) > maxPatternLength {
			continue
		}
		if hasUnsupportedCodeownersSyntax(pattern) {
			continue
		}
		if len(rules) >= maxCodeownersRules {
			return Codeowners{}, ErrCodeownersTooLarge
		}

		owners := parseOwners(rest)
		rules = append(rules, Rule{
			Pattern: pattern,
			Owners:  owners,
		})
	}

	return Codeowners{Rules: rules}, nil
}

// Match evaluates filePath against all CODEOWNERS rules using GitHub's last-match-wins precedence,
// enforcing strict target path and total matching-work budgets (CWE-400).
func (c Codeowners) Match(filePath string) MatchResult {
	norm := normalizePath(filePath)
	if norm == "" || len(norm) > maxTargetPathBytes {
		return MatchResult{}
	}
	fileSegs := strings.Split(norm, "/")
	if len(fileSegs) > maxPathSegments {
		return MatchResult{}
	}

	remainingBudget := maxTotalMatchCells
	var matched *Rule
	for i := range c.Rules {
		if remainingBudget <= 0 {
			break
		}
		ok, cost := matchCodeownersPattern(c.Rules[i].Pattern, fileSegs, remainingBudget)
		remainingBudget -= cost
		if ok {
			matched = &c.Rules[i]
		}
	}
	if matched == nil || len(matched.Owners) == 0 {
		return MatchResult{}
	}

	ownerHandle, ownerTeam := splitHandleAndTeam(matched.Owners)
	ownersCopy := make([]string, len(matched.Owners))
	copy(ownersCopy, matched.Owners)

	return MatchResult{
		Matched:     true,
		Pattern:     matched.Pattern,
		Owners:      ownersCopy,
		OwnerHandle: ownerHandle,
		OwnerTeam:   ownerTeam,
	}
}

// hasUnsupportedCodeownersSyntax rejects patterns using syntax explicitly unsupported by
// GitHub CODEOWNERS: negation (`!`), character ranges (`[...]` / `]`), and brace expansion (`{...}`).
func hasUnsupportedCodeownersSyntax(pattern string) bool {
	if strings.HasPrefix(pattern, "!") {
		return true
	}
	return strings.ContainsAny(pattern, "[]{}")
}

func splitHandleAndTeam(owners []string) (handle string, team string) {
	for _, raw := range owners {
		o := strings.TrimSpace(raw)
		if o == "" {
			continue
		}
		if strings.HasPrefix(o, "@") && strings.Contains(o[1:], "/") {
			if team == "" {
				team = o
			}
		} else {
			if handle == "" {
				handle = o
			}
		}
	}
	if handle == "" && team != "" {
		handle = team
	}
	return handle, team
}

func isSectionHeader(trimmed string) bool {
	s := strings.TrimPrefix(trimmed, "^")
	if !strings.HasPrefix(s, "[") {
		return false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx <= 1 {
		return false
	}
	after := s[closeIdx+1:]
	if after == "" {
		return true
	}
	next := after[0]
	return next == ' ' || next == '\t' || next == '[' || next == '@' || next == '#'
}

func splitPatternAndRest(line string) (string, string) {
	var pat strings.Builder
	i := 0
	for i < len(line) {
		ch := line[i]
		if ch == '\\' && i+1 < len(line) {
			pat.WriteByte(line[i+1])
			i += 2
			continue
		}
		if ch == '#' {
			return pat.String(), ""
		}
		if ch == ' ' || ch == '\t' {
			break
		}
		pat.WriteByte(ch)
		i++
	}
	return pat.String(), strings.TrimSpace(line[i:])
}

func parseOwners(rest string) []string {
	if rest == "" {
		return nil
	}
	if idx := strings.Index(rest, "#"); idx >= 0 {
		rest = rest[:idx]
	}
	fields := strings.Fields(rest)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if strings.HasPrefix(f, "@") || strings.Contains(f, "@") {
			out = append(out, f)
		}
	}
	return out
}

func normalizePath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return p
}

// matchCodeownersPattern implements GitHub CODEOWNERS path matching:
//   - `*` alone matches every file
//   - leading `/` anchors to repository root
//   - trailing `/` matches all files inside that directory recursively (>=1 child segment)
//   - internal `/` anchors to repository root
//   - single-level wildcards (`docs/*`) match ONLY direct children, NOT nested descendants
//   - literal directory names without trailing slash (`/docs`) also match descendants (`/docs/...`)
//   - `**` matches zero or more path segments
func matchCodeownersPattern(pattern string, fileSegs []string, budget int) (bool, int) {
	if pattern == "*" {
		return true, 1
	}

	dirOnly := strings.HasSuffix(pattern, "/")
	cleanPat := strings.TrimSuffix(pattern, "/")
	anchored := strings.HasPrefix(cleanPat, "/") || strings.Contains(cleanPat, "/")
	cleanPat = strings.TrimPrefix(cleanPat, "/")
	if cleanPat == "" {
		return false, 1
	}

	patSegs := strings.Split(cleanPat, "/")
	if len(patSegs) > maxPathSegments {
		return false, 1
	}
	if dirOnly {
		patSegs = append(patSegs, "*", "**")
	}

	if anchored {
		ok, cost := matchSegmentsDP(patSegs, fileSegs, budget)
		if ok {
			return true, cost
		}
		// Only apply implicit directory prefix recursion to literal directory names (no wildcards in last segment).
		// Single-level wildcards such as `docs/*` MUST remain non-recursive per GitHub CODEOWNERS spec.
		lastSeg := patSegs[len(patSegs)-1]
		if !dirOnly && lastSeg != "**" && !strings.ContainsAny(lastSeg, "*?") {
			dirRec := make([]string, len(patSegs)+2)
			copy(dirRec, patSegs)
			dirRec[len(patSegs)] = "*"
			dirRec[len(patSegs)+1] = "**"
			ok2, cost2 := matchSegmentsDP(dirRec, fileSegs, budget-cost)
			return ok2, cost + cost2
		}
		return false, cost
	}

	// Unanchored single-segment pattern: matches at any depth.
	if !dirOnly {
		cost := len(fileSegs)
		if cost > budget {
			return false, budget
		}
		if matchGitHubSegment(cleanPat, fileSegs[len(fileSegs)-1]) {
			return true, cost
		}
		// Only match intermediate directory names if pattern has no wildcard (or exact dir name).
		if !strings.ContainsAny(cleanPat, "*?") {
			for i := 0; i < len(fileSegs)-1; i++ {
				if matchGitHubSegment(cleanPat, fileSegs[i]) {
					return true, cost
				}
			}
		}
		return false, cost
	}

	unanchoredDir := make([]string, len(patSegs)+1)
	unanchoredDir[0] = "**"
	copy(unanchoredDir[1:], patSegs)
	return matchSegmentsDP(unanchoredDir, fileSegs, budget)
}

func matchSegmentsDP(pat, target []string, budget int) (bool, int) {
	m, n := len(pat), len(target)
	cells := (m + 1) * (n + 1)
	if cells > budget {
		return false, budget
	}
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 1; i <= m; i++ {
		if pat[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}
	for i := 1; i <= m; i++ {
		p := pat[i-1]
		for j := 1; j <= n; j++ {
			if p == "**" {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if matchGitHubSegment(p, target[j-1]) {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n], cells
}

// matchGitHubSegment matches a single path segment using ONLY `*` and `?` wildcards
// (no bracket character ranges per GitHub CODEOWNERS syntax) in O(len(p)*len(s)) worst-case time.
func matchGitHubSegment(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
