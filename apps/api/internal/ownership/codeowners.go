package ownership

import (
	"path"
	"strings"
	"unicode/utf8"
)

const (
	SourceManual     = "manual"
	SourceCodeowners = "codeowners"
	SourceGitBlame   = "git_blame"

	maxCodeownersBytes = 512 * 1024 // 512 KiB safety cap
	maxPatternLength   = 512        // Bound glob segment DP allocation (CWE-400)
)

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
// - blank lines and `#` comment lines are ignored (and inline `#` comments stripped),
// - escaped spaces (`\ `) inside patterns are supported,
// - last matching rule wins, and a matching rule with zero owners clears ownership.
func ParseCodeowners(raw string) Codeowners {
	if len(raw) > maxCodeownersBytes {
		cut := maxCodeownersBytes
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw = raw[:cut]
		// Drop any partially truncated trailing line so we never persist half an owner handle.
		if lastNL := strings.LastIndexByte(raw, '\n'); lastNL >= 0 {
			raw = raw[:lastNL]
		}
	}
	lines := strings.Split(raw, "\n")
	rules := make([]Rule, 0, len(lines))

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

		owners := parseOwners(rest)
		rules = append(rules, Rule{
			Pattern: pattern,
			Owners:  owners,
		})
	}

	return Codeowners{Rules: rules}
}

// Match evaluates filePath against all CODEOWNERS rules using GitHub's last-match-wins precedence.
func (c Codeowners) Match(filePath string) MatchResult {
	norm := normalizePath(filePath)
	if norm == "" {
		return MatchResult{}
	}

	var matched *Rule
	for i := range c.Rules {
		if matchCodeownersPattern(c.Rules[i].Pattern, norm) {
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

// isSectionHeader recognizes GitHub CODEOWNERS section headers such as
// `[Checkout]`, `^[Payments][2] @org/team`, while NOT swallowing valid glob
// character-class patterns like `[a-z]*.spec.ts @alice`.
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
			// Comment immediately terminates the line.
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
	// Strip unescaped inline comment.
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

// matchCodeownersPattern implements GitHub CODEOWNERS / gitignore-style path matching:
//   - `*` alone matches every file
//   - leading `/` anchors to repository root
//   - trailing `/` matches all files inside that directory recursively (requires >=1 child segment)
//   - internal `/` (other than trailing `/`) anchors to repository root
//   - pattern without any `/` matches basename or any directory suffix at any depth
//   - `**` matches zero or more path segments
func matchCodeownersPattern(pattern, filePath string) bool {
	if pattern == "*" {
		return true
	}

	dirOnly := strings.HasSuffix(pattern, "/")
	cleanPat := strings.TrimSuffix(pattern, "/")
	anchored := strings.HasPrefix(cleanPat, "/") || strings.Contains(cleanPat, "/")
	cleanPat = strings.TrimPrefix(cleanPat, "/")
	if cleanPat == "" {
		return false
	}

	patSegs := strings.Split(cleanPat, "/")
	if dirOnly {
		// Directory patterns must match at least one child segment (e.g. docs/a, NOT a file named docs).
		patSegs = append(patSegs, "*", "**")
	}

	fileSegs := strings.Split(filePath, "/")

	if anchored {
		// Exact match against repo-relative path OR prefix match if pattern names a directory
		// without trailing slash (GitHub treats `/docs` as matching `/docs/...` too).
		if matchSegmentsDP(patSegs, fileSegs) {
			return true
		}
		if !dirOnly && patSegs[len(patSegs)-1] != "**" {
			return matchSegmentsDP(append(append([]string{}, patSegs...), "*", "**"), fileSegs)
		}
		return false
	}

	// Unanchored single-segment pattern: matches at any depth.
	// E.g. `*.spec.ts` matches `a/b/foo.spec.ts`, and `checkout/` matches `tests/checkout/pay.spec.ts`.
	if !dirOnly {
		// Check basename match first, then any directory prefix match.
		if ok, err := path.Match(cleanPat, fileSegs[len(fileSegs)-1]); err == nil && ok {
			return true
		}
		for i := 0; i < len(fileSegs)-1; i++ {
			if ok, err := path.Match(cleanPat, fileSegs[i]); err == nil && ok {
				return true
			}
		}
		return false
	}

	// Unanchored directory pattern `docs/` -> matches `**/docs/*/**`.
	unanchoredDir := append([]string{"**"}, patSegs...)
	return matchSegmentsDP(unanchoredDir, fileSegs)
}

func matchSegmentsDP(pat, target []string) bool {
	m, n := len(pat), len(target)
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
			} else if ok, err := path.Match(p, target[j-1]); err == nil && ok {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n]
}
