package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	// Hard bounds for declarative server-side Stage 1 fingerprint rules (US-10, Invariant #6 & #12).
	// Strictly linear-time Go RE2 patterns bounded in count, byte size, and NFA program size
	// preserve <1ms Stage 1 SLOs and prevent nested-quantifier memory amplification (CWE-400).
	MaxMessageScrubbers         = 20
	MaxScrubberNameBytes        = 64
	MaxScrubberPatternBytes     = 256
	MaxScrubberReplacementBytes = 64
	MaxIgnoreFramePrefixes      = 50
	MaxIgnoreFramePrefixBytes   = 256

	maxRE2RepeatCount     = 64
	maxRE2ASTWeight       = 512
	maxRE2ProgInsts       = 512
	maxCompiledCacheItems = 256
)

// MessageScrubberRule defines one bounded, declarative linear-time Go RE2 message scrubber.
type MessageScrubberRule struct {
	Name        string `json:"name,omitempty" yaml:"name,omitempty"`
	Pattern     string `json:"pattern" yaml:"pattern"`
	Replacement string `json:"replacement" yaml:"replacement"`
}

// Stage1Options holds optional declarative per-org / per-repo Stage 1 normalization rules.
type Stage1Options struct {
	MessageScrubbers    []MessageScrubberRule `json:"message_scrubbers,omitempty" yaml:"message_scrubbers,omitempty"`
	IgnoreFramePrefixes []string              `json:"ignore_frame_prefixes,omitempty" yaml:"ignore_frame_prefixes,omitempty"`
}

// IsEmpty reports whether opts defines no custom scrubbers or frame ignore prefixes.
func (opts Stage1Options) IsEmpty() bool {
	return len(opts.MessageScrubbers) == 0 && len(opts.IgnoreFramePrefixes) == 0
}

type compiledScrubber struct {
	re          *regexp.Regexp
	replacement string
}

// CompiledStage1Options holds pre-compiled RE2 scrubbers and normalized frame ignore prefixes
// for fast <1ms repeated evaluation across all observations in a test run.
type CompiledStage1Options struct {
	scrubbers           []compiledScrubber
	ignoreFramePrefixes []string
	revision            string
}

// Revision returns the deterministic revision tag ("fprv1:...") or "" when empty/default.
func (c CompiledStage1Options) Revision() string {
	return c.revision
}

// IsEmpty reports whether no custom Stage 1 rules are active.
func (c CompiledStage1Options) IsEmpty() bool {
	return len(c.scrubbers) == 0 && len(c.ignoreFramePrefixes) == 0
}

var (
	compiledCacheMu sync.RWMutex
	compiledCache   = make(map[string]CompiledStage1Options)
)

// NormalizeStage1Options trims fields and normalizes ignore-frame prefixes while preserving
// regex pattern syntax verbatim.
func NormalizeStage1Options(opts Stage1Options) Stage1Options {
	out := Stage1Options{
		MessageScrubbers:    make([]MessageScrubberRule, 0, len(opts.MessageScrubbers)),
		IgnoreFramePrefixes: make([]string, 0, len(opts.IgnoreFramePrefixes)),
	}
	for _, r := range opts.MessageScrubbers {
		out.MessageScrubbers = append(out.MessageScrubbers, MessageScrubberRule{
			Name:        strings.TrimSpace(r.Name),
			Pattern:     r.Pattern,
			Replacement: strings.TrimSpace(r.Replacement),
		})
	}
	seenPrefix := make(map[string]struct{}, len(opts.IgnoreFramePrefixes))
	for _, raw := range opts.IgnoreFramePrefixes {
		norm := normalizeIgnorePrefix(raw)
		if norm == "" {
			continue
		}
		key := strings.ToLower(norm)
		if _, dup := seenPrefix[key]; dup {
			continue
		}
		seenPrefix[key] = struct{}{}
		out.IgnoreFramePrefixes = append(out.IgnoreFramePrefixes, norm)
	}
	return out
}

// ValidateStage1Options enforces strict count, byte-length, control-character, AST expansion
// budget, and Go RE2 compilation bounds on declarative Stage 1 fingerprint rules.
func ValidateStage1Options(opts Stage1Options) error {
	_, err := compileStage1OptionsInternal(opts, false)
	return err
}

// ComputeRulesRevision computes a deterministic revision tag for active declarative rules.
// Returns "" when both MessageScrubbers and IgnoreFramePrefixes are empty (platform default).
func ComputeRulesRevision(opts Stage1Options) string {
	norm := NormalizeStage1Options(opts)
	if norm.IsEmpty() {
		return ""
	}
	type canonicalScrubber struct {
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
	}
	type canonicalRules struct {
		Scrubbers []canonicalScrubber `json:"scrubbers"`
		Prefixes  []string            `json:"prefixes"`
	}
	cr := canonicalRules{
		Scrubbers: make([]canonicalScrubber, 0, len(norm.MessageScrubbers)),
		Prefixes:  make([]string, 0, len(norm.IgnoreFramePrefixes)),
	}
	for _, r := range norm.MessageScrubbers {
		cr.Scrubbers = append(cr.Scrubbers, canonicalScrubber{
			Pattern:     r.Pattern,
			Replacement: r.Replacement,
		})
	}
	for _, p := range norm.IgnoreFramePrefixes {
		cr.Prefixes = append(cr.Prefixes, strings.ToLower(p))
	}
	encoded, err := json.Marshal(cr)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(encoded)
	return "fprv1:" + hex.EncodeToString(sum[:8])
}

// CompileStage1Options validates and compiles opts into a reusable CompiledStage1Options,
// caching compiled results by deterministic rules revision (bounded LRU-style eviction).
func CompileStage1Options(opts Stage1Options) (CompiledStage1Options, error) {
	return compileStage1OptionsInternal(opts, true)
}

func compileStage1OptionsInternal(opts Stage1Options, useCache bool) (CompiledStage1Options, error) {
	if len(opts.MessageScrubbers) > MaxMessageScrubbers {
		return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers cannot exceed %d rules", MaxMessageScrubbers)
	}
	if len(opts.IgnoreFramePrefixes) > MaxIgnoreFramePrefixes {
		return CompiledStage1Options{}, fmt.Errorf("fingerprint_ignore_frame_prefixes cannot exceed %d entries", MaxIgnoreFramePrefixes)
	}

	// Validate structural metadata and control characters before cache lookup so invalid
	// names or whitespace-only prefixes are never bypassed by a cache hit.
	for i, r := range opts.MessageScrubbers {
		if hasDisallowedControlChars(r.Name) {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].name must not contain control characters", i)
		}
		if len(strings.TrimSpace(r.Name)) > MaxScrubberNameBytes {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].name exceeds maximum length of %d bytes", i, MaxScrubberNameBytes)
		}
		if strings.TrimSpace(r.Pattern) == "" {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].pattern is required", i)
		}
		if len(r.Pattern) > MaxScrubberPatternBytes {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].pattern exceeds maximum length of %d bytes", i, MaxScrubberPatternBytes)
		}
		if strings.ContainsRune(r.Pattern, 0) {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].pattern must not contain NUL bytes", i)
		}
		if hasDisallowedControlChars(r.Replacement) {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].replacement must not contain control characters", i)
		}
		rep := strings.TrimSpace(r.Replacement)
		if rep == "" {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].replacement is required", i)
		}
		if len(rep) > MaxScrubberReplacementBytes {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].replacement exceeds maximum length of %d bytes", i, MaxScrubberReplacementBytes)
		}
	}
	for i, raw := range opts.IgnoreFramePrefixes {
		if hasDisallowedControlChars(raw) {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_ignore_frame_prefixes[%d] must not contain control characters", i)
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_ignore_frame_prefixes[%d] must not be empty", i)
		}
		if len(trimmed) > MaxIgnoreFramePrefixBytes {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_ignore_frame_prefixes[%d] exceeds maximum length of %d bytes", i, MaxIgnoreFramePrefixBytes)
		}
		if normalizeIgnorePrefix(trimmed) == "" {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_ignore_frame_prefixes[%d] must not be empty or root-only after normalization", i)
		}
	}

	norm := NormalizeStage1Options(opts)
	if norm.IsEmpty() {
		return CompiledStage1Options{}, nil
	}

	rev := ComputeRulesRevision(norm)
	if useCache {
		compiledCacheMu.RLock()
		cached, ok := compiledCache[rev]
		compiledCacheMu.RUnlock()
		if ok {
			return cached, nil
		}
	}

	compiled := CompiledStage1Options{
		scrubbers:           make([]compiledScrubber, 0, len(norm.MessageScrubbers)),
		ignoreFramePrefixes: make([]string, 0, len(norm.IgnoreFramePrefixes)),
		revision:            rev,
	}
	for i, r := range norm.MessageScrubbers {
		re, err := compileBoundedRE2(r.Pattern)
		if err != nil {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].pattern %w", i, err)
		}
		if re.MatchString("") {
			return CompiledStage1Options{}, fmt.Errorf("fingerprint_message_scrubbers[%d].pattern must not match the empty string", i)
		}
		compiled.scrubbers = append(compiled.scrubbers, compiledScrubber{
			re:          re,
			replacement: r.Replacement,
		})
	}
	for _, p := range norm.IgnoreFramePrefixes {
		compiled.ignoreFramePrefixes = append(compiled.ignoreFramePrefixes, strings.ToLower(p))
	}

	if useCache {
		compiledCacheMu.Lock()
		if len(compiledCache) >= maxCompiledCacheItems {
			// Clear bounded cache when full to guarantee O(1) memory upper bound.
			clear(compiledCache)
		}
		compiledCache[rev] = compiled
		compiledCacheMu.Unlock()
	}
	return compiled, nil
}

// compileBoundedRE2 parses a Go RE2 regex AST BEFORE Simplify()/Compile() so nested
// repeat-quantifier bombs like `((a{100}){100}){100}` are rejected in microseconds with
// zero large NFA allocations (CWE-400).
func compileBoundedRE2(pattern string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("is invalid RE2: %w", err)
	}
	if _, err := estimateRE2Weight(parsed); err != nil {
		return nil, err
	}
	simplified := parsed.Simplify()
	prog, err := syntax.Compile(simplified)
	if err != nil {
		return nil, fmt.Errorf("is invalid RE2: %w", err)
	}
	if len(prog.Inst) > maxRE2ProgInsts {
		return nil, fmt.Errorf("exceeds maximum compiled RE2 complexity budget (%d > %d instructions)", len(prog.Inst), maxRE2ProgInsts)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("is invalid RE2: %w", err)
	}
	return re, nil
}

func estimateRE2Weight(node *syntax.Regexp) (int, error) {
	if node == nil {
		return 0, nil
	}
	if node.Op == syntax.OpRepeat {
		if node.Min > maxRE2RepeatCount || node.Max > maxRE2RepeatCount {
			return 0, fmt.Errorf("exceeds maximum repeat quantifier bound (%d)", maxRE2RepeatCount)
		}
		mult := node.Min
		if node.Max > mult {
			mult = node.Max
		}
		if mult < 1 {
			mult = 1
		}
		subWeight := 1
		if len(node.Sub) > 0 {
			var err error
			subWeight, err = estimateRE2Weight(node.Sub[0])
			if err != nil {
				return 0, err
			}
			if subWeight < 1 {
				subWeight = 1
			}
		}
		if mult > maxRE2ASTWeight/subWeight {
			return 0, fmt.Errorf("exceeds maximum expanded RE2 complexity budget (%d)", maxRE2ASTWeight)
		}
		total := mult * subWeight
		if total > maxRE2ASTWeight {
			return 0, fmt.Errorf("exceeds maximum expanded RE2 complexity budget (%d)", maxRE2ASTWeight)
		}
		return total, nil
	}

	weight := 1
	for _, sub := range node.Sub {
		w, err := estimateRE2Weight(sub)
		if err != nil {
			return 0, err
		}
		weight += w
		if weight > maxRE2ASTWeight {
			return 0, fmt.Errorf("exceeds maximum expanded RE2 complexity budget (%d)", maxRE2ASTWeight)
		}
	}
	return weight, nil
}

// MigrateNormalizedSignature applies compiled declarative rules to an existing stored
// Stage 1 signature (normalized_message + stack_anchor) to derive a migrated alias fingerprint
// when raw test_run_results evidence is unavailable (e.g. manually created quarantines).
func MigrateNormalizedSignature(
	errType, normMsg string,
	stackAnchor []string,
	normLocator string,
	compiled CompiledStage1Options,
) (Stage1Fingerprint, bool) {
	if compiled.IsEmpty() {
		return Stage1Fingerprint{}, false
	}

	nextMsg := normMsg
	if nextMsg != "" && len(compiled.scrubbers) > 0 {
		scrubbed := nextMsg
		for _, sc := range compiled.scrubbers {
			scrubbed = sc.re.ReplaceAllLiteralString(scrubbed, sc.replacement)
			scrubbed = truncateUTF8(scrubbed, 4096)
		}
		if scrubbed != nextMsg {
			nextMsg = normalizeMessageWithCompiled(scrubbed, CompiledStage1Options{})
		} else {
			nextMsg = truncateUTF8(strings.Join(strings.Fields(nextMsg), " "), 512)
		}
	}

	nextAnchor := make([]string, 0, len(stackAnchor))
	for _, frame := range stackAnchor {
		pathPart := frame
		fnPart := ""
		if idx := strings.IndexByte(frame, '#'); idx >= 0 {
			pathPart = frame[:idx]
			fnPart = frame[idx+1:]
		}
		if compiled.matchesIgnorePrefix(pathPart, fnPart) {
			continue
		}
		nextAnchor = append(nextAnchor, frame)
	}
	// If every stored frame matched an ignore prefix, fall back to original anchor
	// (mirroring NormalizeStackAnchor's fallback behavior when only framework frames exist).
	if len(nextAnchor) == 0 && len(stackAnchor) > 0 {
		nextAnchor = append(nextAnchor, stackAnchor...)
	}

	oldHash := ComputeStage1Hash(errType, normMsg, stackAnchor, normLocator)
	newHash := ComputeStage1Hash(errType, nextMsg, nextAnchor, normLocator)
	if newHash == oldHash {
		return Stage1Fingerprint{}, false
	}
	return Stage1Fingerprint{
		StructuralHash:    newHash,
		ErrorType:         errType,
		NormalizedMessage: nextMsg,
		StackAnchor:       nextAnchor,
		FailedLocator:     normLocator,
	}, true
}

func (c CompiledStage1Options) matchesIgnorePrefix(rawPath, fnName string) bool {
	if len(c.ignoreFramePrefixes) == 0 {
		return false
	}
	lowerPath := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(rawPath)), "\\", "/")
	lowerPathTrim := strings.TrimPrefix(strings.TrimPrefix(lowerPath, "./"), "/")
	lowerFn := strings.ToLower(strings.TrimSpace(fnName))
	for _, pref := range c.ignoreFramePrefixes {
		if pref == "" {
			continue
		}
		if lowerPath != "" {
			if strings.HasPrefix(lowerPath, pref) ||
				strings.HasPrefix(lowerPathTrim, pref) ||
				strings.Contains(lowerPath, "/"+pref) {
				return true
			}
			// Support dot-separated JVM/C# package ignore prefixes (e.g. "com.acme.testframework.")
			// against slash-normalized Java stack_anchor entries ("com/acme/testframework/Rule.java").
			if strings.Contains(pref, ".") && !strings.Contains(pref, "/") {
				slashPref := strings.ReplaceAll(pref, ".", "/")
				if strings.HasPrefix(lowerPathTrim, slashPref) || strings.Contains(lowerPath, "/"+slashPref) {
					return true
				}
			}
		}
		if lowerFn != "" && strings.HasPrefix(lowerFn, pref) {
			return true
		}
	}
	return false
}

func normalizeIgnorePrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	for strings.HasPrefix(s, "./") || strings.HasPrefix(s, "/") {
		s = strings.TrimPrefix(s, "./")
		s = strings.TrimPrefix(s, "/")
	}
	if s == "" || s == "." {
		return ""
	}
	return s
}

// truncateUTF8 trims s to at most maxBytes bytes without ever splitting a multi-byte UTF-8 rune,
// preventing PostgreSQL SQLSTATE 22021 invalid UTF-8 errors on TEXT columns.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func hasDisallowedControlChars(s string) bool {
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r == 0 || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
