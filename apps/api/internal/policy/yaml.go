package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	MaxYAMLBytes     = 64 * 1024 // 64 KiB cap to prevent YAML bomb / DoS
	MaxSpecOverrides = 100
	MaxPatternBytes  = 512
	MaxSelectorBytes = 128
	MaxRevisionBytes = 128
	maxGlobPathBytes = 4096
	maxGlobSegments  = 64
)

var commitSHARe = regexp.MustCompile(`^[A-Za-z0-9._-]{4,64}$`)

// DecodeStrictJSON decodes a policy Overrides payload strictly:
//   - rejects non-object JSON (including `null`),
//   - rejects duplicate object keys at any nesting level,
//   - rejects explicit `null` field values (keeping omitted fields distinct from `null`),
//   - rejects unknown or state-mutating keys (`DisallowUnknownFields`).
func DecodeStrictJSON(raw []byte, allowOrgHardLimits bool) (Overrides, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Overrides{}, errors.New("policy JSON object is required")
	}
	if len(trimmed) > MaxYAMLBytes {
		return Overrides{}, fmt.Errorf("policy payload exceeds maximum size of %d bytes", MaxYAMLBytes)
	}
	if trimmed[0] != '{' {
		return Overrides{}, errors.New("policy JSON must be an object")
	}

	if err := validateJSONTokens(trimmed); err != nil {
		return Overrides{}, err
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var ov Overrides
	if err := dec.Decode(&ov); err != nil {
		return Overrides{}, fmt.Errorf("invalid policy JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Overrides{}, errors.New("policy JSON must contain a single JSON object")
	}
	if err := ValidateOverrides(ov, allowOrgHardLimits); err != nil {
		return Overrides{}, err
	}
	return ov, nil
}

// validateJSONTokens walks the JSON token stream rejecting duplicate object keys,
// explicit `null` values, and excessive nesting depth before typed decoding.
func validateJSONTokens(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid policy JSON: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("policy JSON must be an object")
	}
	if err := validateJSONObject(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("policy JSON must contain a single JSON object")
	}
	return nil
}

func validateJSONObject(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("policy JSON nesting depth exceeds limit")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid policy JSON: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("policy JSON object keys must be strings")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("policy JSON contains duplicate key %q", key)
		}
		seen[key] = struct{}{}

		valTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid policy JSON: %w", err)
		}
		if err := validateJSONValue(dec, key, valTok, depth+1); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid policy JSON: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return errors.New("invalid policy JSON object terminator")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, key string, tok json.Token, depth int) error {
	if depth > 16 {
		return errors.New("policy JSON nesting depth exceeds limit")
	}
	if tok == nil {
		return fmt.Errorf("policy JSON field %q must not be null (omit the field to inherit defaults)", key)
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			return validateJSONObject(dec, depth)
		case '[':
			for dec.More() {
				elemTok, err := dec.Token()
				if err != nil {
					return fmt.Errorf("invalid policy JSON: %w", err)
				}
				if err := validateJSONValue(dec, key, elemTok, depth+1); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("invalid policy JSON: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return errors.New("invalid policy JSON array terminator")
			}
		}
	}
	return nil
}

// ParseAndValidateYAML parses a checked-in quarantine.yaml file strictly:
//   - rejects non-mapping roots (`null`, `~`, scalars, lists),
//   - rejects YAML anchors/aliases (CWE-776), duplicate keys, and explicit null/blank field values,
//   - rejects unknown or state-override keys (Invariants #6 & #7),
//   - stamps ConfigRevision = "quarantine.yaml@<sha>".
func ParseAndValidateYAML(rawYAML []byte, commitSHA string) (Overrides, error) {
	sha := strings.TrimSpace(commitSHA)
	if !commitSHARe.MatchString(sha) {
		return Overrides{}, errors.New("commit_sha must be 4-64 safe alphanumeric/._- characters")
	}
	if len(rawYAML) > MaxYAMLBytes {
		return Overrides{}, fmt.Errorf("quarantine.yaml exceeds maximum size of %d bytes", MaxYAMLBytes)
	}
	trimmed := bytes.TrimSpace(rawYAML)
	if len(trimmed) == 0 {
		return Overrides{}, errors.New("quarantine.yaml must not be empty")
	}

	// Phase 1: Inspect YAML AST to block alias bombs, duplicate keys, null fields, and scalar documents.
	nodeDec := yaml.NewDecoder(bytes.NewReader(trimmed))
	var doc yaml.Node
	if err := nodeDec.Decode(&doc); err != nil {
		return Overrides{}, fmt.Errorf("invalid quarantine.yaml: %w", err)
	}
	var extraDoc yaml.Node
	if err := nodeDec.Decode(&extraDoc); err != io.EOF {
		return Overrides{}, errors.New("quarantine.yaml must contain a single YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return Overrides{}, errors.New("quarantine.yaml root must be a YAML mapping object")
	}
	if err := validateYAMLNode(doc.Content[0], 0); err != nil {
		return Overrides{}, err
	}

	// Phase 2: Strict typed decode rejecting unknown or state-override fields.
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)

	var ov Overrides
	if err := dec.Decode(&ov); err != nil {
		return Overrides{}, fmt.Errorf("invalid quarantine.yaml: %w", err)
	}

	if err := ValidateOverrides(ov, false); err != nil {
		return Overrides{}, err
	}

	ov.ConfigRevision = "quarantine.yaml@" + sha
	return ov, nil
}

func validateYAMLNode(n *yaml.Node, depth int) error {
	if depth > 16 {
		return errors.New("quarantine.yaml nesting depth exceeds limit")
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return errors.New("quarantine.yaml anchors and aliases are not permitted")
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return errors.New("quarantine.yaml fields must not be null or empty (omit fields to inherit defaults)")
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Tag == "!!null" {
				return errors.New("quarantine.yaml mapping keys must be non-null scalar strings")
			}
			if _, dup := seen[k.Value]; dup {
				return fmt.Errorf("quarantine.yaml contains duplicate key %q", k.Value)
			}
			seen[k.Value] = struct{}{}
			if err := validateYAMLNode(k, depth+1); err != nil {
				return err
			}
			if err := validateYAMLNode(v, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := validateYAMLNode(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// ValidateOverrides validates structural correctness of a policy Overrides document.
// Note: values outside hard ceilings (e.g. sla_days > hard_max_sla_days) and safety
// invariant booleans are intentionally allowed to parse so Resolve can deterministically
// clamp them and record ClampedField provenance (Invariant #7).
func ValidateOverrides(ov Overrides, allowOrgHardLimits bool) error {
	if len(strings.TrimSpace(ov.ConfigRevision)) > MaxRevisionBytes {
		return fmt.Errorf("config_revision exceeds maximum length of %d characters", MaxRevisionBytes)
	}
	if !allowOrgHardLimits {
		if ov.HardMaxSLADays != nil ||
			ov.HardMaxQuarantinedSpecsCap != nil ||
			ov.HardMaxStaleRetireDays != nil ||
			ov.HardMaxDailyAgentTokens != nil ||
			ov.HardDisallowAutoQuarantine != nil ||
			ov.HardMinBurnInRuns != nil ||
			ov.HardMaxAutoQuarantineRatio != nil {
			return errors.New("hard_* ceilings/floors can only be set on org_policy, not repo_config")
		}
	}
	if ov.HardMaxSLADays != nil && (*ov.HardMaxSLADays < MinSLADays || *ov.HardMaxSLADays > MaxSLADays) {
		return fmt.Errorf("hard_max_sla_days must be between %d and %d", MinSLADays, MaxSLADays)
	}
	if ov.HardMaxQuarantinedSpecsCap != nil && (*ov.HardMaxQuarantinedSpecsCap < MinMaxQuarantinedSpecs || *ov.HardMaxQuarantinedSpecsCap > MaxMaxQuarantinedSpecs) {
		return fmt.Errorf("hard_max_quarantined_specs must be between %d and %d", MinMaxQuarantinedSpecs, MaxMaxQuarantinedSpecs)
	}
	if ov.HardMaxStaleRetireDays != nil && (*ov.HardMaxStaleRetireDays < MinStaleSpecRetireDays || *ov.HardMaxStaleRetireDays > MaxStaleSpecRetireDays) {
		return fmt.Errorf("hard_max_stale_retire_days must be between %d and %d", MinStaleSpecRetireDays, MaxStaleSpecRetireDays)
	}
	if ov.HardMaxDailyAgentTokens != nil && (*ov.HardMaxDailyAgentTokens < MinMCPDailyResponseTokenCeiling || *ov.HardMaxDailyAgentTokens > MaxMCPDailyResponseTokenCeiling) {
		return fmt.Errorf("hard_max_daily_agent_tokens must be between %d and %d", MinMCPDailyResponseTokenCeiling, MaxMCPDailyResponseTokenCeiling)
	}
	if ov.HardMinBurnInRuns != nil && (*ov.HardMinBurnInRuns < MinBurnInRuns || *ov.HardMinBurnInRuns > MaxBurnInRuns) {
		return fmt.Errorf("hard_min_burn_in_runs must be between %d and %d", MinBurnInRuns, MaxBurnInRuns)
	}
	if ov.HardMaxAutoQuarantineRatio != nil {
		r := *ov.HardMaxAutoQuarantineRatio
		if math.IsNaN(r) || math.IsInf(r, 0) || r < MinHardMaxAutoQuarantineRatio || r > MaxHardMaxAutoQuarantineRatio {
			return fmt.Errorf("hard_max_auto_quarantine_ratio must be between %.2f and %.2f", MinHardMaxAutoQuarantineRatio, MaxHardMaxAutoQuarantineRatio)
		}
	}
	if ov.AIDailyCostCapUSD != nil && (math.IsNaN(*ov.AIDailyCostCapUSD) || math.IsInf(*ov.AIDailyCostCapUSD, 0)) {
		return errors.New("ai_daily_cost_cap_usd must be a finite number")
	}
	if ov.AutoQuarantineMinConfidence != nil && (math.IsNaN(*ov.AutoQuarantineMinConfidence) || math.IsInf(*ov.AutoQuarantineMinConfidence, 0)) {
		return errors.New("auto_quarantine_min_confidence must be a finite number")
	}
	if ov.AutonomyTemplate != nil {
		tpl := strings.TrimSpace(*ov.AutonomyTemplate)
		switch tpl {
		case TemplateSupervisedHITL, TemplateGuardrailedRecovery, TemplateEvidenceAutonomous, TemplateCustom:
		default:
			return fmt.Errorf("autonomy_template must be one of %q, %q, %q, or %q",
				TemplateSupervisedHITL, TemplateGuardrailedRecovery, TemplateEvidenceAutonomous, TemplateCustom)
		}
	}
	if ov.AutoQuarantineMode != nil {
		m := strings.TrimSpace(*ov.AutoQuarantineMode)
		if m != AutoQuarantineModePropose && m != AutoQuarantineModeSoftFail {
			return fmt.Errorf("auto_quarantine_mode must be %q or %q (auto-skip is never permitted)", AutoQuarantineModePropose, AutoQuarantineModeSoftFail)
		}
	}
	if ov.DefaultEnforcementMode != nil {
		m := strings.TrimSpace(*ov.DefaultEnforcementMode)
		if m != ModeSoftFail && m != ModeSkip {
			return fmt.Errorf("default_enforcement_mode must be %q or %q", ModeSoftFail, ModeSkip)
		}
	}
	if len(ov.SpecOverrides) > MaxSpecOverrides {
		return fmt.Errorf("spec_overrides cannot exceed %d rules", MaxSpecOverrides)
	}
	for i, rule := range ov.SpecOverrides {
		pat := strings.TrimSpace(rule.FilePattern)
		suite := strings.TrimSpace(rule.Suite)
		variant := strings.TrimSpace(rule.Variant)
		if pat == "" && suite == "" && variant == "" {
			return fmt.Errorf("spec_overrides[%d] must specify at least one selector (file_pattern, suite, or variant)", i)
		}
		if len(pat) > MaxPatternBytes {
			return fmt.Errorf("spec_overrides[%d].file_pattern exceeds maximum length of %d bytes", i, MaxPatternBytes)
		}
		if len(suite) > MaxSelectorBytes {
			return fmt.Errorf("spec_overrides[%d].suite exceeds maximum length of %d bytes", i, MaxSelectorBytes)
		}
		if len(variant) > MaxSelectorBytes {
			return fmt.Errorf("spec_overrides[%d].variant exceeds maximum length of %d bytes", i, MaxSelectorBytes)
		}
		if rule.DefaultEnforcementMode != nil {
			m := strings.TrimSpace(*rule.DefaultEnforcementMode)
			if m != ModeSoftFail && m != ModeSkip {
				return fmt.Errorf("spec_overrides[%d].default_enforcement_mode must be %q or %q", i, ModeSoftFail, ModeSkip)
			}
		}
		if rule.AutoQuarantineMode != nil {
			m := strings.TrimSpace(*rule.AutoQuarantineMode)
			if m != AutoQuarantineModePropose && m != AutoQuarantineModeSoftFail {
				return fmt.Errorf("spec_overrides[%d].auto_quarantine_mode must be %q or %q", i, AutoQuarantineModePropose, AutoQuarantineModeSoftFail)
			}
		}
		if rule.AutoQuarantineMinConfidence != nil && (math.IsNaN(*rule.AutoQuarantineMinConfidence) || math.IsInf(*rule.AutoQuarantineMinConfidence, 0)) {
			return fmt.Errorf("spec_overrides[%d].auto_quarantine_min_confidence must be a finite number", i)
		}
		if pat != "" {
			if _, err := path.Match(strings.ReplaceAll(pat, "**", "*"), "probe"); err != nil {
				return fmt.Errorf("spec_overrides[%d].file_pattern is invalid: %w", i, err)
			}
		}
	}
	if ov.FingerprintMessageScrubbers != nil || ov.FingerprintIgnoreFramePrefixes != nil {
		var fpOpts fingerprint.Stage1Options
		if ov.FingerprintMessageScrubbers != nil {
			fpOpts.MessageScrubbers = *ov.FingerprintMessageScrubbers
		}
		if ov.FingerprintIgnoreFramePrefixes != nil {
			fpOpts.IgnoreFramePrefixes = *ov.FingerprintIgnoreFramePrefixes
		}
		if err := fingerprint.ValidateStage1Options(fpOpts); err != nil {
			return err
		}
	}
	return nil
}

// MatchGlob matches a normalized repository-relative file path against a glob pattern
// supporting `*` (within a single path segment), `?`, and `**` (zero or more path segments).
func MatchGlob(pattern, filePath string) bool {
	p := normalizeGlobPath(pattern)
	f := normalizeGlobPath(filePath)
	if p == "" || f == "" || len(p) > MaxPatternBytes || len(f) > maxGlobPathBytes {
		return false
	}
	patSegs := strings.Split(p, "/")
	fileSegs := strings.Split(f, "/")
	if len(patSegs) > maxGlobSegments || len(fileSegs) > maxGlobSegments {
		return false
	}
	return matchSegments(patSegs, fileSegs)
}

func normalizeGlobPath(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\\", "/"))
	if s == "" {
		return ""
	}
	cleaned := path.Clean(s)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." || cleaned == "" {
		return ""
	}
	return cleaned
}

func matchSegments(pat, target []string) bool {
	// Iterative DP avoids exponential backtracking on adversarial `**/**/**` patterns (CWE-1333).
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
				// Match zero segments (dp[i-1][j]) or consume one segment (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if ok, err := path.Match(p, target[j-1]); err == nil && ok {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n]
}
