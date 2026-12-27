package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	SourcePlatformDefault = "platform_default"
	SourceOrgPolicy       = "org_policy"
	SourceRepoConfig      = "repo_config"
	SourceSpecOverride    = "spec_override"

	ModeSoftFail = "soft_fail"
	ModeSkip     = "skip"

	// Non-overridable platform hard bounds.
	MinSLADays                   = 1
	MaxSLADays                   = 90
	MinSLAEscalationTeamHours    = 1
	MaxSLAEscalationTeamHours    = 720
	MinSLAEscalationEMHours      = 2
	MaxSLAEscalationEMHours      = 1440
	MinStaleSpecRetireDays       = 7
	MaxStaleSpecRetireDays       = 365
	MinBurnInRuns                = 1
	MaxBurnInRuns                = 50
	MinRecoveryPassThreshold     = 1
	MaxRecoveryPassThreshold     = 20
	MinHeartbeatIntervalHours    = 1
	MaxHeartbeatIntervalHours    = 168
	MinMaxQuarantinedSpecs       = 1
	MaxMaxQuarantinedSpecs       = 500
	MinAutoProposeMinDistinctPRs = 2
	MaxAutoProposeMinDistinctPRs = 20
	MinAutoProposeWindowHours    = 1
	MaxAutoProposeWindowHours    = 336
	MinProposalTTLHours          = 1
	MaxProposalTTLHours          = 336

	// Slice 6A AI/MCP telemetry, budget & loop-protection bounds.
	MinAIMonthlyTokenBudget         = 10_000
	MaxAIMonthlyTokenBudget         = 500_000_000
	MinAIDailyCostCapUSD            = 0.10
	MaxAIDailyCostCapUSD            = 10_000.0
	MinMCPRecordRateLimitPer15m     = 3
	MaxMCPRecordRateLimitPer15m     = 200
	MinMCPBundleMaxEstTokens        = 1_000
	MaxMCPBundleMaxEstTokens        = 64_000
	MinMCPDailyResponseTokenCeiling = 10_000
	MaxMCPDailyResponseTokenCeiling = 500_000_000
)

// EffectivePolicy holds the resolved runtime policy values applied to a repository, spec, or run.
type EffectivePolicy struct {
	DefaultEnforcementMode        string  `json:"default_enforcement_mode"`
	SLADays                       int     `json:"sla_days"`
	SLAEscalationTeamHours        int     `json:"sla_escalation_team_hours"`
	SLAEscalationEMHours          int     `json:"sla_escalation_em_hours"`
	StaleSpecRetireDays           int     `json:"stale_spec_retire_days"`
	BurnInRuns                    int     `json:"burn_in_runs"`
	RecoveryPassThreshold         int     `json:"recovery_pass_threshold"`
	HeartbeatIntervalHours        int     `json:"heartbeat_interval_hours"`
	AutoUnquarantineAfterBurnIn   bool    `json:"auto_unquarantine_after_burnin"`
	DriftBlocksCI                 bool    `json:"drift_blocks_ci"`
	MaxQuarantinedSpecs           int     `json:"max_quarantined_specs"`
	AutoProposeEnabled            bool    `json:"auto_propose_enabled"`
	AutoProposeMinDistinctPRs     int     `json:"auto_propose_min_distinct_prs"`
	AutoProposeWindowHours        int     `json:"auto_propose_window_hours"`
	ProposalTTLHours              int     `json:"proposal_ttl_hours"`
	AIMonthlyTokenBudget          int     `json:"ai_monthly_token_budget"`
	AIDailyCostCapUSD             float64 `json:"ai_daily_cost_cap_usd"`
	MCPRecordRateLimitPer15m      int     `json:"mcp_record_rate_limit_per_15m"`
	MCPBundleMaxEstTokens         int     `json:"mcp_bundle_max_est_tokens"`
	MCPDailyResponseTokenCeiling  int     `json:"mcp_daily_response_token_ceiling"`
	AIAutoRevokeRunawayAgentToken bool    `json:"ai_auto_revoke_runaway_agent_token"`
	AgentsCannotSelfApprove       bool    `json:"agents_cannot_self_approve"`
	JiraDoneRequiresBurnIn        bool    `json:"jira_done_requires_burnin"`
}

// FieldProvenance records which configuration layer supplied a policy field,
// what the platform default was (when overridden), and any hard limit that clamped it.
type FieldProvenance struct {
	Source       string `json:"source"`
	Ref          string `json:"ref,omitempty"`
	DefaultValue any    `json:"default_value,omitempty"`
	ClampedBy    string `json:"clamped_by,omitempty"`
}

// ClampedField records a lower-layer policy override that was bounded by a platform or org hard limit.
type ClampedField struct {
	Key         string `json:"key"`
	Requested   any    `json:"requested"`
	Applied     any    `json:"applied"`
	LimitSource string `json:"limit_source"`
	Reason      string `json:"reason"`
}

// ResolvedPolicySnapshot is persisted on test_runs.resolved_policy and returned by
// GET /api/v1/repos/{id}/effective-policy and POST /api/v1/ingest/runs (Invariant #7).
type ResolvedPolicySnapshot struct {
	Effective            EffectivePolicy                   `json:"effective"`
	Provenance           map[string]FieldProvenance        `json:"provenance"`
	NonDefaultKeys       []string                          `json:"non_default_keys"`
	Clamped              []ClampedField                    `json:"clamped"`
	ConfigRevision       string                            `json:"config_revision,omitempty"`
	SpecOverridesApplied map[string]ResolvedPolicySnapshot `json:"spec_overrides_applied,omitempty"`
}

// HasSpecOverride reports whether any field in the snapshot came from a spec_override layer.
func (s ResolvedPolicySnapshot) HasSpecOverride() bool {
	for _, fp := range s.Provenance {
		if fp.Source == SourceSpecOverride {
			return true
		}
	}
	return false
}

// SpecMatchContext identifies a single spec for evaluating spec_override rules.
type SpecMatchContext struct {
	FilePath string
	Suite    string
	Variant  string
}

// SpecOverrideRule defines conditional policy overrides matching a spec selector
// (file_pattern glob, suite, and/or variant). Evaluated in order; later matching rules win.
type SpecOverrideRule struct {
	FilePattern                 string  `json:"file_pattern,omitempty" yaml:"file_pattern,omitempty"`
	Suite                       string  `json:"suite,omitempty" yaml:"suite,omitempty"`
	Variant                     string  `json:"variant,omitempty" yaml:"variant,omitempty"`
	DefaultEnforcementMode      *string `json:"default_enforcement_mode,omitempty" yaml:"default_enforcement_mode,omitempty"`
	SLADays                     *int    `json:"sla_days,omitempty" yaml:"sla_days,omitempty"`
	SLAEscalationTeamHours      *int    `json:"sla_escalation_team_hours,omitempty" yaml:"sla_escalation_team_hours,omitempty"`
	SLAEscalationEMHours        *int    `json:"sla_escalation_em_hours,omitempty" yaml:"sla_escalation_em_hours,omitempty"`
	StaleSpecRetireDays         *int    `json:"stale_spec_retire_days,omitempty" yaml:"stale_spec_retire_days,omitempty"`
	BurnInRuns                  *int    `json:"burn_in_runs,omitempty" yaml:"burn_in_runs,omitempty"`
	RecoveryPassThreshold       *int    `json:"recovery_pass_threshold,omitempty" yaml:"recovery_pass_threshold,omitempty"`
	HeartbeatIntervalHours      *int    `json:"heartbeat_interval_hours,omitempty" yaml:"heartbeat_interval_hours,omitempty"`
	AutoUnquarantineAfterBurnIn *bool   `json:"auto_unquarantine_after_burnin,omitempty" yaml:"auto_unquarantine_after_burnin,omitempty"`
	DriftBlocksCI               *bool   `json:"drift_blocks_ci,omitempty" yaml:"drift_blocks_ci,omitempty"`
	AutoProposeEnabled          *bool   `json:"auto_propose_enabled,omitempty" yaml:"auto_propose_enabled,omitempty"`
	AutoProposeMinDistinctPRs   *int    `json:"auto_propose_min_distinct_prs,omitempty" yaml:"auto_propose_min_distinct_prs,omitempty"`
	AutoProposeWindowHours      *int    `json:"auto_propose_window_hours,omitempty" yaml:"auto_propose_window_hours,omitempty"`
	ProposalTTLHours            *int    `json:"proposal_ttl_hours,omitempty" yaml:"proposal_ttl_hours,omitempty"`
}

// Overrides represents an optional sparse policy layer (org, repo, or spec).
type Overrides struct {
	ConfigRevision                string             `json:"config_revision,omitempty" yaml:"config_revision,omitempty"`
	DefaultEnforcementMode        *string            `json:"default_enforcement_mode,omitempty" yaml:"default_enforcement_mode,omitempty"`
	SLADays                       *int               `json:"sla_days,omitempty" yaml:"sla_days,omitempty"`
	SLAEscalationTeamHours        *int               `json:"sla_escalation_team_hours,omitempty" yaml:"sla_escalation_team_hours,omitempty"`
	SLAEscalationEMHours          *int               `json:"sla_escalation_em_hours,omitempty" yaml:"sla_escalation_em_hours,omitempty"`
	StaleSpecRetireDays           *int               `json:"stale_spec_retire_days,omitempty" yaml:"stale_spec_retire_days,omitempty"`
	BurnInRuns                    *int               `json:"burn_in_runs,omitempty" yaml:"burn_in_runs,omitempty"`
	RecoveryPassThreshold         *int               `json:"recovery_pass_threshold,omitempty" yaml:"recovery_pass_threshold,omitempty"`
	HeartbeatIntervalHours        *int               `json:"heartbeat_interval_hours,omitempty" yaml:"heartbeat_interval_hours,omitempty"`
	AutoUnquarantineAfterBurnIn   *bool              `json:"auto_unquarantine_after_burnin,omitempty" yaml:"auto_unquarantine_after_burnin,omitempty"`
	DriftBlocksCI                 *bool              `json:"drift_blocks_ci,omitempty" yaml:"drift_blocks_ci,omitempty"`
	MaxQuarantinedSpecs           *int               `json:"max_quarantined_specs,omitempty" yaml:"max_quarantined_specs,omitempty"`
	AutoProposeEnabled            *bool              `json:"auto_propose_enabled,omitempty" yaml:"auto_propose_enabled,omitempty"`
	AutoProposeMinDistinctPRs     *int               `json:"auto_propose_min_distinct_prs,omitempty" yaml:"auto_propose_min_distinct_prs,omitempty"`
	AutoProposeWindowHours        *int               `json:"auto_propose_window_hours,omitempty" yaml:"auto_propose_window_hours,omitempty"`
	ProposalTTLHours              *int               `json:"proposal_ttl_hours,omitempty" yaml:"proposal_ttl_hours,omitempty"`
	AIMonthlyTokenBudget          *int               `json:"ai_monthly_token_budget,omitempty" yaml:"ai_monthly_token_budget,omitempty"`
	AIDailyCostCapUSD             *float64           `json:"ai_daily_cost_cap_usd,omitempty" yaml:"ai_daily_cost_cap_usd,omitempty"`
	MCPRecordRateLimitPer15m      *int               `json:"mcp_record_rate_limit_per_15m,omitempty" yaml:"mcp_record_rate_limit_per_15m,omitempty"`
	MCPBundleMaxEstTokens         *int               `json:"mcp_bundle_max_est_tokens,omitempty" yaml:"mcp_bundle_max_est_tokens,omitempty"`
	MCPDailyResponseTokenCeiling  *int               `json:"mcp_daily_response_token_ceiling,omitempty" yaml:"mcp_daily_response_token_ceiling,omitempty"`
	AIAutoRevokeRunawayAgentToken *bool              `json:"ai_auto_revoke_runaway_agent_token,omitempty" yaml:"ai_auto_revoke_runaway_agent_token,omitempty"`
	AgentsCannotSelfApprove       *bool              `json:"agents_cannot_self_approve,omitempty" yaml:"agents_cannot_self_approve,omitempty"`
	JiraDoneRequiresBurnIn        *bool              `json:"jira_done_requires_burnin,omitempty" yaml:"jira_done_requires_burnin,omitempty"`
	SpecOverrides                 []SpecOverrideRule `json:"spec_overrides,omitempty" yaml:"spec_overrides,omitempty"`

	// Optional org-level hard ceilings (ignored on lower layers).
	HardMaxSLADays             *int `json:"hard_max_sla_days,omitempty" yaml:"hard_max_sla_days,omitempty"`
	HardMaxQuarantinedSpecsCap *int `json:"hard_max_quarantined_specs,omitempty" yaml:"hard_max_quarantined_specs,omitempty"`
	HardMaxStaleRetireDays     *int `json:"hard_max_stale_retire_days,omitempty" yaml:"hard_max_stale_retire_days,omitempty"`
	HardMaxDailyAgentTokens    *int `json:"hard_max_daily_agent_tokens,omitempty" yaml:"hard_max_daily_agent_tokens,omitempty"`
}

// Layer represents one named override layer in the deterministic precedence stack.
type Layer struct {
	Source    string
	Ref       string
	Overrides Overrides
}

// PlatformDefaults returns the safe, zero-config Day-1 policy defaults.
func PlatformDefaults() EffectivePolicy {
	return EffectivePolicy{
		DefaultEnforcementMode:        ModeSoftFail,
		SLADays:                       14,
		SLAEscalationTeamHours:        48,
		SLAEscalationEMHours:          120,
		StaleSpecRetireDays:           30,
		BurnInRuns:                    10,
		RecoveryPassThreshold:         3,
		HeartbeatIntervalHours:        24,
		AutoUnquarantineAfterBurnIn:   false,
		DriftBlocksCI:                 false,
		MaxQuarantinedSpecs:           25,
		AutoProposeEnabled:            true,
		AutoProposeMinDistinctPRs:     2,
		AutoProposeWindowHours:        72,
		ProposalTTLHours:              72,
		AIMonthlyTokenBudget:          5_000_000,
		AIDailyCostCapUSD:             25.0,
		MCPRecordRateLimitPer15m:      15,
		MCPBundleMaxEstTokens:         8_000,
		MCPDailyResponseTokenCeiling:  2_000_000,
		AIAutoRevokeRunawayAgentToken: false,
		AgentsCannotSelfApprove:       true,
		JiraDoneRequiresBurnIn:        true,
	}
}

// ParseOverrides decodes sparse JSON policy overrides (empty/null JSON returns zero Overrides).
func ParseOverrides(raw []byte) Overrides {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return Overrides{}
	}
	var o Overrides
	if err := json.Unmarshal(raw, &o); err != nil {
		// Fail safely back to defaults if stored JSON contains unrecognized shape.
		return Overrides{}
	}
	return o
}

// Resolve merges policy strictly in deterministic precedence order:
//
//	platform_default -> org_policy -> repo_config -> spec_override
//
// bounded by non-overridable platform and org hard limits, recording full per-field provenance.
func Resolve(orgRaw []byte, orgRef string, repoRaw []byte, repoRef string, specOverrides *Overrides) ResolvedPolicySnapshot {
	orgOv := ParseOverrides(orgRaw)
	repoOv := ParseOverrides(repoRaw)

	layers := []Layer{
		{Source: SourceOrgPolicy, Ref: orgRef, Overrides: orgOv},
		{Source: SourceRepoConfig, Ref: repoRef, Overrides: repoOv},
	}
	if specOverrides != nil {
		layers = append(layers, Layer{
			Source:    SourceSpecOverride,
			Ref:       "spec_override",
			Overrides: *specOverrides,
		})
	}
	return resolveLayers(orgOv, orgRef, layers)
}

// ResolveForSpec merges policy in deterministic precedence order including any matching
// spec_overrides rules defined on org_policy and repo_config for the given spec context.
func ResolveForSpec(orgRaw []byte, orgRef string, repoRaw []byte, repoRef string, specCtx *SpecMatchContext) ResolvedPolicySnapshot {
	orgOv := ParseOverrides(orgRaw)
	repoOv := ParseOverrides(repoRaw)

	layers := []Layer{
		{Source: SourceOrgPolicy, Ref: orgRef, Overrides: orgOv},
		{Source: SourceRepoConfig, Ref: repoRef, Overrides: repoOv},
	}
	if specCtx != nil {
		for idx, rule := range orgOv.SpecOverrides {
			if rule.Matches(*specCtx) {
				layers = append(layers, Layer{
					Source:    SourceSpecOverride,
					Ref:       fmt.Sprintf("%s:spec_overrides[%d]", orgRef, idx),
					Overrides: rule.toOverrides(),
				})
			}
		}
		for idx, rule := range repoOv.SpecOverrides {
			if rule.Matches(*specCtx) {
				layers = append(layers, Layer{
					Source:    SourceSpecOverride,
					Ref:       fmt.Sprintf("%s:spec_overrides[%d]", repoRef, idx),
					Overrides: rule.toOverrides(),
				})
			}
		}
	}
	return resolveLayers(orgOv, orgRef, layers)
}

func (r SpecOverrideRule) toOverrides() Overrides {
	return Overrides{
		DefaultEnforcementMode:      r.DefaultEnforcementMode,
		SLADays:                     r.SLADays,
		SLAEscalationTeamHours:      r.SLAEscalationTeamHours,
		SLAEscalationEMHours:        r.SLAEscalationEMHours,
		StaleSpecRetireDays:         r.StaleSpecRetireDays,
		BurnInRuns:                  r.BurnInRuns,
		RecoveryPassThreshold:       r.RecoveryPassThreshold,
		HeartbeatIntervalHours:      r.HeartbeatIntervalHours,
		AutoUnquarantineAfterBurnIn: r.AutoUnquarantineAfterBurnIn,
		DriftBlocksCI:               r.DriftBlocksCI,
		AutoProposeEnabled:          r.AutoProposeEnabled,
		AutoProposeMinDistinctPRs:   r.AutoProposeMinDistinctPRs,
		AutoProposeWindowHours:      r.AutoProposeWindowHours,
		ProposalTTLHours:            r.ProposalTTLHours,
	}
}

// Matches reports whether a SpecOverrideRule applies to ctx.
func (r SpecOverrideRule) Matches(ctx SpecMatchContext) bool {
	hasSelector := false
	if pat := strings.TrimSpace(r.FilePattern); pat != "" {
		hasSelector = true
		if !MatchGlob(pat, ctx.FilePath) {
			return false
		}
	}
	if suite := strings.TrimSpace(r.Suite); suite != "" {
		hasSelector = true
		if !strings.EqualFold(suite, strings.TrimSpace(ctx.Suite)) {
			return false
		}
	}
	if variant := strings.TrimSpace(r.Variant); variant != "" {
		hasSelector = true
		if variant != "*" && !strings.EqualFold(variant, strings.TrimSpace(ctx.Variant)) {
			return false
		}
	}
	return hasSelector
}

func resolveLayers(orgOv Overrides, orgRef string, layers []Layer) ResolvedPolicySnapshot {
	defaults := PlatformDefaults()
	eff := defaults

	prov := map[string]FieldProvenance{
		"default_enforcement_mode":           {Source: SourcePlatformDefault},
		"sla_days":                           {Source: SourcePlatformDefault},
		"sla_escalation_team_hours":          {Source: SourcePlatformDefault},
		"sla_escalation_em_hours":            {Source: SourcePlatformDefault},
		"stale_spec_retire_days":             {Source: SourcePlatformDefault},
		"burn_in_runs":                       {Source: SourcePlatformDefault},
		"recovery_pass_threshold":            {Source: SourcePlatformDefault},
		"heartbeat_interval_hours":           {Source: SourcePlatformDefault},
		"auto_unquarantine_after_burnin":     {Source: SourcePlatformDefault},
		"drift_blocks_ci":                    {Source: SourcePlatformDefault},
		"max_quarantined_specs":              {Source: SourcePlatformDefault},
		"auto_propose_enabled":               {Source: SourcePlatformDefault},
		"auto_propose_min_distinct_prs":      {Source: SourcePlatformDefault},
		"auto_propose_window_hours":          {Source: SourcePlatformDefault},
		"proposal_ttl_hours":                 {Source: SourcePlatformDefault},
		"ai_monthly_token_budget":            {Source: SourcePlatformDefault},
		"ai_daily_cost_cap_usd":              {Source: SourcePlatformDefault},
		"mcp_record_rate_limit_per_15m":      {Source: SourcePlatformDefault},
		"mcp_bundle_max_est_tokens":          {Source: SourcePlatformDefault},
		"mcp_daily_response_token_ceiling":   {Source: SourcePlatformDefault},
		"ai_auto_revoke_runaway_agent_token": {Source: SourcePlatformDefault},
		"agents_cannot_self_approve":         {Source: SourcePlatformDefault},
		"jira_done_requires_burnin":          {Source: SourcePlatformDefault},
	}

	clamped := make([]ClampedField, 0)
	configRevision := ""

	// Effective hard ceilings (platform ceiling, optionally tightened by org policy).
	maxSLA := MaxSLADays
	maxSLASource := "platform_hard_limit"
	if orgOv.HardMaxSLADays != nil && *orgOv.HardMaxSLADays >= MinSLADays && *orgOv.HardMaxSLADays < maxSLA {
		maxSLA = *orgOv.HardMaxSLADays
		maxSLASource = "org_hard_limit"
	}

	maxSpecs := MaxMaxQuarantinedSpecs
	maxSpecsSource := "platform_hard_limit"
	if orgOv.HardMaxQuarantinedSpecsCap != nil && *orgOv.HardMaxQuarantinedSpecsCap >= MinMaxQuarantinedSpecs && *orgOv.HardMaxQuarantinedSpecsCap < maxSpecs {
		maxSpecs = *orgOv.HardMaxQuarantinedSpecsCap
		maxSpecsSource = "org_hard_limit"
	}

	maxStale := MaxStaleSpecRetireDays
	maxStaleSource := "platform_hard_limit"
	if orgOv.HardMaxStaleRetireDays != nil && *orgOv.HardMaxStaleRetireDays >= MinStaleSpecRetireDays && *orgOv.HardMaxStaleRetireDays < maxStale {
		maxStale = *orgOv.HardMaxStaleRetireDays
		maxStaleSource = "org_hard_limit"
	}

	maxDailyAgentTokens := MaxMCPDailyResponseTokenCeiling
	maxDailyAgentTokensSource := "platform_hard_limit"
	if orgOv.HardMaxDailyAgentTokens != nil && *orgOv.HardMaxDailyAgentTokens >= MinMCPDailyResponseTokenCeiling && *orgOv.HardMaxDailyAgentTokens < maxDailyAgentTokens {
		maxDailyAgentTokens = *orgOv.HardMaxDailyAgentTokens
		maxDailyAgentTokensSource = "org_hard_limit"
	}

	for _, layer := range layers {
		ov := layer.Overrides
		if strings.TrimSpace(ov.ConfigRevision) != "" {
			configRevision = strings.TrimSpace(ov.ConfigRevision)
		}

		if ov.DefaultEnforcementMode != nil {
			mode := strings.TrimSpace(*ov.DefaultEnforcementMode)
			if mode == ModeSoftFail || mode == ModeSkip {
				eff.DefaultEnforcementMode = mode
				prov["default_enforcement_mode"] = buildProvenance(layer.Source, layer.Ref, mode, defaults.DefaultEnforcementMode, "")
			}
		}

		if ov.SLADays != nil {
			req := *ov.SLADays
			applied, clampedBy := clampInt("sla_days", req, MinSLADays, maxSLA, maxSLASource, &clamped)
			eff.SLADays = applied
			prov["sla_days"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.SLADays, clampedBy)
		}

		if ov.SLAEscalationTeamHours != nil {
			req := *ov.SLAEscalationTeamHours
			applied, clampedBy := clampInt("sla_escalation_team_hours", req, MinSLAEscalationTeamHours, MaxSLAEscalationTeamHours, "platform_hard_limit", &clamped)
			eff.SLAEscalationTeamHours = applied
			prov["sla_escalation_team_hours"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.SLAEscalationTeamHours, clampedBy)
		}

		if ov.SLAEscalationEMHours != nil {
			req := *ov.SLAEscalationEMHours
			applied, clampedBy := clampInt("sla_escalation_em_hours", req, MinSLAEscalationEMHours, MaxSLAEscalationEMHours, "platform_hard_limit", &clamped)
			eff.SLAEscalationEMHours = applied
			prov["sla_escalation_em_hours"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.SLAEscalationEMHours, clampedBy)
		}

		if ov.StaleSpecRetireDays != nil {
			req := *ov.StaleSpecRetireDays
			applied, clampedBy := clampInt("stale_spec_retire_days", req, MinStaleSpecRetireDays, maxStale, maxStaleSource, &clamped)
			eff.StaleSpecRetireDays = applied
			prov["stale_spec_retire_days"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.StaleSpecRetireDays, clampedBy)
		}

		if ov.BurnInRuns != nil {
			req := *ov.BurnInRuns
			applied, clampedBy := clampInt("burn_in_runs", req, MinBurnInRuns, MaxBurnInRuns, "platform_hard_limit", &clamped)
			eff.BurnInRuns = applied
			prov["burn_in_runs"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.BurnInRuns, clampedBy)
		}

		if ov.RecoveryPassThreshold != nil {
			req := *ov.RecoveryPassThreshold
			applied, clampedBy := clampInt("recovery_pass_threshold", req, MinRecoveryPassThreshold, MaxRecoveryPassThreshold, "platform_hard_limit", &clamped)
			eff.RecoveryPassThreshold = applied
			prov["recovery_pass_threshold"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.RecoveryPassThreshold, clampedBy)
		}

		if ov.HeartbeatIntervalHours != nil {
			req := *ov.HeartbeatIntervalHours
			applied, clampedBy := clampInt("heartbeat_interval_hours", req, MinHeartbeatIntervalHours, MaxHeartbeatIntervalHours, "platform_hard_limit", &clamped)
			eff.HeartbeatIntervalHours = applied
			prov["heartbeat_interval_hours"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.HeartbeatIntervalHours, clampedBy)
		}

		if ov.AutoUnquarantineAfterBurnIn != nil {
			v := *ov.AutoUnquarantineAfterBurnIn
			eff.AutoUnquarantineAfterBurnIn = v
			prov["auto_unquarantine_after_burnin"] = buildProvenance(layer.Source, layer.Ref, v, defaults.AutoUnquarantineAfterBurnIn, "")
		}

		if ov.DriftBlocksCI != nil {
			v := *ov.DriftBlocksCI
			eff.DriftBlocksCI = v
			prov["drift_blocks_ci"] = buildProvenance(layer.Source, layer.Ref, v, defaults.DriftBlocksCI, "")
		}

		if ov.MaxQuarantinedSpecs != nil {
			req := *ov.MaxQuarantinedSpecs
			applied, clampedBy := clampInt("max_quarantined_specs", req, MinMaxQuarantinedSpecs, maxSpecs, maxSpecsSource, &clamped)
			eff.MaxQuarantinedSpecs = applied
			prov["max_quarantined_specs"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.MaxQuarantinedSpecs, clampedBy)
		}

		if ov.AutoProposeEnabled != nil {
			v := *ov.AutoProposeEnabled
			eff.AutoProposeEnabled = v
			prov["auto_propose_enabled"] = buildProvenance(layer.Source, layer.Ref, v, defaults.AutoProposeEnabled, "")
		}

		if ov.AutoProposeMinDistinctPRs != nil {
			req := *ov.AutoProposeMinDistinctPRs
			applied, clampedBy := clampInt("auto_propose_min_distinct_prs", req, MinAutoProposeMinDistinctPRs, MaxAutoProposeMinDistinctPRs, "platform_hard_limit", &clamped)
			eff.AutoProposeMinDistinctPRs = applied
			prov["auto_propose_min_distinct_prs"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.AutoProposeMinDistinctPRs, clampedBy)
		}

		if ov.AutoProposeWindowHours != nil {
			req := *ov.AutoProposeWindowHours
			applied, clampedBy := clampInt("auto_propose_window_hours", req, MinAutoProposeWindowHours, MaxAutoProposeWindowHours, "platform_hard_limit", &clamped)
			eff.AutoProposeWindowHours = applied
			prov["auto_propose_window_hours"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.AutoProposeWindowHours, clampedBy)
		}

		if ov.ProposalTTLHours != nil {
			req := *ov.ProposalTTLHours
			applied, clampedBy := clampInt("proposal_ttl_hours", req, MinProposalTTLHours, MaxProposalTTLHours, "platform_hard_limit", &clamped)
			eff.ProposalTTLHours = applied
			prov["proposal_ttl_hours"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.ProposalTTLHours, clampedBy)
		}

		if ov.AIMonthlyTokenBudget != nil {
			req := *ov.AIMonthlyTokenBudget
			applied, clampedBy := clampInt("ai_monthly_token_budget", req, MinAIMonthlyTokenBudget, MaxAIMonthlyTokenBudget, "platform_hard_limit", &clamped)
			eff.AIMonthlyTokenBudget = applied
			prov["ai_monthly_token_budget"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.AIMonthlyTokenBudget, clampedBy)
		}

		if ov.AIDailyCostCapUSD != nil {
			req := *ov.AIDailyCostCapUSD
			applied, clampedBy := clampFloat("ai_daily_cost_cap_usd", req, MinAIDailyCostCapUSD, MaxAIDailyCostCapUSD, "platform_hard_limit", &clamped)
			eff.AIDailyCostCapUSD = applied
			prov["ai_daily_cost_cap_usd"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.AIDailyCostCapUSD, clampedBy)
		}

		if ov.MCPRecordRateLimitPer15m != nil {
			req := *ov.MCPRecordRateLimitPer15m
			applied, clampedBy := clampInt("mcp_record_rate_limit_per_15m", req, MinMCPRecordRateLimitPer15m, MaxMCPRecordRateLimitPer15m, "platform_hard_limit", &clamped)
			eff.MCPRecordRateLimitPer15m = applied
			prov["mcp_record_rate_limit_per_15m"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.MCPRecordRateLimitPer15m, clampedBy)
		}

		if ov.MCPBundleMaxEstTokens != nil {
			req := *ov.MCPBundleMaxEstTokens
			applied, clampedBy := clampInt("mcp_bundle_max_est_tokens", req, MinMCPBundleMaxEstTokens, MaxMCPBundleMaxEstTokens, "platform_hard_limit", &clamped)
			eff.MCPBundleMaxEstTokens = applied
			prov["mcp_bundle_max_est_tokens"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.MCPBundleMaxEstTokens, clampedBy)
		}

		if ov.MCPDailyResponseTokenCeiling != nil {
			req := *ov.MCPDailyResponseTokenCeiling
			applied, clampedBy := clampInt("mcp_daily_response_token_ceiling", req, MinMCPDailyResponseTokenCeiling, maxDailyAgentTokens, maxDailyAgentTokensSource, &clamped)
			eff.MCPDailyResponseTokenCeiling = applied
			prov["mcp_daily_response_token_ceiling"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.MCPDailyResponseTokenCeiling, clampedBy)
		}

		if ov.AIAutoRevokeRunawayAgentToken != nil {
			v := *ov.AIAutoRevokeRunawayAgentToken
			eff.AIAutoRevokeRunawayAgentToken = v
			prov["ai_auto_revoke_runaway_agent_token"] = buildProvenance(layer.Source, layer.Ref, v, defaults.AIAutoRevokeRunawayAgentToken, "")
		}

		// Hard non-overridable safety invariants (#14 & #15):
		if ov.AgentsCannotSelfApprove != nil && !*ov.AgentsCannotSelfApprove {
			eff.AgentsCannotSelfApprove = true
			clamped = append(clamped, ClampedField{
				Key:         "agents_cannot_self_approve",
				Requested:   false,
				Applied:     true,
				LimitSource: "platform_hard_limit",
				Reason:      "Invariant #15: agent principals can never self-approve quarantines",
			})
			prov["agents_cannot_self_approve"] = FieldProvenance{
				Source:    SourcePlatformDefault,
				ClampedBy: "platform_hard_limit",
			}
		}

		if ov.JiraDoneRequiresBurnIn != nil && !*ov.JiraDoneRequiresBurnIn {
			eff.JiraDoneRequiresBurnIn = true
			clamped = append(clamped, ClampedField{
				Key:         "jira_done_requires_burnin",
				Requested:   false,
				Applied:     true,
				LimitSource: "platform_hard_limit",
				Reason:      "Invariant #14: closing Jira always requires Burn-In verification before unquarantine",
			})
			prov["jira_done_requires_burnin"] = FieldProvenance{
				Source:    SourcePlatformDefault,
				ClampedBy: "platform_hard_limit",
			}
		}
	}

	// Ensure EM escalation threshold strictly follows Team escalation threshold.
	if eff.SLAEscalationEMHours <= eff.SLAEscalationTeamHours {
		prev := eff.SLAEscalationEMHours
		applied := eff.SLAEscalationTeamHours + 24
		if applied > MaxSLAEscalationEMHours {
			applied = MaxSLAEscalationEMHours
		}
		eff.SLAEscalationEMHours = applied
		clamped = append(clamped, ClampedField{
			Key:         "sla_escalation_em_hours",
			Requested:   prev,
			Applied:     applied,
			LimitSource: "platform_hard_limit",
			Reason:      fmt.Sprintf("sla_escalation_em_hours must exceed sla_escalation_team_hours (%d)", eff.SLAEscalationTeamHours),
		})
		cur := prov["sla_escalation_em_hours"]
		cur.ClampedBy = "platform_hard_limit"
		if applied != defaults.SLAEscalationEMHours {
			cur.DefaultValue = defaults.SLAEscalationEMHours
		}
		prov["sla_escalation_em_hours"] = cur
	}

	// Apply org/platform hard ceilings even to inherited defaults when no explicit override was set.
	if eff.SLADays > maxSLA {
		prev := eff.SLADays
		eff.SLADays = maxSLA
		clamped = append(clamped, ClampedField{
			Key:         "sla_days",
			Requested:   prev,
			Applied:     maxSLA,
			LimitSource: maxSLASource,
			Reason:      fmt.Sprintf("inherited sla_days exceeds hard ceiling %d", maxSLA),
		})
		prov["sla_days"] = buildProvenance(SourceOrgPolicy, orgRef, maxSLA, defaults.SLADays, maxSLASource)
	}
	if eff.MaxQuarantinedSpecs > maxSpecs {
		prev := eff.MaxQuarantinedSpecs
		eff.MaxQuarantinedSpecs = maxSpecs
		clamped = append(clamped, ClampedField{
			Key:         "max_quarantined_specs",
			Requested:   prev,
			Applied:     maxSpecs,
			LimitSource: maxSpecsSource,
			Reason:      fmt.Sprintf("inherited max_quarantined_specs exceeds hard ceiling %d", maxSpecs),
		})
		prov["max_quarantined_specs"] = buildProvenance(SourceOrgPolicy, orgRef, maxSpecs, defaults.MaxQuarantinedSpecs, maxSpecsSource)
	}
	if eff.StaleSpecRetireDays > maxStale {
		prev := eff.StaleSpecRetireDays
		eff.StaleSpecRetireDays = maxStale
		clamped = append(clamped, ClampedField{
			Key:         "stale_spec_retire_days",
			Requested:   prev,
			Applied:     maxStale,
			LimitSource: maxStaleSource,
			Reason:      fmt.Sprintf("inherited stale_spec_retire_days exceeds hard ceiling %d", maxStale),
		})
		prov["stale_spec_retire_days"] = buildProvenance(SourceOrgPolicy, orgRef, maxStale, defaults.StaleSpecRetireDays, maxStaleSource)
	}
	if eff.MCPDailyResponseTokenCeiling > maxDailyAgentTokens {
		prev := eff.MCPDailyResponseTokenCeiling
		eff.MCPDailyResponseTokenCeiling = maxDailyAgentTokens
		clamped = append(clamped, ClampedField{
			Key:         "mcp_daily_response_token_ceiling",
			Requested:   prev,
			Applied:     maxDailyAgentTokens,
			LimitSource: maxDailyAgentTokensSource,
			Reason:      fmt.Sprintf("inherited mcp_daily_response_token_ceiling exceeds hard ceiling %d", maxDailyAgentTokens),
		})
		prov["mcp_daily_response_token_ceiling"] = buildProvenance(SourceOrgPolicy, orgRef, maxDailyAgentTokens, defaults.MCPDailyResponseTokenCeiling, maxDailyAgentTokensSource)
	}

	nonDefault := make([]string, 0)
	if eff.DefaultEnforcementMode != defaults.DefaultEnforcementMode {
		nonDefault = append(nonDefault, "default_enforcement_mode")
	}
	if eff.SLADays != defaults.SLADays {
		nonDefault = append(nonDefault, "sla_days")
	}
	if eff.SLAEscalationTeamHours != defaults.SLAEscalationTeamHours {
		nonDefault = append(nonDefault, "sla_escalation_team_hours")
	}
	if eff.SLAEscalationEMHours != defaults.SLAEscalationEMHours {
		nonDefault = append(nonDefault, "sla_escalation_em_hours")
	}
	if eff.StaleSpecRetireDays != defaults.StaleSpecRetireDays {
		nonDefault = append(nonDefault, "stale_spec_retire_days")
	}
	if eff.BurnInRuns != defaults.BurnInRuns {
		nonDefault = append(nonDefault, "burn_in_runs")
	}
	if eff.RecoveryPassThreshold != defaults.RecoveryPassThreshold {
		nonDefault = append(nonDefault, "recovery_pass_threshold")
	}
	if eff.HeartbeatIntervalHours != defaults.HeartbeatIntervalHours {
		nonDefault = append(nonDefault, "heartbeat_interval_hours")
	}
	if eff.AutoUnquarantineAfterBurnIn != defaults.AutoUnquarantineAfterBurnIn {
		nonDefault = append(nonDefault, "auto_unquarantine_after_burnin")
	}
	if eff.DriftBlocksCI != defaults.DriftBlocksCI {
		nonDefault = append(nonDefault, "drift_blocks_ci")
	}
	if eff.MaxQuarantinedSpecs != defaults.MaxQuarantinedSpecs {
		nonDefault = append(nonDefault, "max_quarantined_specs")
	}
	if eff.AutoProposeEnabled != defaults.AutoProposeEnabled {
		nonDefault = append(nonDefault, "auto_propose_enabled")
	}
	if eff.AutoProposeMinDistinctPRs != defaults.AutoProposeMinDistinctPRs {
		nonDefault = append(nonDefault, "auto_propose_min_distinct_prs")
	}
	if eff.AutoProposeWindowHours != defaults.AutoProposeWindowHours {
		nonDefault = append(nonDefault, "auto_propose_window_hours")
	}
	if eff.ProposalTTLHours != defaults.ProposalTTLHours {
		nonDefault = append(nonDefault, "proposal_ttl_hours")
	}
	if eff.AIMonthlyTokenBudget != defaults.AIMonthlyTokenBudget {
		nonDefault = append(nonDefault, "ai_monthly_token_budget")
	}
	if eff.AIDailyCostCapUSD != defaults.AIDailyCostCapUSD {
		nonDefault = append(nonDefault, "ai_daily_cost_cap_usd")
	}
	if eff.MCPRecordRateLimitPer15m != defaults.MCPRecordRateLimitPer15m {
		nonDefault = append(nonDefault, "mcp_record_rate_limit_per_15m")
	}
	if eff.MCPBundleMaxEstTokens != defaults.MCPBundleMaxEstTokens {
		nonDefault = append(nonDefault, "mcp_bundle_max_est_tokens")
	}
	if eff.MCPDailyResponseTokenCeiling != defaults.MCPDailyResponseTokenCeiling {
		nonDefault = append(nonDefault, "mcp_daily_response_token_ceiling")
	}
	if eff.AIAutoRevokeRunawayAgentToken != defaults.AIAutoRevokeRunawayAgentToken {
		nonDefault = append(nonDefault, "ai_auto_revoke_runaway_agent_token")
	}
	sort.Strings(nonDefault)

	return ResolvedPolicySnapshot{
		Effective:      eff,
		Provenance:     prov,
		NonDefaultKeys: nonDefault,
		Clamped:        clamped,
		ConfigRevision: configRevision,
	}
}

func clampInt(key string, req, minVal, maxVal int, maxSource string, clamped *[]ClampedField) (int, string) {
	if req < minVal {
		*clamped = append(*clamped, ClampedField{
			Key:         key,
			Requested:   req,
			Applied:     minVal,
			LimitSource: "platform_hard_limit",
			Reason:      fmt.Sprintf("%s must be >= %d", key, minVal),
		})
		return minVal, "platform_hard_limit"
	}
	if req > maxVal {
		*clamped = append(*clamped, ClampedField{
			Key:         key,
			Requested:   req,
			Applied:     maxVal,
			LimitSource: maxSource,
			Reason:      fmt.Sprintf("%s exceeds hard ceiling %d", key, maxVal),
		})
		return maxVal, maxSource
	}
	return req, ""
}

func clampFloat(key string, req, minVal, maxVal float64, maxSource string, clamped *[]ClampedField) (float64, string) {
	if req < minVal {
		*clamped = append(*clamped, ClampedField{
			Key:         key,
			Requested:   req,
			Applied:     minVal,
			LimitSource: "platform_hard_limit",
			Reason:      fmt.Sprintf("%s must be >= %.2f", key, minVal),
		})
		return minVal, "platform_hard_limit"
	}
	if req > maxVal {
		*clamped = append(*clamped, ClampedField{
			Key:         key,
			Requested:   req,
			Applied:     maxVal,
			LimitSource: maxSource,
			Reason:      fmt.Sprintf("%s exceeds hard ceiling %.2f", key, maxVal),
		})
		return maxVal, maxSource
	}
	return req, ""
}

func buildProvenance(source, ref string, applied, defaultVal any, clampedBy string) FieldProvenance {
	p := FieldProvenance{
		Source:    source,
		Ref:       ref,
		ClampedBy: clampedBy,
	}
	if applied != defaultVal {
		p.DefaultValue = defaultVal
	}
	return p
}
