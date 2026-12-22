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
	MinSLADays                = 1
	MaxSLADays                = 90
	MinBurnInRuns             = 1
	MaxBurnInRuns             = 50
	MinRecoveryPassThreshold  = 1
	MaxRecoveryPassThreshold  = 20
	MinHeartbeatIntervalHours = 1
	MaxHeartbeatIntervalHours = 168
	MinMaxQuarantinedSpecs    = 1
	MaxMaxQuarantinedSpecs    = 500
)

// EffectivePolicy holds the resolved runtime policy values applied to a repository or run.
type EffectivePolicy struct {
	DefaultEnforcementMode      string `json:"default_enforcement_mode"`
	SLADays                     int    `json:"sla_days"`
	BurnInRuns                  int    `json:"burn_in_runs"`
	RecoveryPassThreshold       int    `json:"recovery_pass_threshold"`
	HeartbeatIntervalHours      int    `json:"heartbeat_interval_hours"`
	AutoUnquarantineAfterBurnIn bool   `json:"auto_unquarantine_after_burnin"`
	DriftBlocksCI               bool   `json:"drift_blocks_ci"`
	MaxQuarantinedSpecs         int    `json:"max_quarantined_specs"`
	AgentsCannotSelfApprove     bool   `json:"agents_cannot_self_approve"`
	JiraDoneRequiresBurnIn      bool   `json:"jira_done_requires_burnin"`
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
	Effective      EffectivePolicy            `json:"effective"`
	Provenance     map[string]FieldProvenance `json:"provenance"`
	NonDefaultKeys []string                   `json:"non_default_keys"`
	Clamped        []ClampedField             `json:"clamped"`
	ConfigRevision string                     `json:"config_revision,omitempty"`
}

// Overrides represents an optional sparse policy layer (org, repo, or spec).
type Overrides struct {
	ConfigRevision              string  `json:"config_revision,omitempty"`
	DefaultEnforcementMode      *string `json:"default_enforcement_mode,omitempty"`
	SLADays                     *int    `json:"sla_days,omitempty"`
	BurnInRuns                  *int    `json:"burn_in_runs,omitempty"`
	RecoveryPassThreshold       *int    `json:"recovery_pass_threshold,omitempty"`
	HeartbeatIntervalHours      *int    `json:"heartbeat_interval_hours,omitempty"`
	AutoUnquarantineAfterBurnIn *bool   `json:"auto_unquarantine_after_burnin,omitempty"`
	DriftBlocksCI               *bool   `json:"drift_blocks_ci,omitempty"`
	MaxQuarantinedSpecs         *int    `json:"max_quarantined_specs,omitempty"`
	AgentsCannotSelfApprove     *bool   `json:"agents_cannot_self_approve,omitempty"`
	JiraDoneRequiresBurnIn      *bool   `json:"jira_done_requires_burnin,omitempty"`

	// Optional org-level hard ceilings (ignored on lower layers).
	HardMaxSLADays             *int `json:"hard_max_sla_days,omitempty"`
	HardMaxQuarantinedSpecsCap *int `json:"hard_max_quarantined_specs,omitempty"`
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
		DefaultEnforcementMode:      ModeSoftFail,
		SLADays:                     14,
		BurnInRuns:                  10,
		RecoveryPassThreshold:       3,
		HeartbeatIntervalHours:      24,
		AutoUnquarantineAfterBurnIn: false,
		DriftBlocksCI:               false,
		MaxQuarantinedSpecs:         25,
		AgentsCannotSelfApprove:     true,
		JiraDoneRequiresBurnIn:      true,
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

	defaults := PlatformDefaults()
	eff := defaults

	prov := map[string]FieldProvenance{
		"default_enforcement_mode":       {Source: SourcePlatformDefault},
		"sla_days":                       {Source: SourcePlatformDefault},
		"burn_in_runs":                   {Source: SourcePlatformDefault},
		"recovery_pass_threshold":        {Source: SourcePlatformDefault},
		"heartbeat_interval_hours":       {Source: SourcePlatformDefault},
		"auto_unquarantine_after_burnin": {Source: SourcePlatformDefault},
		"drift_blocks_ci":                {Source: SourcePlatformDefault},
		"max_quarantined_specs":          {Source: SourcePlatformDefault},
		"agents_cannot_self_approve":     {Source: SourcePlatformDefault},
		"jira_done_requires_burnin":      {Source: SourcePlatformDefault},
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
			applied := req
			clampedBy := ""
			if req < MinSLADays {
				applied = MinSLADays
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "sla_days",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("sla_days must be >= %d", MinSLADays),
				})
			} else if req > maxSLA {
				applied = maxSLA
				clampedBy = maxSLASource
				clamped = append(clamped, ClampedField{
					Key:         "sla_days",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("sla_days exceeds hard ceiling %d", maxSLA),
				})
			}
			eff.SLADays = applied
			prov["sla_days"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.SLADays, clampedBy)
		}

		if ov.BurnInRuns != nil {
			req := *ov.BurnInRuns
			applied := req
			clampedBy := ""
			if req < MinBurnInRuns {
				applied = MinBurnInRuns
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "burn_in_runs",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("burn_in_runs must be >= %d", MinBurnInRuns),
				})
			} else if req > MaxBurnInRuns {
				applied = MaxBurnInRuns
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "burn_in_runs",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("burn_in_runs exceeds hard ceiling %d", MaxBurnInRuns),
				})
			}
			eff.BurnInRuns = applied
			prov["burn_in_runs"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.BurnInRuns, clampedBy)
		}

		if ov.RecoveryPassThreshold != nil {
			req := *ov.RecoveryPassThreshold
			applied := req
			clampedBy := ""
			if req < MinRecoveryPassThreshold {
				applied = MinRecoveryPassThreshold
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "recovery_pass_threshold",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("recovery_pass_threshold must be >= %d", MinRecoveryPassThreshold),
				})
			} else if req > MaxRecoveryPassThreshold {
				applied = MaxRecoveryPassThreshold
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "recovery_pass_threshold",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("recovery_pass_threshold exceeds hard ceiling %d", MaxRecoveryPassThreshold),
				})
			}
			eff.RecoveryPassThreshold = applied
			prov["recovery_pass_threshold"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.RecoveryPassThreshold, clampedBy)
		}

		if ov.HeartbeatIntervalHours != nil {
			req := *ov.HeartbeatIntervalHours
			applied := req
			clampedBy := ""
			if req < MinHeartbeatIntervalHours {
				applied = MinHeartbeatIntervalHours
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "heartbeat_interval_hours",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("heartbeat_interval_hours must be >= %d", MinHeartbeatIntervalHours),
				})
			} else if req > MaxHeartbeatIntervalHours {
				applied = MaxHeartbeatIntervalHours
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "heartbeat_interval_hours",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("heartbeat_interval_hours exceeds hard ceiling %d", MaxHeartbeatIntervalHours),
				})
			}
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
			applied := req
			clampedBy := ""
			if req < MinMaxQuarantinedSpecs {
				applied = MinMaxQuarantinedSpecs
				clampedBy = "platform_hard_limit"
				clamped = append(clamped, ClampedField{
					Key:         "max_quarantined_specs",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("max_quarantined_specs must be >= %d", MinMaxQuarantinedSpecs),
				})
			} else if req > maxSpecs {
				applied = maxSpecs
				clampedBy = maxSpecsSource
				clamped = append(clamped, ClampedField{
					Key:         "max_quarantined_specs",
					Requested:   req,
					Applied:     applied,
					LimitSource: clampedBy,
					Reason:      fmt.Sprintf("max_quarantined_specs exceeds hard ceiling %d", maxSpecs),
				})
			}
			eff.MaxQuarantinedSpecs = applied
			prov["max_quarantined_specs"] = buildProvenance(layer.Source, layer.Ref, applied, defaults.MaxQuarantinedSpecs, clampedBy)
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

	nonDefault := make([]string, 0)
	if eff.DefaultEnforcementMode != defaults.DefaultEnforcementMode {
		nonDefault = append(nonDefault, "default_enforcement_mode")
	}
	if eff.SLADays != defaults.SLADays {
		nonDefault = append(nonDefault, "sla_days")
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
	sort.Strings(nonDefault)

	return ResolvedPolicySnapshot{
		Effective:      eff,
		Provenance:     prov,
		NonDefaultKeys: nonDefault,
		Clamped:        clamped,
		ConfigRevision: configRevision,
	}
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
