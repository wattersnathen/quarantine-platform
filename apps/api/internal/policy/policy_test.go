package policy

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestResolve_DefaultsWhenEmpty(t *testing.T) {
	snap := Resolve(nil, "org:1", nil, "repo:1", nil)
	if !reflect.DeepEqual(snap.Effective, PlatformDefaults()) {
		t.Fatalf("expected platform defaults, got %+v", snap.Effective)
	}
	if len(snap.NonDefaultKeys) != 0 {
		t.Fatalf("expected no non-default keys, got %v", snap.NonDefaultKeys)
	}
	if len(snap.Clamped) != 0 {
		t.Fatalf("expected no clamped fields, got %+v", snap.Clamped)
	}
	if snap.Provenance["sla_days"].Source != SourcePlatformDefault {
		t.Fatalf("expected platform_default provenance, got %+v", snap.Provenance["sla_days"])
	}
}

func TestResolve_PrecedenceAndHardLimitClamping(t *testing.T) {
	orgJSON := []byte(`{
		"sla_days": 21,
		"burn_in_runs": 8,
		"hard_max_sla_days": 30
	}`)
	repoJSON := []byte(`{
		"config_revision": "quarantine.yaml@a1b2c3d",
		"default_enforcement_mode": "skip",
		"sla_days": 60,
		"drift_blocks_ci": true,
		"agents_cannot_self_approve": false,
		"jira_done_requires_burnin": false
	}`)

	snap := Resolve(orgJSON, "org:acme", repoJSON, "repo:web", nil)

	if snap.Effective.DefaultEnforcementMode != ModeSkip {
		t.Fatalf("expected default_enforcement_mode=skip, got %s", snap.Effective.DefaultEnforcementMode)
	}
	if snap.Effective.BurnInRuns != 8 || snap.Provenance["burn_in_runs"].Source != SourceOrgPolicy {
		t.Fatalf("expected burn_in_runs=8 from org_policy, got %d (%+v)", snap.Effective.BurnInRuns, snap.Provenance["burn_in_runs"])
	}
	// Repo requested sla_days=60, clamped by org hard ceiling 30!
	if snap.Effective.SLADays != 30 || snap.Provenance["sla_days"].ClampedBy != "org_hard_limit" {
		t.Fatalf("expected sla_days clamped to 30 by org_hard_limit, got %d (%+v)", snap.Effective.SLADays, snap.Provenance["sla_days"])
	}
	if !snap.Effective.DriftBlocksCI || snap.Provenance["drift_blocks_ci"].Source != SourceRepoConfig {
		t.Fatalf("expected drift_blocks_ci=true from repo_config")
	}
	// Non-overridable invariants MUST stay true!
	if !snap.Effective.AgentsCannotSelfApprove || !snap.Effective.JiraDoneRequiresBurnIn {
		t.Fatalf("INVARIANT VIOLATION: safety booleans were overridden: %+v", snap.Effective)
	}
	if len(snap.Clamped) != 3 {
		t.Fatalf("expected 3 clamped records (sla_days + 2 safety booleans), got %d: %+v", len(snap.Clamped), snap.Clamped)
	}
	wantNonDefault := []string{"burn_in_runs", "default_enforcement_mode", "drift_blocks_ci", "sla_days"}
	if !reflect.DeepEqual(snap.NonDefaultKeys, wantNonDefault) {
		t.Fatalf("expected non_default_keys=%v, got %v", wantNonDefault, snap.NonDefaultKeys)
	}
	if snap.ConfigRevision != "quarantine.yaml@a1b2c3d" {
		t.Fatalf("expected config_revision preserved, got %q", snap.ConfigRevision)
	}
}

func TestResolve_OrgHardCeilingsClampInheritedDefaults(t *testing.T) {
	orgJSON := []byte(`{"hard_max_sla_days": 7, "hard_max_quarantined_specs": 5}`)
	snap := Resolve(orgJSON, "org:strict", nil, "repo:default", nil)

	if snap.Effective.SLADays != 7 || snap.Provenance["sla_days"].ClampedBy != "org_hard_limit" {
		t.Fatalf("expected inherited sla_days clamped to 7 by org_hard_limit, got %d (%+v)", snap.Effective.SLADays, snap.Provenance["sla_days"])
	}
	if snap.Effective.MaxQuarantinedSpecs != 5 || snap.Provenance["max_quarantined_specs"].ClampedBy != "org_hard_limit" {
		t.Fatalf("expected inherited max_quarantined_specs clamped to 5 by org_hard_limit, got %d (%+v)", snap.Effective.MaxQuarantinedSpecs, snap.Provenance["max_quarantined_specs"])
	}
	if len(snap.Clamped) != 2 {
		t.Fatalf("expected 2 clamped records, got %+v", snap.Clamped)
	}
	wantNonDefault := []string{"max_quarantined_specs", "sla_days"}
	if !reflect.DeepEqual(snap.NonDefaultKeys, wantNonDefault) {
		t.Fatalf("expected non_default_keys=%v, got %v", wantNonDefault, snap.NonDefaultKeys)
	}
}

func TestResolve_RecoveryAndHeartbeatClamping(t *testing.T) {
	repoJSON := []byte(`{
		"recovery_pass_threshold": 99,
		"heartbeat_interval_hours": 0
	}`)
	snap := Resolve(nil, "org:1", repoJSON, "repo:1", nil)
	if snap.Effective.RecoveryPassThreshold != MaxRecoveryPassThreshold {
		t.Fatalf("expected recovery_pass_threshold clamped to %d, got %d", MaxRecoveryPassThreshold, snap.Effective.RecoveryPassThreshold)
	}
	if snap.Effective.HeartbeatIntervalHours != MinHeartbeatIntervalHours {
		t.Fatalf("expected heartbeat_interval_hours clamped to %d, got %d", MinHeartbeatIntervalHours, snap.Effective.HeartbeatIntervalHours)
	}
	if len(snap.Clamped) != 2 {
		t.Fatalf("expected 2 clamped fields, got %+v", snap.Clamped)
	}
}

func TestParseAndValidateYAML_AndSpecOverrides(t *testing.T) {
	rawYAML := []byte(`
default_enforcement_mode: skip
sla_days: 30
stale_spec_retire_days: 45
sla_escalation_team_hours: 24
sla_escalation_em_hours: 72
spec_overrides:
  - file_pattern: "tests/checkout/**"
    suite: "web-e2e"
    default_enforcement_mode: soft_fail
    sla_days: 5
    stale_spec_retire_days: 15
`)
	ov, err := ParseAndValidateYAML(rawYAML, "abc1234")
	if err != nil {
		t.Fatalf("ParseAndValidateYAML failed: %v", err)
	}
	if ov.ConfigRevision != "quarantine.yaml@abc1234" {
		t.Fatalf("expected config_revision=quarantine.yaml@abc1234, got %q", ov.ConfigRevision)
	}

	orgJSON := []byte(`{"hard_max_sla_days": 10, "hard_max_stale_retire_days": 20}`)
	repoJSON, err := json.Marshal(ov)
	if err != nil {
		t.Fatalf("marshal ov: %v", err)
	}

	snap := ResolveForSpec(orgJSON, "org:acme", repoJSON, "quarantine.yaml@abc1234", &SpecMatchContext{
		FilePath: "tests/checkout/nested/pay.spec.ts",
		Suite:    "web-e2e",
	})
	if snap.Effective.DefaultEnforcementMode != ModeSoftFail {
		t.Fatalf("expected spec_override mode=soft_fail, got %s", snap.Effective.DefaultEnforcementMode)
	}
	if snap.Effective.SLADays != 5 || snap.Provenance["sla_days"].Source != SourceSpecOverride {
		t.Fatalf("expected spec_override sla_days=5, got %d (%+v)", snap.Effective.SLADays, snap.Provenance["sla_days"])
	}
	if snap.Effective.StaleSpecRetireDays != 15 {
		t.Fatalf("expected spec_override stale_spec_retire_days=15, got %d", snap.Effective.StaleSpecRetireDays)
	}

	// Non-matching spec falls back to repo_config clamped by org hard limits.
	other := ResolveForSpec(orgJSON, "org:acme", repoJSON, "quarantine.yaml@abc1234", &SpecMatchContext{
		FilePath: "tests/auth/login.spec.ts",
		Suite:    "web-e2e",
	})
	if other.Effective.SLADays != 10 || other.Effective.StaleSpecRetireDays != 20 {
		t.Fatalf("expected org hard ceilings 10/20, got %d/%d", other.Effective.SLADays, other.Effective.StaleSpecRetireDays)
	}

	// Reject unknown / state-override keys in quarantine.yaml.
	if _, err := ParseAndValidateYAML([]byte("quarantined_specs:\n  - foo.spec.ts\n"), "abc1234"); err == nil {
		t.Fatalf("expected error for unknown state-override key in quarantine.yaml")
	}
	// Reject hard_max_* in repo-level YAML.
	if _, err := ParseAndValidateYAML([]byte("hard_max_sla_days: 5\n"), "abc1234"); err == nil {
		t.Fatalf("expected error for hard_max_* in repo quarantine.yaml")
	}
	// Reject null/empty/scalar YAML documents, null field values, and YAML anchors/aliases (CWE-776).
	for _, bad := range []string{
		"null\n",
		"~\n",
		"- item1\n",
		"a: &anchor\n  sla_days: 5\nb: *anchor\n",
		"sla_days: 5\nsla_days: 10\n",
		"burn_in_runs: null\n",
		"burn_in_runs:\n",
		"spec_overrides:\n  - file_pattern: \"tests/**\"\n    burn_in_runs: null\n",
	} {
		if _, err := ParseAndValidateYAML([]byte(bad), "abc1234"); err == nil {
			t.Fatalf("expected error for adversarial YAML %q", bad)
		}
	}
	// Reject JSON null, null fields, and duplicate JSON keys in DecodeStrictJSON.
	for _, badJSON := range []string{
		"null",
		`{"burn_in_runs": null}`,
		`{"burn_in_runs": 20, "burn_in_runs": 1}`,
		`{"spec_overrides": [{"file_pattern": "tests/**", "burn_in_runs": null}]}`,
		`{"spec_overrides": [{"file_pattern": "tests/**", "sla_days": 5, "sla_days": 10}]}`,
	} {
		if _, err := DecodeStrictJSON([]byte(badJSON), false); err == nil {
			t.Fatalf("expected error for invalid JSON %s", badJSON)
		}
	}
}

func TestMatchGlob_StarAndDoubleStar(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"tests/checkout/**", "tests/checkout/pay.spec.ts", true},
		{"tests/checkout/**", "tests/checkout/a/b/pay.spec.ts", true},
		{"tests/checkout/**", "tests/auth/login.spec.ts", false},
		{"**/*.spec.ts", "a/b/c.spec.ts", true},
		{"**/*.spec.ts", "root.spec.ts", true},
		{"tests/*.spec.ts", "tests/a.spec.ts", true},
		{"tests/*.spec.ts", "tests/sub/a.spec.ts", false},
	}
	for _, tc := range cases {
		if got := MatchGlob(tc.pattern, tc.path); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestResolve_AutoProposePolicyBoundsAndProvenance(t *testing.T) {
	orgRaw := []byte(`{"auto_propose_enabled": true, "auto_propose_min_distinct_prs": 1, "auto_propose_window_hours": 500, "proposal_ttl_hours": 0}`)
	repoRaw := []byte(`{"spec_overrides": [{"file_pattern": "tests/critical/**", "auto_propose_enabled": false, "proposal_ttl_hours": 24}]}`)

	snap := ResolveForSpec(orgRaw, "org", repoRaw, "repo", &SpecMatchContext{
		FilePath: "tests/critical/checkout.spec.ts",
		Suite:    "e2e",
		Variant:  "chromium",
	})

	if snap.Effective.AutoProposeEnabled {
		t.Fatalf("expected spec_override to disable auto_propose_enabled")
	}
	if snap.Effective.AutoProposeMinDistinctPRs != MinAutoProposeMinDistinctPRs {
		t.Fatalf("expected auto_propose_min_distinct_prs clamped to %d, got %d", MinAutoProposeMinDistinctPRs, snap.Effective.AutoProposeMinDistinctPRs)
	}
	if snap.Effective.AutoProposeWindowHours != MaxAutoProposeWindowHours {
		t.Fatalf("expected auto_propose_window_hours clamped to %d, got %d", MaxAutoProposeWindowHours, snap.Effective.AutoProposeWindowHours)
	}
	if snap.Effective.ProposalTTLHours != 24 {
		t.Fatalf("expected spec_override proposal_ttl_hours=24, got %d", snap.Effective.ProposalTTLHours)
	}
	if snap.Provenance["auto_propose_enabled"].Source != SourceSpecOverride {
		t.Fatalf("expected provenance=spec_override for auto_propose_enabled, got %+v", snap.Provenance["auto_propose_enabled"])
	}
}

func TestResolve_AITelemetryBudgetsAndOrgHardCeiling(t *testing.T) {
	orgRaw := []byte(`{
		"hard_max_daily_agent_tokens": 500000,
		"ai_monthly_token_budget": 1000000,
		"ai_daily_cost_cap_usd": 12.5
	}`)
	repoRaw := []byte(`{
		"mcp_daily_response_token_ceiling": 3000000,
		"mcp_record_rate_limit_per_15m": 1,
		"mcp_bundle_max_est_tokens": 120000,
		"ai_auto_revoke_runaway_agent_token": true
	}`)
	snap := Resolve(orgRaw, "org:finops", repoRaw, "repo:web", nil)

	if snap.Effective.MCPDailyResponseTokenCeiling != 500000 || snap.Provenance["mcp_daily_response_token_ceiling"].ClampedBy != "org_hard_limit" {
		t.Fatalf("expected mcp_daily_response_token_ceiling clamped to 500000 by org_hard_limit, got %d (%+v)",
			snap.Effective.MCPDailyResponseTokenCeiling, snap.Provenance["mcp_daily_response_token_ceiling"])
	}
	if snap.Effective.MCPRecordRateLimitPer15m != MinMCPRecordRateLimitPer15m {
		t.Fatalf("expected mcp_record_rate_limit_per_15m clamped to %d, got %d", MinMCPRecordRateLimitPer15m, snap.Effective.MCPRecordRateLimitPer15m)
	}
	if snap.Effective.MCPBundleMaxEstTokens != MaxMCPBundleMaxEstTokens {
		t.Fatalf("expected mcp_bundle_max_est_tokens clamped to %d, got %d", MaxMCPBundleMaxEstTokens, snap.Effective.MCPBundleMaxEstTokens)
	}
	if !snap.Effective.AIAutoRevokeRunawayAgentToken {
		t.Fatalf("expected ai_auto_revoke_runaway_agent_token=true")
	}
	if snap.Effective.AIMonthlyTokenBudget != 1000000 || snap.Effective.AIDailyCostCapUSD != 12.5 {
		t.Fatalf("unexpected AI budget fields: %+v", snap.Effective)
	}

	if _, err := ParseAndValidateYAML([]byte("hard_max_daily_agent_tokens: 50000\n"), "abc1234"); err == nil {
		t.Fatalf("expected error for hard_max_daily_agent_tokens in repo quarantine.yaml")
	}
}

func TestResolve_AutonomyTemplatesOrgCeilingsHumanLocksAndPause(t *testing.T) {
	// 1. evidence_autonomous expands auto_quarantine_mode=auto_soft_fail & auto_unquarantine_after_burnin=true.
	repoEv := []byte(`{
		"autonomy_template": "evidence_autonomous",
		"burn_in_runs": 3,
		"spec_overrides": [
			{
				"file_pattern": "tests/payments/**",
				"require_human_approval": true,
				"allow_auto_quarantine": false
			}
		]
	}`)
	snap := ResolveForSpec(nil, "org:1", repoEv, "repo:1", &SpecMatchContext{FilePath: "tests/checkout/cart.spec.ts"})
	if snap.Effective.AutonomyTemplate != TemplateEvidenceAutonomous ||
		snap.Effective.AutoQuarantineMode != AutoQuarantineModeSoftFail ||
		!snap.Effective.AutoUnquarantineAfterBurnIn ||
		snap.Effective.BurnInRuns != 3 {
		t.Fatalf("unexpected evidence_autonomous snapshot: %+v", snap.Effective)
	}

	// 2. Per-spec human lock degrades payments/** back to human approval for both quarantine and unquarantine.
	lockedSnap := ResolveForSpec(nil, "org:1", repoEv, "repo:1", &SpecMatchContext{FilePath: "tests/payments/charge.spec.ts"})
	if !lockedSnap.Effective.RequireHumanApproval ||
		lockedSnap.Effective.AllowAutoQuarantine ||
		lockedSnap.Effective.AutoQuarantineMode != AutoQuarantineModePropose ||
		lockedSnap.Effective.AutoUnquarantineAfterBurnIn {
		t.Fatalf("expected payments/** spec_override to require human approval, got %+v", lockedSnap.Effective)
	}

	// 3. Org hard ceilings clamp auto_quarantine_mode and burn_in_runs floor.
	orgHard := []byte(`{
		"hard_disallow_auto_quarantine": true,
		"hard_min_burn_in_runs": 6,
		"hard_max_auto_quarantine_ratio": 0.10
	}`)
	clampedSnap := Resolve(orgHard, "org:strict", repoEv, "repo:1", nil)
	if clampedSnap.Effective.AutoQuarantineMode != AutoQuarantineModePropose ||
		clampedSnap.Effective.BurnInRuns != 6 ||
		clampedSnap.Effective.HardMaxAutoQuarantineRatio != 0.10 {
		t.Fatalf("expected org hard limits applied, got %+v", clampedSnap.Effective)
	}

	// 4. Org-level Pause Autonomy kill-switch cannot be unpaused by repo_config.
	orgPaused := []byte(`{"autonomy_paused": true}`)
	repoUnpause := []byte(`{"autonomy_template": "evidence_autonomous", "autonomy_paused": false}`)
	pausedSnap := Resolve(orgPaused, "org:paused", repoUnpause, "repo:1", nil)
	if !pausedSnap.Effective.AutonomyPaused ||
		pausedSnap.Effective.AutoQuarantineMode != AutoQuarantineModePropose ||
		pausedSnap.Effective.AutoUnquarantineAfterBurnIn ||
		pausedSnap.Effective.AutonomyTemplate != TemplateEvidenceAutonomous {
		t.Fatalf("expected org pause kill-switch to override repo unpause while preserving template, got %+v", pausedSnap.Effective)
	}

	// 5. Reject auto_quarantine_mode=skip and repo-level hard_* ceilings.
	if _, err := DecodeStrictJSON([]byte(`{"auto_quarantine_mode": "skip"}`), false); err == nil {
		t.Fatalf("expected auto_quarantine_mode=skip to be rejected")
	}
	if _, err := ParseAndValidateYAML([]byte("hard_disallow_auto_quarantine: true\n"), "abc1234"); err == nil {
		t.Fatalf("expected hard_disallow_auto_quarantine to be rejected in repo YAML")
	}
}

func TestResolve_DeclarativeFingerprintRulesAndProvenance(t *testing.T) {
	orgRaw := []byte(`{
		"fingerprint_message_scrubbers": [
			{"name": "acct", "pattern": "acct_[0-9]+", "replacement": "<ACCT_ID>"}
		],
		"fingerprint_ignore_frame_prefixes": ["packages/shared-helpers/"]
	}`)
	if _, err := DecodeStrictJSON(orgRaw, true); err != nil {
		t.Fatalf("expected valid org fingerprint rules JSON, got %v", err)
	}

	// Repo inherits org rules when keys are omitted.
	inherited := Resolve(orgRaw, "org:acme", nil, "repo:acme/app", nil)
	if len(inherited.Effective.FingerprintMessageScrubbers) != 1 ||
		len(inherited.Effective.FingerprintIgnoreFramePrefixes) != 1 ||
		inherited.Effective.FingerprintRulesRevision == "" {
		t.Fatalf("expected inherited fingerprint rules + revision, got %+v", inherited.Effective)
	}
	if inherited.Provenance["fingerprint_message_scrubbers"].Source != SourceOrgPolicy {
		t.Fatalf("expected org_policy provenance, got %+v", inherited.Provenance["fingerprint_message_scrubbers"])
	}

	// Repo YAML can override with custom scrubbers and record quarantine.yaml provenance.
	repoYAML := []byte(`
fingerprint_message_scrubbers:
  - name: tenant_tok
    pattern: "ten_[a-z0-9]+"
    replacement: "<TENANT>"
fingerprint_ignore_frame_prefixes:
  - "spec/support/"
`)
	yamlOv, err := ParseAndValidateYAML(repoYAML, "deadbeef")
	if err != nil {
		t.Fatalf("ParseAndValidateYAML fingerprint rules failed: %v", err)
	}
	if yamlOv.FingerprintMessageScrubbers == nil || len(*yamlOv.FingerprintMessageScrubbers) != 1 {
		t.Fatalf("expected 1 YAML scrubber, got %+v", yamlOv.FingerprintMessageScrubbers)
	}

	// Repo explicit empty [] clears org-level rules cleanly.
	repoClear := []byte(`{"fingerprint_message_scrubbers": [], "fingerprint_ignore_frame_prefixes": []}`)
	if _, err := DecodeStrictJSON(repoClear, false); err != nil {
		t.Fatalf("expected explicit empty [] clear to decode cleanly, got %v", err)
	}
	cleared := Resolve(orgRaw, "org:acme", repoClear, "repo:acme/app", nil)
	if len(cleared.Effective.FingerprintMessageScrubbers) != 0 ||
		len(cleared.Effective.FingerprintIgnoreFramePrefixes) != 0 ||
		cleared.Effective.FingerprintRulesRevision != "" {
		t.Fatalf("expected explicit [] to clear rules and revision, got %+v", cleared.Effective)
	}

	// Invalid RE2 or empty-matching pattern MUST be rejected strictly in both JSON and YAML.
	if _, err := DecodeStrictJSON([]byte(`{"fingerprint_message_scrubbers": [{"pattern": "[bad", "replacement": "<X>"}]}`), false); err == nil {
		t.Fatalf("expected invalid RE2 pattern to fail DecodeStrictJSON")
	}
	if _, err := DecodeStrictJSON([]byte(`{"fingerprint_message_scrubbers": [{"pattern": ".*", "replacement": "<X>"}]}`), false); err == nil {
		t.Fatalf("expected empty-matching regex to fail DecodeStrictJSON")
	}
	if _, err := ParseAndValidateYAML([]byte("fingerprint_ignore_frame_prefixes:\n  - \"\"\n"), "abc1234"); err == nil {
		t.Fatalf("expected blank ignore prefix to fail ParseAndValidateYAML")
	}
}
