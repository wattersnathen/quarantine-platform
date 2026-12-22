package policy

import (
	"reflect"
	"testing"
)

func TestResolve_DefaultsWhenEmpty(t *testing.T) {
	snap := Resolve(nil, "org:1", nil, "repo:1", nil)
	if snap.Effective != PlatformDefaults() {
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
