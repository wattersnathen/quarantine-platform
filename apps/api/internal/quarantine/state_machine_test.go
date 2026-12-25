package quarantine

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func TestValidateTransition_AllowedAndForbiddenGraphEdges(t *testing.T) {
	humanApprover := tenant.Context{
		OrgID:     uuid.New(),
		ActorID:   "user:alice",
		ActorType: tenant.ActorTypeUser,
		Scopes:    []string{ScopeQuarantinePropose, ScopeQuarantineApprove},
	}

	allowed := [][2]State{
		{StateHealthy, StateProposedQuarantine},
		{StateHealthy, StateQuarantined},
		{StateProposedQuarantine, StateQuarantined},
		{StateProposedQuarantine, StateHealthy},
		{StateQuarantined, StateDriftDetected},
		{StateQuarantined, StateCandidateRecovery},
		{StateQuarantined, StateRetired},
		{StateDriftDetected, StateDiagnosing},
		{StateDiagnosing, StateQuarantined},
		{StateDiagnosing, StateRegressionEscalated},
		{StateDiagnosing, StateCandidateRecovery},
		{StateRegressionEscalated, StateHealthy},
		{StateRegressionEscalated, StateQuarantined},
		{StateCandidateRecovery, StateProposedUnquarantine},
		{StateCandidateRecovery, StateQuarantined},
		{StateCandidateRecovery, StateDriftDetected},
		{StateProposedUnquarantine, StateHealthy},
		{StateProposedUnquarantine, StateQuarantined},
		{StateRetired, StateHealthy},
	}

	for _, pair := range allowed {
		if err := ValidateTransition(pair[0], pair[1], humanApprover); err != nil {
			t.Errorf("expected transition %s -> %s to be allowed for human approver, got: %v", pair[0], pair[1], err)
		}
	}

	forbidden := [][2]State{
		// Invariant #14: QUARANTINED cannot skip Burn-In and jump straight to HEALTHY!
		{StateQuarantined, StateHealthy},
		{StateHealthy, StateDriftDetected},
		{StateHealthy, StateDiagnosing},
		{StateHealthy, StateCandidateRecovery},
		{StateDriftDetected, StateHealthy},
		{StateDriftDetected, StateQuarantined},
		{StateProposedQuarantine, StateDriftDetected},
		{StateRetired, StateQuarantined},
	}

	for _, pair := range forbidden {
		err := ValidateTransition(pair[0], pair[1], humanApprover)
		if !errors.Is(err, ErrInvalidTransition) {
			t.Errorf("expected ErrInvalidTransition for %s -> %s, got: %v", pair[0], pair[1], err)
		}
	}
}

func TestValidateTransition_AgentGovernanceBoundaries(t *testing.T) {
	agent := tenant.Context{
		OrgID:     uuid.New(),
		ActorID:   "api_key:agent-1",
		ActorType: tenant.ActorTypeAgent,
		Scopes:    []string{ScopeQuarantinePropose},
	}

	// Agents CAN propose quarantines and claim diagnosis.
	if err := ValidateTransition(StateHealthy, StateProposedQuarantine, agent); err != nil {
		t.Fatalf("expected agent to propose quarantine, got: %v", err)
	}
	if err := ValidateTransition(StateDriftDetected, StateDiagnosing, agent); err != nil {
		t.Fatalf("expected agent to move DRIFT_DETECTED -> DIAGNOSING, got: %v", err)
	}

	// Agents MUST NEVER self-approve, fabricate burn-in completion, or escalate regressions unilaterally.
	blockedForAgent := [][2]State{
		{StateHealthy, StateQuarantined},
		{StateProposedQuarantine, StateQuarantined},
		{StateCandidateRecovery, StateProposedUnquarantine},
		{StateProposedUnquarantine, StateHealthy},
		{StateDiagnosing, StateRegressionEscalated},
		{StateDiagnosing, StateQuarantined},
	}
	for _, pair := range blockedForAgent {
		err := ValidateTransition(pair[0], pair[1], agent)
		if !errors.Is(err, ErrAgentApprovalForbidden) {
			t.Errorf("expected ErrAgentApprovalForbidden for agent %s -> %s, got: %v", pair[0], pair[1], err)
		}
	}

	// Even if a buggy caller somehow fabricated an agent context with quarantine:approve,
	// ValidateTransition still refuses because tc.IsAgent() is checked first!
	rogueAgent := agent
	rogueAgent.Scopes = []string{ScopeQuarantinePropose, ScopeQuarantineApprove}
	if err := ValidateTransition(StateProposedQuarantine, StateQuarantined, rogueAgent); !errors.Is(err, ErrAgentApprovalForbidden) {
		t.Fatalf("expected defense-in-depth block for rogue agent with approve scope, got: %v", err)
	}

	// CI credentials MUST NOT count as human approval even if granted quarantine:approve.
	ciWithApprove := tenant.Context{
		OrgID:     uuid.New(),
		ActorID:   "api_key:ci-1",
		ActorType: tenant.ActorTypeCI,
		Scopes:    []string{ScopeQuarantineApprove},
	}
	if err := ValidateTransition(StateProposedQuarantine, StateQuarantined, ciWithApprove); !errors.Is(err, ErrHumanApprovalRequired) {
		t.Fatalf("expected ErrHumanApprovalRequired for CI principal approving quarantine, got: %v", err)
	}
}

func TestTruncateError_UTF8RuneBoundary(t *testing.T) {
	// 999 ASCII bytes + 3-byte '€' = 1002 bytes; slicing naively at byte 1000 splits '€'.
	msg := strings.Repeat("a", 999) + "€"
	got := truncateError(msg, 1000)
	if !utf8.ValidString(got) {
		t.Fatalf("truncateError produced invalid UTF-8 string (len=%d)", len(got))
	}
	if len(got) != 999 || got != strings.Repeat("a", 999) {
		t.Fatalf("expected 999-byte clean boundary truncation, got len=%d", len(got))
	}

	// Exact boundary-aligned multibyte string stays intact.
	exact := strings.Repeat("a", 997) + "€"
	if gotExact := truncateError(exact, 1000); gotExact != exact {
		t.Fatalf("expected exact 1000-byte valid UTF-8 string unchanged, got len=%d", len(gotExact))
	}
}

func TestComputeSLATier(t *testing.T) {
	eff := policy.PlatformDefaults()
	eff.SLAEscalationTeamHours = 24
	eff.SLAEscalationEMHours = 72
	due := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		now      time.Time
		wantTier int16
		wantRole string
	}{
		{due.Add(-1 * time.Minute), 0, ""},
		{due, SLATierOwner, "Owner"},
		{due.Add(23 * time.Hour), SLATierOwner, "Owner"},
		{due.Add(24 * time.Hour), SLATierTeam, "Team"},
		{due.Add(71 * time.Hour), SLATierTeam, "Team"},
		{due.Add(72 * time.Hour), SLATierEM, "Engineering Manager"},
	}
	for _, tc := range cases {
		tier, role := computeSLATier(due, tc.now, eff)
		if tier != tc.wantTier || role != tc.wantRole {
			t.Errorf("computeSLATier(overdue=%v) = (%d, %q), want (%d, %q)", tc.now.Sub(due), tier, role, tc.wantTier, tc.wantRole)
		}
	}
}
