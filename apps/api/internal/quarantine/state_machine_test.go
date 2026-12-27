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
		{StateProposedUnquarantine, StateDriftDetected},
		{StateRetired, StateHealthy},
	}

	allowedSet := make(map[[2]State]bool, len(allowed))
	for _, pair := range allowed {
		allowedSet[pair] = true
		if err := ValidateTransition(pair[0], pair[1], humanApprover); err != nil {
			t.Errorf("expected transition %s -> %s to be allowed for human approver, got: %v", pair[0], pair[1], err)
		}
	}

	// Exhaustive 9x9 = 81-pair state-machine matrix (Phase 3 Checkpoint Verification Ritual):
	// Every pair not in the 20 explicit allowed edges (all 61 invalid transitions, including
	// HEALTHY -> PROPOSED_UNQUARANTINE, QUARANTINED -> HEALTHY, and self-transitions)
	// MUST return ErrInvalidTransition.
	allStates := []State{
		StateHealthy,
		StateProposedQuarantine,
		StateQuarantined,
		StateDriftDetected,
		StateDiagnosing,
		StateRegressionEscalated,
		StateCandidateRecovery,
		StateProposedUnquarantine,
		StateRetired,
	}
	invalidCount := 0
	for _, from := range allStates {
		for _, to := range allStates {
			if allowedSet[[2]State{from, to}] {
				continue
			}
			invalidCount++
			err := ValidateTransition(from, to, humanApprover)
			if !errors.Is(err, ErrInvalidTransition) {
				t.Errorf("expected ErrInvalidTransition for %s -> %s, got: %v", from, to, err)
			}
		}
	}
	if invalidCount != len(allStates)*len(allStates)-len(allowed) {
		t.Fatalf("unexpected invalid edge count: got %d, want %d", invalidCount, len(allStates)*len(allStates)-len(allowed))
	}

	// Unknown / fabricated states must return ErrInvalidState.
	if err := ValidateTransition(State("UNKNOWN"), StateHealthy, humanApprover); !errors.Is(err, ErrInvalidState) {
		t.Errorf("expected ErrInvalidState for unknown source state, got: %v", err)
	}
	if err := ValidateTransition(StateHealthy, State("UNKNOWN"), humanApprover); !errors.Is(err, ErrInvalidState) {
		t.Errorf("expected ErrInvalidState for unknown target state, got: %v", err)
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
		{StateQuarantined, StateDriftDetected},
		{StateCandidateRecovery, StateDriftDetected},
		{StateProposedUnquarantine, StateDriftDetected},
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

func TestValidateRevertTransition(t *testing.T) {
	orgID := uuid.New()
	human := tenant.Context{
		OrgID:     orgID,
		ActorID:   "user:admin",
		ActorType: tenant.ActorTypeUser,
		Scopes:    []string{ScopeQuarantineApprove},
	}
	agent := tenant.Context{
		OrgID:     orgID,
		ActorID:   "api_key:agent",
		ActorType: tenant.ActorTypeAgent,
		Scopes:    []string{ScopeQuarantinePropose},
	}

	// Active policy_engine auto-quarantine can be reverted by human approver.
	if err := ValidateRevertTransition(StateQuarantined, AutonomyOriginPolicyEngine, human); err != nil {
		t.Fatalf("expected human revert of policy_engine QUARANTINED to succeed, got: %v", err)
	}
	// Agent cannot revert (Invariant #15).
	if err := ValidateRevertTransition(StateQuarantined, AutonomyOriginPolicyEngine, agent); !errors.Is(err, ErrAgentApprovalForbidden) {
		t.Fatalf("expected ErrAgentApprovalForbidden for agent revert, got: %v", err)
	}
	// Human-approved quarantine cannot bypass Burn-In via 1-click Undo (Invariant #14).
	if err := ValidateRevertTransition(StateQuarantined, AutonomyOriginHuman, human); !errors.Is(err, ErrNotReversibleAutonomy) {
		t.Fatalf("expected ErrNotReversibleAutonomy for human quarantine revert, got: %v", err)
	}
	// Inactive/proposed state cannot be reverted.
	if err := ValidateRevertTransition(StateProposedQuarantine, AutonomyOriginPolicyEngine, human); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for PROPOSED_QUARANTINE revert, got: %v", err)
	}
}
