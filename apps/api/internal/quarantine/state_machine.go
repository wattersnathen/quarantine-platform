package quarantine

import (
	"errors"
	"fmt"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// State represents the canonical lifecycle state of a test spec and its active quarantine record.
type State string

const (
	StateHealthy              State = "HEALTHY"
	StateProposedQuarantine   State = "PROPOSED_QUARANTINE"
	StateQuarantined          State = "QUARANTINED"
	StateDriftDetected        State = "DRIFT_DETECTED"
	StateDiagnosing           State = "DIAGNOSING"
	StateRegressionEscalated  State = "REGRESSION_ESCALATED"
	StateCandidateRecovery    State = "CANDIDATE_RECOVERY"
	StateProposedUnquarantine State = "PROPOSED_UNQUARANTINE"
	StateRetired              State = "RETIRED"
)

const (
	ScopeQuarantineRead    = "quarantine:read"
	ScopeQuarantinePropose = "quarantine:propose"
	ScopeQuarantineApprove = tenant.ScopeQuarantineApprove
	ScopeRunsIngest        = "runs:ingest"
	ScopeSpecsMigrate      = "specs:migrate"

	AutonomyOriginHuman         = "human"
	AutonomyOriginAgentProposal = "agent_proposal"
	AutonomyOriginPolicyEngine  = "policy_engine"
)

var (
	ErrValidation                    = errors.New("validation error")
	ErrInvalidState                  = errors.New("invalid quarantine state")
	ErrInvalidTransition             = errors.New("invalid quarantine state transition")
	ErrAgentApprovalForbidden        = errors.New("agent principals cannot approve quarantines or directly unquarantine specs")
	ErrHumanApprovalRequired         = errors.New("human user principal (actor_type=user) is required for approval actions")
	ErrMissingApprovalScope          = errors.New("principal lacks quarantine:approve scope")
	ErrInvalidEnforcementMode        = errors.New("invalid enforcement_mode (must be soft_fail or skip)")
	ErrBudgetExceeded                = errors.New("repository active quarantine budget exceeded")
	ErrRepoScopeMismatch             = errors.New("API key is scoped to a different repository")
	ErrRecordScopeMismatch           = errors.New("agent token is scoped to a different quarantine record")
	ErrActiveQuarantineExists        = errors.New("spec already has an active quarantine record")
	ErrRecordAlreadyResolved         = errors.New("quarantine record is already resolved")
	ErrBurnInNotVerified             = errors.New("verified burn-in rerun meeting resolved_policy.burn_in_runs is required before proposing unquarantine")
	ErrActiveRerunExists             = errors.New("an active rerun job of this mode is already in progress for this quarantine record")
	ErrDuplicateRerunExecution       = errors.New("rerun_execution_key has already been ingested for this rerun job")
	ErrJobQueueUnavailable           = errors.New("background job queue is not configured")
	ErrInvalidRerunMode              = errors.New("invalid rerun mode (must be HEARTBEAT, BURN_IN, or DIAGNOSE)")
	ErrDriftIncidentAlreadyResolved  = errors.New("drift incident is already resolved")
	ErrInvalidDriftAction            = errors.New("invalid drift resolution action (must be append_signature, escalate_regression, or link_fix_pr)")
	ErrInvalidDriftStatus            = errors.New("invalid drift diagnosis status")
	ErrApprovalRequestAlreadyDecided = errors.New("approval request has already been decided")
	ErrApprovalRequestExpired        = errors.New("approval request has expired")
	ErrInvalidApprovalDecision       = errors.New("invalid approval decision (must be approve or reject)")
	ErrInvalidApprovalRequestType    = errors.New("invalid approval request_type (must be QUARANTINE_PROPOSAL or UNQUARANTINE_PROPOSAL)")
	ErrWasteAlertAlreadyResolved     = errors.New("waste alert is already acknowledged or resolved")
	ErrMCPRateLimited                = errors.New("MCP per-record rate limit exceeded without state progress")
	ErrNotReversibleAutonomy         = errors.New("only active policy-engine auto-quarantines can be reverted via 1-click undo")
	ErrReproposeCooldownActive       = errors.New("spec is in human-override repropose cooldown")
	ErrNotFound                      = errors.New("resource not found")
)

// allowedTransitions is the single source of truth for the quarantine lifecycle state machine
// (Invariant #8 — matches docs/architecture.md stateDiagram-v2).
var allowedTransitions = map[State]map[State]bool{
	StateHealthy: {
		StateProposedQuarantine: true,
		StateQuarantined:        true,
	},
	StateProposedQuarantine: {
		StateQuarantined: true,
		StateHealthy:     true,
	},
	StateQuarantined: {
		StateDriftDetected:     true,
		StateCandidateRecovery: true,
		StateRetired:           true,
	},
	StateDriftDetected: {
		StateDiagnosing: true,
	},
	StateDiagnosing: {
		StateQuarantined:         true,
		StateRegressionEscalated: true,
		StateCandidateRecovery:   true,
	},
	StateRegressionEscalated: {
		StateHealthy:     true,
		StateQuarantined: true,
	},
	StateCandidateRecovery: {
		StateProposedUnquarantine: true,
		StateQuarantined:          true,
		StateDriftDetected:        true,
	},
	StateProposedUnquarantine: {
		StateHealthy:       true,
		StateQuarantined:   true,
		StateDriftDetected: true,
	},
	StateRetired: {
		StateHealthy: true,
	},
}

// ValidState reports whether s is a valid lifecycle state.
func ValidState(s State) bool {
	_, ok := allowedTransitions[s]
	return ok
}

// IsActiveQuarantineState reports whether a spec in state s is actively masked
// by quarantine (excluding REGRESSION_ESCALATED which intentionally re-blocks CI).
func IsActiveQuarantineState(s State) bool {
	switch s {
	case StateQuarantined,
		StateDriftDetected,
		StateDiagnosing,
		StateCandidateRecovery,
		StateProposedUnquarantine:
		return true
	default:
		return false
	}
}

// IsTerminalRecordState reports whether transitioning to s resolves/closes a quarantine record.
func IsTerminalRecordState(s State) bool {
	return s == StateHealthy || s == StateRetired
}

// CanTransition reports whether moving from -> to is permitted by the state machine graph.
func CanTransition(from, to State) bool {
	next, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// ValidateApprovalAuthority enforces Invariant #15: approval-grade mutations
// (approving/activating quarantines, changing enforcement mode, appending known signatures,
// unquarantining, or escalating regressions) MUST be performed by a human user principal
// (actor_type == 'user') holding quarantine:approve scope — never an agent or CI principal.
func ValidateApprovalAuthority(tc tenant.Context, action string) error {
	if tc.IsAgent() {
		return fmt.Errorf("%w: %s requires human approval", ErrAgentApprovalForbidden, action)
	}
	if tc.ActorType != tenant.ActorTypeUser {
		return fmt.Errorf("%w: %s cannot be performed by actor_type=%s", ErrHumanApprovalRequired, action, tc.ActorType)
	}
	if !tc.HasScope(ScopeQuarantineApprove) {
		return fmt.Errorf("%w: %s", ErrMissingApprovalScope, action)
	}
	return nil
}

// ValidateSystemTransition validates state-machine graph validity (Invariant #8)
// for platform-driven automated transitions (e.g., verified Burn-In completion,
// consecutive-pass recovery detection, or drift detection during re-runs).
func ValidateSystemTransition(from, to State) error {
	if !ValidState(from) || !ValidState(to) {
		return fmt.Errorf("%w: %q -> %q", ErrInvalidState, from, to)
	}
	if !CanTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s is not permitted", ErrInvalidTransition, from, to)
	}
	return nil
}

// ValidateTransition enforces both state-machine graph validity (Invariant #8)
// and human-in-the-loop governance boundaries (Invariant #15).
func ValidateTransition(from, to State, tc tenant.Context) error {
	if err := ValidateSystemTransition(from, to); err != nil {
		return err
	}

	// Transitions that activate quarantine, approve unquarantine, reject proposals,
	// or escalate/resolve regressions require human user approval authority (never agent or CI).
	if requiresHumanApproval(from, to) {
		return ValidateApprovalAuthority(tc, fmt.Sprintf("transition %s -> %s", from, to))
	}

	return nil
}

// ValidateRevertTransition enforces the centralized state-machine guard for 1-click Undo
// of an automated policy-engine quarantine (Invariants #8, #14, #15):
//   - Only human user principals with quarantine:approve scope may revert (never agents/CI).
//   - Only active quarantines activated by autonomy_origin = 'policy_engine' are eligible;
//     human-approved quarantines must continue to pass Burn-In before returning to HEALTHY.
func ValidateRevertTransition(from State, autonomyOrigin string, tc tenant.Context) error {
	if err := ValidateApprovalAuthority(tc, "revert automated quarantine"); err != nil {
		return err
	}
	if autonomyOrigin != AutonomyOriginPolicyEngine {
		return fmt.Errorf("%w (autonomy_origin=%q)", ErrNotReversibleAutonomy, autonomyOrigin)
	}
	if !IsActiveQuarantineState(from) {
		return fmt.Errorf("%w: cannot revert quarantine in state %s", ErrInvalidTransition, from)
	}
	return nil
}

func requiresHumanApproval(from, to State) bool {
	switch {
	case to == StateQuarantined:
		// Entering QUARANTINED (direct 1-click, approving proposal, re-quarantining, or diagnosis dismiss)
		// always requires human approval authority.
		return true
	case from == StateProposedQuarantine && to == StateHealthy:
		// Rejecting a quarantine proposal requires approval authority.
		return true
	case from == StateCandidateRecovery && to == StateProposedUnquarantine:
		// Slice 2A binds this transition to a verified BURN_IN rerun_jobs row
		// (passed_iterations >= resolved_policy.burn_in_runs, failed_iterations == 0).
		// Caller-driven manual transitions also still require human approval authority.
		return true
	case from == StateProposedUnquarantine && to == StateHealthy:
		// Approving unquarantine requires human approval (auto-unquarantine is system-driven, not agent).
		return true
	case from == StateRegressionEscalated && to == StateHealthy:
		return true
	case from == StateDiagnosing && to == StateRegressionEscalated:
		// Invariant #16: platform/agents never unilaterally declare product regressions.
		return true
	case to == StateDriftDetected:
		// Drift transitions are system-driven via Stage 2 / ingestion (ValidateSystemTransition)
		// or human-initiated; agents cannot manually fabricate drift events or trigger webhook/token loops.
		return true
	case to == StateRetired:
		return true
	default:
		return false
	}
}

func eventTypeForTransition(from, to State) string {
	switch {
	case to == StateProposedQuarantine:
		return "quarantine.proposed"
	case to == StateQuarantined && (from == StateHealthy || from == StateProposedQuarantine || from == StateRegressionEscalated):
		return "quarantine.activated"
	case to == StateDriftDetected:
		return "quarantine.drift.detected"
	case to == StateDiagnosing:
		return "quarantine.diagnosis.started"
	case from == StateDiagnosing && (to == StateQuarantined || to == StateRegressionEscalated || to == StateCandidateRecovery):
		return "quarantine.diagnosis.completed"
	case to == StateCandidateRecovery:
		return "quarantine.recovery.detected"
	case to == StateProposedUnquarantine:
		return "quarantine.burnin.passed"
	case to == StateHealthy && from == StateProposedQuarantine:
		return "quarantine.proposal.rejected"
	case to == StateHealthy:
		return "quarantine.unquarantined"
	case to == StateRetired:
		return "quarantine.spec.retired"
	default:
		return "quarantine.state.changed"
	}
}
