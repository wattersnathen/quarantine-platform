package assistant

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

const (
	ModeLLMMCP                = "llm_mcp"
	ModeDeterministicFallback = "deterministic_fallback"

	ClientName    = "quarantine-ui-assistant"
	ClientVersion = "0.15.0"

	MaxMessageChars      = 2000
	MaxHistoryTurns      = 8
	MaxHistoryTurnChars  = 1500
	MaxToolCallsPerQuery = 4
	MaxPlannerTurns      = 3
	MaxToolOutputChars   = 16000
)

var (
	// ErrHumanUserRequired is returned when a non-human principal (agent or ci) attempts to call the UI assistant.
	ErrHumanUserRequired = errors.New("embedded assistant requires a human user principal (actor_type=user)")
	// ErrValidation indicates invalid assistant request parameters.
	ErrValidation = errors.New("assistant validation error")
)

// QueryContext carries optional UI route & entity identifiers to ground /mcp queries.
type QueryContext struct {
	Pathname           string     `json:"pathname,omitempty"`
	RepoID             *uuid.UUID `json:"repo_id,omitempty"`
	RepoFullName       string     `json:"repo_full_name,omitempty"`
	QuarantineRecordID *uuid.UUID `json:"quarantine_record_id,omitempty"`
	TestSpecID         *uuid.UUID `json:"test_spec_id,omitempty"`
	DriftIncidentID    *uuid.UUID `json:"drift_incident_id,omitempty"`
}

// HistoryTurn represents one bounded prior conversation turn.
type HistoryTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// QueryRequest is the input payload for POST /api/v1/assistant/query.
type QueryRequest struct {
	Message string        `json:"message"`
	Context QueryContext  `json:"context,omitempty"`
	History []HistoryTurn `json:"history,omitempty"`
}

// ToolTraceEntry captures one executed or blocked /mcp call made during an assistant turn.
type ToolTraceEntry struct {
	Method          string `json:"method"`
	Target          string `json:"target"`
	Status          string `json:"status"` // ok | blocked | error | rate_limited
	LatencyMs       int    `json:"latency_ms"`
	EstimatedTokens int    `json:"estimated_tokens"`
	Summary         string `json:"summary"`
}

// PolicyDraft represents a strictly read-only dry-run policy change requiring 1-click human confirmation.
type PolicyDraft struct {
	DryRunOnly                bool                            `json:"dry_run_only"`
	RequiresHumanConfirmation bool                            `json:"requires_human_confirmation"`
	OrgID                     uuid.UUID                       `json:"org_id"`
	BasePolicyRevision        string                          `json:"base_policy_revision"`
	Scope                     string                          `json:"scope"`
	RepoID                    *uuid.UUID                      `json:"repo_id,omitempty"`
	RepoGithubFullName        string                          `json:"repo_github_full_name,omitempty"`
	ProposedOverrides         map[string]any                  `json:"proposed_overrides"`
	Changes                   []quarantine.PolicyFieldDiffDTO `json:"changes"`
	Clamped                   []policy.ClampedField           `json:"clamped"`
	ApplyEndpoint             string                          `json:"apply_endpoint"`
	ApplyMethod               string                          `json:"apply_method"`
	ApplyInstructions         string                          `json:"apply_instructions"`
}

// MeteringSummary aggregates /mcp and platform LLM usage for a single assistant query.
type MeteringSummary struct {
	MCPCalls                  int   `json:"mcp_calls"`
	MCPEstimatedTokens        int   `json:"mcp_estimated_tokens"`
	LLMInputTokens            int   `json:"llm_input_tokens"`
	LLMOutputTokens           int   `json:"llm_output_tokens"`
	LLMThinkingTokens         int   `json:"llm_thinking_tokens"`
	LLMTotalTokens            int   `json:"llm_total_tokens"`
	LLMEstimatedCostUSDMicros int64 `json:"llm_estimated_cost_usd_micros"`
	BudgetCircuitBroken       bool  `json:"budget_circuit_broken"`
}

// QueryResponse is returned by POST /api/v1/assistant/query.
type QueryResponse struct {
	Answer              string           `json:"answer"`
	Mode                string           `json:"mode"`
	FallbackReason      string           `json:"fallback_reason,omitempty"`
	Model               string           `json:"model,omitempty"`
	ToolTrace           []ToolTraceEntry `json:"tool_trace"`
	ProposedPolicyDraft *PolicyDraft     `json:"proposed_policy_draft,omitempty"`
	SuggestedFollowups  []string         `json:"suggested_followups,omitempty"`
	Metering            MeteringSummary  `json:"metering"`
	GeneratedAt         time.Time        `json:"generated_at"`
}

// PlannedMCPCall is a structured tool or resource request emitted by a Planner.
type PlannedMCPCall struct {
	Method    string         `json:"method"`              // tools/call | resources/read
	Target    string         `json:"target"`              // tool name or quarantine:// resource URI
	Arguments map[string]any `json:"arguments,omitempty"` // tool arguments when Method == tools/call
}

// PlanRequest provides sanitized inputs to an assistant Planner turn.
type PlanRequest struct {
	Message               string
	Context               QueryContext
	History               []HistoryTurn
	SerializedToolOutputs string
	Turn                  int
	RemainingToolBudget   int
}

// PlanTurnResponse is returned by one Planner turn.
type PlanTurnResponse struct {
	Answer             string
	ToolCalls          []PlannedMCPCall
	SuggestedFollowups []string
	Usage              telemetry.LLMUsage
}

// Planner abstracts the LLM turn planner (Gemini REST in production, deterministic stubs in tests/evals).
type Planner interface {
	Model() string
	PlanTurn(ctx context.Context, req PlanRequest) (PlanTurnResponse, error)
}

var allowedReadOnlyTools = map[string]bool{
	"diagnose_repo_setup":    true,
	"get_analytics_overview": true,
	"list_pending_approvals": true,
	"draft_policy_change":    true,
}

// NormalizeAndValidateMCPCall enforces the strict read-only / diagnostic allowlist for the embedded assistant.
// Mutating tools (propose_quarantine, submit_drift_diagnosis, trigger_diagnostic_rerun, link_remediation_pr,
// request_unquarantine) and arbitrary URIs are ALWAYS rejected in Go code regardless of LLM output.
func NormalizeAndValidateMCPCall(method, target string) (normMethod, normTarget string, ok bool, reason string) {
	normMethod = strings.TrimSpace(method)
	normTarget = strings.TrimSpace(target)
	if normTarget == "" {
		return normMethod, normTarget, false, "empty MCP target"
	}

	switch normMethod {
	case "tools/call":
		if !allowedReadOnlyTools[normTarget] {
			return normMethod, normTarget, false, "mutating or unpermitted MCP tool blocked in embedded assistant"
		}
		return normMethod, normTarget, true, ""

	case "resources/read":
		if strings.ContainsRune(normTarget, '\x00') || strings.Contains(normTarget, "#") {
			return normMethod, normTarget, false, "malformed MCP resource URI"
		}
		if strings.HasPrefix(normTarget, "quarantine://repos/") &&
			(strings.HasSuffix(normTarget, "/policy") || strings.HasSuffix(normTarget, "/active")) {
			var inner string
			if strings.HasSuffix(normTarget, "/policy") {
				inner = strings.TrimSuffix(strings.TrimPrefix(normTarget, "quarantine://repos/"), "/policy")
			} else {
				inner = strings.TrimSuffix(strings.TrimPrefix(normTarget, "quarantine://repos/"), "/active")
			}
			if inner == "" || strings.Contains(inner, "/") || strings.Contains(inner, "?") {
				return normMethod, normTarget, false, "invalid repository MCP resource URI"
			}
			return normMethod, normTarget, true, ""
		}
		if strings.HasPrefix(normTarget, "quarantine://records/") {
			baseURI := normTarget
			if idx := strings.IndexByte(normTarget, '?'); idx >= 0 {
				baseURI = normTarget[:idx]
			}
			if !strings.HasSuffix(baseURI, "/bundle") {
				return normMethod, normTarget, false, "unsupported record MCP resource URI"
			}
			rawID := strings.TrimSuffix(strings.TrimPrefix(baseURI, "quarantine://records/"), "/bundle")
			id, err := uuid.Parse(strings.TrimSpace(rawID))
			if err != nil || id == uuid.Nil {
				return normMethod, normTarget, false, "invalid quarantine record UUID in MCP resource URI"
			}
			// Always compact to ?detail=summary in the embedded UI assistant to prevent context bloat.
			return normMethod, "quarantine://records/" + id.String() + "/bundle?detail=summary", true, ""
		}
		return normMethod, normTarget, false, "unpermitted MCP resource URI"

	default:
		return normMethod, normTarget, false, "unsupported MCP method"
	}
}
