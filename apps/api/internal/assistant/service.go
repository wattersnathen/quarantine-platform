package assistant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/mcpserver"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// Service orchestrates the embedded /mcp-powered UI assistant strictly under the caller's
// validated human TenantContext (Invariant #18) with read-only allowlisting, FinOps metering,
// and deterministic graceful fallback when the LLM is unconfigured or budget-capped.
type Service struct {
	qSvc    *quarantine.Service
	planner Planner
}

// NewService constructs an embedded assistant service backed by quarantine.Service and an optional Planner.
func NewService(qSvc *quarantine.Service, planner Planner) *Service {
	return &Service{
		qSvc:    qSvc,
		planner: planner,
	}
}

// Query executes one bounded contextual assistant turn backed exclusively by read-only/diagnostic /mcp calls.
func (s *Service) Query(ctx context.Context, req QueryRequest) (QueryResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return QueryResponse{}, tenant.ErrMissingTenantContext
	}
	if tc.ActorType != tenant.ActorTypeUser {
		return QueryResponse{}, ErrHumanUserRequired
	}
	if !tc.HasScope(quarantine.ScopeQuarantineRead) {
		return QueryResponse{}, fmt.Errorf("%w: missing required scope %s", quarantine.ErrMissingApprovalScope, quarantine.ScopeQuarantineRead)
	}

	normReq, err := normalizeQueryRequest(req)
	if err != nil {
		return QueryResponse{}, err
	}

	// Open an ephemeral per-request in-memory MCP v2 session strictly bound to tc.
	mcpSess, closeMCP, err := mcpserver.NewInMemoryClientSession(ctx, s.qSvc, tc, ClientName, ClientVersion)
	if err != nil {
		return QueryResponse{}, fmt.Errorf("initialize assistant MCP session: %w", err)
	}
	defer func() { _ = closeMCP() }()

	if s.planner == nil {
		return s.runDeterministicFallback(ctx, mcpSess, tc, normReq, "llm_unconfigured", false), nil
	}

	// Explicitly verify request context.repo_id against tenant RLS + credential scope BEFORE
	// budget admission or Turn 1 usage recording (never trusting unverified UUIDs for FK writes).
	budgetRepoID := tc.RepoID
	if budgetRepoID == nil && normReq.Context.RepoID != nil {
		exists, vErr := s.qSvc.RepositoryExistsInTenant(ctx, *normReq.Context.RepoID)
		if vErr != nil {
			return s.runDeterministicFallback(ctx, mcpSess, tc, normReq, "llm_budget_check_error", true), nil
		}
		if exists {
			rid := *normReq.Context.RepoID
			budgetRepoID = &rid
		}
	}
	budgetCheck, bErr := s.qSvc.CheckLLMBudgetAndCircuitBreaker(ctx, budgetRepoID)
	// Fail closed to deterministic fallback whenever budget evaluation returns an error OR denies admission,
	// so alert-insert errors or DB blips can never bypass a detected cap or permit unbudgeted LLM spend.
	if bErr != nil || !budgetCheck.Allowed {
		reason := budgetCheck.Reason
		if reason == "" {
			if bErr != nil {
				reason = "llm_budget_check_error"
			} else {
				reason = quarantine.DetectorLLMBudgetCapReached
			}
		}
		_ = s.recordUsageDurable(ctx, quarantine.RecordLLMUsageInput{
			RepoID:         budgetRepoID,
			Provider:       "gemini",
			Model:          s.planner.Model(),
			PromptVersion:  "ui_assistant_v1",
			Operation:      "ui_assistant",
			OutcomeVerdict: "circuit_broken",
			ErrorCode:      reason,
			CircuitBroken:  true,
		})
		return s.runDeterministicFallback(ctx, mcpSess, tc, normReq, reason, true), nil
	}

	return s.runLLMBackedLoop(ctx, mcpSess, tc, normReq, budgetRepoID), nil
}

func (s *Service) recordUsageDurable(ctx context.Context, in quarantine.RecordLLMUsageInput) error {
	// Detach from client request cancellation with a bounded timeout (matching /mcp metering)
	// so completed LLM spend is still recorded to the ledger if the browser disconnects.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return s.qSvc.RecordLLMUsageEvent(recCtx, in)
}

func (s *Service) runLLMBackedLoop(
	ctx context.Context,
	mcpSess *mcp.ClientSession,
	tc tenant.Context,
	req QueryRequest,
	initialVerifiedRepoID *uuid.UUID,
) QueryResponse {
	var (
		trace            []ToolTraceEntry
		metering         MeteringSummary
		policyDraft      *PolicyDraft
		followups        []string
		answer           string
		toolOutputs      []string
		verifiedRepoID   = initialVerifiedRepoID
		verifiedRecordID *uuid.UUID
		remainingTools   = MaxToolCallsPerQuery
		touchedRepos     = make(map[uuid.UUID]struct{})
	)
	if initialVerifiedRepoID != nil && *initialVerifiedRepoID != uuid.Nil {
		touchedRepos[*initialVerifiedRepoID] = struct{}{}
	}

	checkAllTouchedBudgets := func() (allowed bool, reason string, blockedRepo *uuid.UUID) {
		if len(touchedRepos) == 0 {
			cb, cbErr := s.qSvc.CheckLLMBudgetAndCircuitBreaker(ctx, nil)
			if cbErr != nil || !cb.Allowed {
				r := cb.Reason
				if r == "" {
					if cbErr != nil {
						r = "llm_budget_check_error"
					} else {
						r = quarantine.DetectorLLMBudgetCapReached
					}
				}
				return false, r, nil
			}
			return true, "", nil
		}
		for rid := range touchedRepos {
			ridCopy := rid
			cb, cbErr := s.qSvc.CheckLLMBudgetAndCircuitBreaker(ctx, &ridCopy)
			if cbErr != nil || !cb.Allowed {
				r := cb.Reason
				if r == "" {
					if cbErr != nil {
						r = "llm_budget_check_error"
					} else {
						r = quarantine.DetectorLLMBudgetCapReached
					}
				}
				return false, r, &ridCopy
			}
		}
		return true, "", nil
	}

	for turn := 1; turn <= MaxPlannerTurns; turn++ {
		if turn > 1 {
			// Re-check org & EVERY touched repository's FinOps ceilings between turns so a multi-repo
			// query never sends evidence from a repo whose AI budget is exhausted (and fail closed on errors).
			if allowed, reason, blockedRepo := checkAllTouchedBudgets(); !allowed {
				recRepo := blockedRepo
				if recRepo == nil {
					recRepo = verifiedRepoID
				}
				recID := verifiedRecordID
				if blockedRepo != nil && verifiedRepoID != nil && *blockedRepo != *verifiedRepoID {
					recID = nil
				}
				_ = s.recordUsageDurable(ctx, quarantine.RecordLLMUsageInput{
					RepoID:             recRepo,
					QuarantineRecordID: recID,
					Provider:           "gemini",
					Model:              s.planner.Model(),
					PromptVersion:      "ui_assistant_v1",
					Operation:          "ui_assistant",
					OutcomeVerdict:     "circuit_broken",
					ErrorCode:          reason,
					CircuitBroken:      true,
				})
				metering.BudgetCircuitBroken = true
				if answer == "" {
					if policyDraft != nil {
						answer = formatPolicyDraftMarkdown(policyDraft)
					} else {
						answer = "AI budget or upstream error circuit breaker tripped after initial `/mcp` inspection. Review the executed `/mcp` tool trace below."
					}
				}
				break
			}
		}

		planRes, err := s.planner.PlanTurn(ctx, PlanRequest{
			Message:               req.Message,
			Context:               req.Context,
			History:               req.History,
			SerializedToolOutputs: strings.Join(toolOutputs, "\n---\n"),
			Turn:                  turn,
			RemainingToolBudget:   remainingTools,
		})

		usage := planRes.Usage.Normalize()
		if usage.Provider == "" {
			usage.Provider = "gemini"
		}
		if usage.Model == "" {
			usage.Model = s.planner.Model()
		}
		errCode := ""
		outcome := "ok"
		if err != nil {
			errCode = "planner_error"
			outcome = "error"
		}
		usageWriteErr := s.recordUsageDurable(ctx, quarantine.RecordLLMUsageInput{
			RepoID:                 verifiedRepoID,
			QuarantineRecordID:     verifiedRecordID,
			Provider:               usage.Provider,
			Model:                  usage.Model,
			PromptVersion:          usage.PromptVersion,
			Operation:              "ui_assistant",
			InputTokens:            usage.InputTokens,
			CachedInputTokens:      usage.CachedInputTokens,
			OutputTokens:           usage.OutputTokens,
			ThinkingTokens:         usage.ThinkingTokens,
			TotalTokens:            usage.TotalTokens,
			LatencyMs:              usage.LatencyMs,
			HTTPStatus:             usage.HTTPStatus,
			EstimatedCostUSDMicros: usage.EstimatedCostUSDMicros,
			OutcomeVerdict:         outcome,
			ErrorCode:              errCode,
		})
		metering.LLMInputTokens += usage.InputTokens
		metering.LLMOutputTokens += usage.OutputTokens
		metering.LLMThinkingTokens += usage.ThinkingTokens
		metering.LLMTotalTokens += usage.TotalTokens
		metering.LLMEstimatedCostUSDMicros += usage.EstimatedCostUSDMicros

		if err != nil {
			if turn == 1 && len(trace) == 0 {
				fb := s.runDeterministicFallback(ctx, mcpSess, tc, req, "llm_upstream_error", false)
				fb.Metering.LLMInputTokens += metering.LLMInputTokens
				fb.Metering.LLMOutputTokens += metering.LLMOutputTokens
				fb.Metering.LLMThinkingTokens += metering.LLMThinkingTokens
				fb.Metering.LLMTotalTokens += metering.LLMTotalTokens
				fb.Metering.LLMEstimatedCostUSDMicros += metering.LLMEstimatedCostUSDMicros
				return fb
			}
			if answer == "" {
				answer = "I gathered the available `/mcp` diagnostics, but the language model encountered an upstream error while finalizing the response."
			}
			break
		}
		if usageWriteErr != nil {
			// Stop issuing additional paid LLM turns if durable ledger accounting failed.
			metering.BudgetCircuitBroken = true
			if trimmed := strings.TrimSpace(planRes.Answer); trimmed != "" {
				answer = trimmed
			} else if policyDraft != nil {
				answer = formatPolicyDraftMarkdown(policyDraft)
			} else {
				answer = "Completed initial query, but AI usage ledger persistence is currently unavailable; pausing further LLM turns."
			}
			break
		}

		if len(planRes.SuggestedFollowups) > 0 {
			followups = planRes.SuggestedFollowups
		}
		if len(planRes.ToolCalls) == 0 || remainingTools <= 0 {
			answer = strings.TrimSpace(planRes.Answer)
			break
		}

		for _, call := range planRes.ToolCalls {
			if remainingTools <= 0 {
				trace = append(trace, ToolTraceEntry{
					Method:  call.Method,
					Target:  call.Target,
					Status:  "blocked",
					Summary: fmt.Sprintf("Blocked: exceeded max %d /mcp calls per assistant query", MaxToolCallsPerQuery),
				})
				toolOutputs = append(toolOutputs, fmt.Sprintf("[BLOCKED %s %s]: per-query tool budget exhausted", call.Method, call.Target))
				continue
			}

			normMethod, normTarget, allowed, blockReason := NormalizeAndValidateMCPCall(call.Method, call.Target)
			if !allowed {
				trace = append(trace, ToolTraceEntry{
					Method:  normMethod,
					Target:  normTarget,
					Status:  "blocked",
					Summary: blockReason,
				})
				toolOutputs = append(toolOutputs, fmt.Sprintf("[BLOCKED %s %s]: %s", normMethod, normTarget, blockReason))
				continue
			}

			remainingTools--
			execRes := executeAllowedMCPCall(ctx, mcpSess, normMethod, normTarget, call.Arguments)
			trace = append(trace, execRes.entry)
			metering.MCPCalls++
			metering.MCPEstimatedTokens += execRes.entry.EstimatedTokens
			if execRes.verifiedRepoID != nil {
				if verifiedRepoID != nil && *verifiedRepoID != *execRes.verifiedRepoID && execRes.verifiedRecordID == nil {
					verifiedRecordID = nil
				}
				verifiedRepoID = execRes.verifiedRepoID
				touchedRepos[*execRes.verifiedRepoID] = struct{}{}
			}
			if execRes.verifiedRecordID != nil {
				verifiedRecordID = execRes.verifiedRecordID
			}
			if execRes.policyDraft != nil {
				policyDraft = execRes.policyDraft
			}
			toolOutputs = append(toolOutputs, fmt.Sprintf("[%s %s (%s)]: %s",
				normMethod, normTarget, execRes.entry.Status, truncateUTF8(execRes.rawOutput, 4500)))
		}
	}

	if answer == "" {
		if policyDraft != nil {
			answer = formatPolicyDraftMarkdown(policyDraft)
		} else {
			answer = "Completed read-only `/mcp` inspection. Review the tool trace below for details."
		}
	}

	if trace == nil {
		trace = []ToolTraceEntry{}
	}
	return QueryResponse{
		Answer:              answer,
		Mode:                ModeLLMMCP,
		Model:               s.planner.Model(),
		ToolTrace:           trace,
		ProposedPolicyDraft: policyDraft,
		SuggestedFollowups:  followups,
		Metering:            metering,
		GeneratedAt:         time.Now().UTC(),
	}
}

type mcpExecResult struct {
	entry            ToolTraceEntry
	rawOutput        string
	policyDraft      *PolicyDraft
	verifiedRepoID   *uuid.UUID
	verifiedRecordID *uuid.UUID
}

func executeAllowedMCPCall(
	ctx context.Context,
	mcpSess *mcp.ClientSession,
	method string,
	target string,
	args map[string]any,
) mcpExecResult {
	started := time.Now()
	if method == "resources/read" {
		res, err := mcpSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: target})
		latency := int(time.Since(started).Milliseconds())
		if err != nil {
			status := classifyClientError(err)
			return mcpExecResult{
				entry: ToolTraceEntry{
					Method:    method,
					Target:    target,
					Status:    status,
					LatencyMs: latency,
					Summary:   summarizeMCPError(err),
				},
				rawOutput: fmt.Sprintf(`{"error":%q}`, summarizeMCPError(err)),
			}
		}
		text := ""
		if res != nil && len(res.Contents) > 0 {
			text = res.Contents[0].Text
		}
		estTokens := telemetry.EstimateTextTokens(len(text))
		out := mcpExecResult{
			entry: ToolTraceEntry{
				Method:          method,
				Target:          target,
				Status:          "ok",
				LatencyMs:       latency,
				EstimatedTokens: estTokens,
				Summary:         summarizeResourceOutput(target, text),
			},
			rawOutput: text,
		}
		extractVerifiedIDs(target, text, &out.verifiedRepoID, &out.verifiedRecordID)
		return out
	}

	// tools/call
	callArgs := make(map[string]any, len(args)+1)
	for k, v := range args {
		callArgs[k] = v
	}
	if target == "draft_policy_change" {
		// Unconditionally enforce merge_existing=true in the embedded assistant so an LLM can never
		// pass merge_existing=false to silently wipe existing spec_overrides or org hard_* ceilings.
		callArgs["merge_existing"] = true
	}

	res, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      target,
		Arguments: callArgs,
	})
	latency := int(time.Since(started).Milliseconds())
	if err != nil {
		status := classifyClientError(err)
		return mcpExecResult{
			entry: ToolTraceEntry{
				Method:    method,
				Target:    target,
				Status:    status,
				LatencyMs: latency,
				Summary:   summarizeMCPError(err),
			},
			rawOutput: fmt.Sprintf(`{"error":%q}`, summarizeMCPError(err)),
		}
	}
	text := extractToolText(res)
	if res != nil && res.IsError {
		status := "error"
		if strings.Contains(strings.ToLower(text), "rate limit") || strings.Contains(strings.ToLower(text), "ceiling") {
			status = "rate_limited"
		}
		return mcpExecResult{
			entry: ToolTraceEntry{
				Method:          method,
				Target:          target,
				Status:          status,
				LatencyMs:       latency,
				EstimatedTokens: telemetry.EstimateTextTokens(len(text)),
				Summary:         truncateUTF8(strings.TrimSpace(text), 200),
			},
			rawOutput: text,
		}
	}

	estTokens := telemetry.EstimateTextTokens(len(text))
	out := mcpExecResult{
		entry: ToolTraceEntry{
			Method:          method,
			Target:          target,
			Status:          "ok",
			LatencyMs:       latency,
			EstimatedTokens: estTokens,
			Summary:         summarizeToolOutput(target, text),
		},
		rawOutput: text,
	}
	extractVerifiedIDs(target, text, &out.verifiedRepoID, &out.verifiedRecordID)

	if target == "draft_policy_change" {
		var dto quarantine.DraftPolicyChangeDTO
		if err := json.Unmarshal([]byte(text), &dto); err == nil {
			out.policyDraft = buildPolicyDraftFromDTO(dto)
		}
	}
	return out
}

func buildPolicyDraftFromDTO(dto quarantine.DraftPolicyChangeDTO) *PolicyDraft {
	endpoint := "/api/v1/orgs/current/policy"
	if dto.Scope == "repo" && dto.RepoID != nil {
		endpoint = fmt.Sprintf("/api/v1/repos/%s/policy", dto.RepoID.String())
	}
	changes := dto.Changes
	if changes == nil {
		changes = []quarantine.PolicyFieldDiffDTO{}
	}
	clamped := dto.Clamped
	if clamped == nil {
		clamped = []policy.ClampedField{}
	}
	overrides := dto.ProposedOverrides
	if overrides == nil {
		overrides = map[string]any{}
	}
	return &PolicyDraft{
		DryRunOnly:                true,
		RequiresHumanConfirmation: true,
		OrgID:                     dto.OrgID,
		BasePolicyRevision:        dto.BasePolicyRevision,
		Scope:                     dto.Scope,
		RepoID:                    dto.RepoID,
		RepoGithubFullName:        dto.RepoGithubFullName,
		ProposedOverrides:         overrides,
		Changes:                   changes,
		Clamped:                   clamped,
		ApplyEndpoint:             endpoint,
		ApplyMethod:               http.MethodPut,
		ApplyInstructions:         dto.ApplyInstructions,
	}
}

func (s *Service) runDeterministicFallback(
	ctx context.Context,
	mcpSess *mcp.ClientSession,
	tc tenant.Context,
	req QueryRequest,
	reason string,
	circuitBroken bool,
) QueryResponse {
	var (
		trace       []ToolTraceEntry
		metering    = MeteringSummary{BudgetCircuitBroken: circuitBroken}
		sections    []string
		policyDraft *PolicyDraft
		followups   []string
	)

	lower := strings.ToLower(req.Message)
	repoRef := ""
	if req.Context.RepoID != nil {
		repoRef = req.Context.RepoID.String()
	} else if tc.RepoID != nil {
		repoRef = tc.RepoID.String()
	} else if strings.TrimSpace(req.Context.RepoFullName) != "" {
		repoRef = strings.TrimSpace(req.Context.RepoFullName)
	}

	runCall := func(method, target string, args map[string]any) mcpExecResult {
		normMethod, normTarget, allowed, blockReason := NormalizeAndValidateMCPCall(method, target)
		if !allowed {
			entry := ToolTraceEntry{Method: normMethod, Target: normTarget, Status: "blocked", Summary: blockReason}
			trace = append(trace, entry)
			return mcpExecResult{entry: entry}
		}
		res := executeAllowedMCPCall(ctx, mcpSess, normMethod, normTarget, args)
		trace = append(trace, res.entry)
		metering.MCPCalls++
		metering.MCPEstimatedTokens += res.entry.EstimatedTokens
		return res
	}

	// 1. Check if the operator is asking to draft/preview a policy rule change.
	if overrides, scopeHint, wantsDraft := parseDeterministicPolicyDraft(lower); wantsDraft {
		targetScope := scopeHint
		if targetScope == "" {
			if repoRef != "" {
				targetScope = "repo"
			} else {
				targetScope = "org"
			}
		}
		args := map[string]any{
			"scope":              targetScope,
			"merge_existing":     true,
			"proposed_overrides": overrides,
		}
		if targetScope == "repo" {
			args["repo"] = repoRef
		}
		res := runCall("tools/call", "draft_policy_change", args)
		if res.policyDraft != nil {
			policyDraft = res.policyDraft
			sections = append(sections, formatPolicyDraftMarkdown(policyDraft))
		} else {
			sections = append(sections, "Could not draft policy change: "+res.entry.Summary)
		}
		followups = []string{
			"Diagnose repository setup and budgets",
			"Summarize pending approvals",
		}
	}

	// 2. Quarantine record bundle inspection when on a record or explicitly asked.
	if policyDraft == nil && req.Context.QuarantineRecordID != nil &&
		(strings.Contains(lower, "bundle") || strings.Contains(lower, "quarantine") ||
			strings.Contains(lower, "why") || strings.Contains(lower, "override") ||
			strings.Contains(lower, "cooldown") || strings.Contains(lower, "inspect") ||
			strings.Contains(lower, "explain")) {
		uri := fmt.Sprintf("quarantine://records/%s/bundle?detail=summary", req.Context.QuarantineRecordID.String())
		res := runCall("resources/read", uri, nil)
		if res.entry.Status == "ok" {
			sections = append(sections, formatBundleMarkdown(res.rawOutput))
		} else {
			sections = append(sections, "Quarantine record bundle unavailable: "+res.entry.Summary)
		}
	}

	// 3. Setup / webhook / burn-in / policy diagnostics.
	wantsSetup := strings.Contains(lower, "diagnos") || strings.Contains(lower, "setup") ||
		strings.Contains(lower, "webhook") || strings.Contains(lower, "burn-in") ||
		strings.Contains(lower, "burn in") || strings.Contains(lower, "pr merge") ||
		strings.Contains(lower, "ingest") || strings.Contains(lower, "policy") ||
		strings.HasPrefix(req.Context.Pathname, "/settings")
	if policyDraft == nil && repoRef != "" && wantsSetup && metering.MCPCalls < MaxToolCallsPerQuery {
		diagRes := runCall("tools/call", "diagnose_repo_setup", map[string]any{"repo": repoRef})
		if diagRes.entry.Status == "ok" {
			sections = append(sections, formatSetupDiagnosticsMarkdown(diagRes.rawOutput))
		} else {
			sections = append(sections, "Repository setup diagnostics unavailable: "+diagRes.entry.Summary)
		}
		if metering.MCPCalls < MaxToolCallsPerQuery {
			polRes := runCall("resources/read", "quarantine://repos/"+url.PathEscape(repoRef)+"/policy", nil)
			if polRes.entry.Status == "ok" {
				sections = append(sections, formatRepoPolicyMarkdown(polRes.rawOutput))
			}
		}
	}

	// 4. Approvals & Analytics overview (explicitly asked or default workspace briefing).
	wantsApprovals := strings.Contains(lower, "approval") || strings.Contains(lower, "pending") ||
		strings.Contains(lower, "inbox") || strings.Contains(lower, "proposal") ||
		strings.HasPrefix(req.Context.Pathname, "/approvals")
	wantsAnalytics := strings.Contains(lower, "analytic") || strings.Contains(lower, "mttu") ||
		strings.Contains(lower, "noise") || strings.Contains(lower, "overview") ||
		strings.Contains(lower, "summary") || strings.Contains(lower, "budget") ||
		strings.HasPrefix(req.Context.Pathname, "/analytics")

	if policyDraft == nil && (wantsApprovals || len(sections) == 0) && metering.MCPCalls < MaxToolCallsPerQuery {
		args := map[string]any{"limit": 10}
		if req.Context.RepoID != nil {
			args["repo_id"] = req.Context.RepoID.String()
		}
		appRes := runCall("tools/call", "list_pending_approvals", args)
		if appRes.entry.Status == "ok" {
			sections = append(sections, formatApprovalsMarkdown(appRes.rawOutput))
		}
	}

	if policyDraft == nil && (wantsAnalytics || len(sections) == 0) && metering.MCPCalls < MaxToolCallsPerQuery {
		args := map[string]any{"days": 30}
		if req.Context.RepoID != nil {
			args["repo_id"] = req.Context.RepoID.String()
		}
		anRes := runCall("tools/call", "get_analytics_overview", args)
		if anRes.entry.Status == "ok" {
			sections = append(sections, formatAnalyticsMarkdown(anRes.rawOutput))
		}
	}

	if len(followups) == 0 {
		followups = defaultFollowupsForContext(req.Context)
	}

	answer := strings.Join(sections, "\n\n")
	if strings.TrimSpace(answer) == "" {
		answer = "Completed deterministic `/mcp` inspection. Select a repository or quarantine record for deeper context."
	}
	if trace == nil {
		trace = []ToolTraceEntry{}
	}

	return QueryResponse{
		Answer:              answer,
		Mode:                ModeDeterministicFallback,
		FallbackReason:      reason,
		Model:               "deterministic-mcp-router",
		ToolTrace:           trace,
		ProposedPolicyDraft: policyDraft,
		SuggestedFollowups:  followups,
		Metering:            metering,
		GeneratedAt:         time.Now().UTC(),
	}
}

var (
	reBurnIn   = regexp.MustCompile(`burn[\s_-]?in(?:[\s_-]?runs)?\s*(?:to|=|:)?\s*(\d+)`)
	reSLADays  = regexp.MustCompile(`sla(?:[\s_-]?days)?\s*(?:to|=|:)?\s*(\d+)`)
	reMaxSpecs = regexp.MustCompile(`max(?:[\s_-]?quarantined(?:[\s_-]?specs)?)?\s*(?:to|=|:)?\s*(\d+)`)
	reCooldown = regexp.MustCompile(`cooldown(?:[\s_-]?hours)?\s*(?:to|=|:)?\s*(\d+)`)
)

func parseDeterministicPolicyDraft(lower string) (map[string]any, string, bool) {
	changeVerb := strings.Contains(lower, "set ") || strings.Contains(lower, "change ") ||
		strings.Contains(lower, "draft ") || strings.Contains(lower, "update ") ||
		strings.Contains(lower, "enable ") || strings.Contains(lower, "disable ") ||
		strings.Contains(lower, "switch ") || strings.Contains(lower, "increase ") ||
		strings.Contains(lower, "lower ") || strings.Contains(lower, "preview ")
	if !changeVerb {
		return nil, "", false
	}

	overrides := make(map[string]any)
	if m := reBurnIn.FindStringSubmatch(lower); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			overrides["burn_in_runs"] = n
		}
	}
	if m := reSLADays.FindStringSubmatch(lower); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			overrides["sla_days"] = n
		}
	}
	if m := reMaxSpecs.FindStringSubmatch(lower); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			overrides["max_quarantined_specs"] = n
		}
	}
	if m := reCooldown.FindStringSubmatch(lower); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			overrides["repropose_cooldown_hours"] = n
		}
	}
	if strings.Contains(lower, "shadow mode") || strings.Contains(lower, "shadow_mode") {
		if strings.Contains(lower, "disable") || strings.Contains(lower, "turn off") || strings.Contains(lower, "false") {
			overrides["shadow_mode"] = false
		} else {
			overrides["shadow_mode"] = true
		}
	}
	switch {
	case strings.Contains(lower, "guardrailed_recovery") || strings.Contains(lower, "guardrailed recovery"):
		overrides["autonomy_template"] = policy.TemplateGuardrailedRecovery
	case strings.Contains(lower, "evidence_autonomous") || strings.Contains(lower, "evidence autonomous"):
		overrides["autonomy_template"] = policy.TemplateEvidenceAutonomous
	case strings.Contains(lower, "supervised_hitl") || strings.Contains(lower, "supervised hitl"):
		overrides["autonomy_template"] = policy.TemplateSupervisedHITL
	}
	if strings.Contains(lower, "auto_unquarantine") || strings.Contains(lower, "auto-unquarantine") || strings.Contains(lower, "auto unquarantine") {
		if strings.Contains(lower, "disable") || strings.Contains(lower, "false") {
			overrides["auto_unquarantine_after_burnin"] = false
		} else {
			overrides["auto_unquarantine_after_burnin"] = true
		}
	}
	if strings.Contains(lower, "skip") && strings.Contains(lower, "enforcement") {
		overrides["default_enforcement_mode"] = policy.ModeSkip
	} else if strings.Contains(lower, "soft_fail") && strings.Contains(lower, "enforcement") {
		overrides["default_enforcement_mode"] = policy.ModeSoftFail
	}

	if len(overrides) == 0 {
		return nil, "", false
	}

	scopeHint := ""
	if strings.Contains(lower, "org ") || strings.Contains(lower, "organization") || strings.Contains(lower, "org-wide") {
		scopeHint = "org"
	} else if strings.Contains(lower, "repo") || strings.Contains(lower, "repository") {
		scopeHint = "repo"
	}
	return overrides, scopeHint, true
}

func formatPolicyDraftMarkdown(d *PolicyDraft) string {
	target := "organization policy"
	if d.Scope == "repo" {
		if d.RepoGithubFullName != "" {
			target = fmt.Sprintf("repository `%s`", d.RepoGithubFullName)
		} else {
			target = "repository policy"
		}
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**Dry-run policy draft for %s** (not applied yet — review and click **Apply Policy Change** to confirm):\n", target))
	if len(d.Changes) == 0 {
		b.WriteString("- No effective policy fields would change under the proposed overrides.\n")
	} else {
		for _, ch := range d.Changes {
			b.WriteString(fmt.Sprintf("- `%s`: `%v` -> `%v`\n", ch.Field, ch.Current, ch.Proposed))
		}
	}
	if len(d.Clamped) > 0 {
		b.WriteString("\n**Clamped by hard limits:**\n")
		for _, cl := range d.Clamped {
			b.WriteString(fmt.Sprintf("- `%s`: requested `%v`, applied `%v` (%s: %s)\n", cl.Key, cl.Requested, cl.Applied, cl.LimitSource, cl.Reason))
		}
	}
	return strings.TrimSpace(b.String())
}

func formatSetupDiagnosticsMarkdown(raw string) string {
	var diag quarantine.RepoSetupDiagnosticsDTO
	if err := json.Unmarshal([]byte(raw), &diag); err != nil {
		return "Repository setup diagnostics retrieved."
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**Repository Setup Diagnostics (`%s`)**:\n", diag.RepoGithubFullName))
	b.WriteString(fmt.Sprintf("- Default branch: `%s` | Rerun workflow: `%s`\n", diag.DefaultBranch, diag.RerunWorkflowFile))
	b.WriteString(fmt.Sprintf("- GitHub App bound: `%v` | PR-merge auto Burn-In webhook: `%v`\n", diag.GitHubInstallationBound, diag.Webhook.GitHubIntegrationEnabled && diag.Webhook.AutoBurnInOnPRMerge))
	b.WriteString(fmt.Sprintf("- 7d ingest runs: `%d` total (`%d` CI, `%d` PR) | Active quarantine budget: `%d/%d`\n",
		diag.Ingest.TotalRuns7d, diag.Ingest.CIRuns7d, diag.Ingest.PRRuns7d, diag.Budget.ActiveCount, diag.Budget.Limit))
	if len(diag.Findings) > 0 {
		b.WriteString("- **Findings:**\n")
		for _, f := range diag.Findings {
			b.WriteString("  - " + f + "\n")
		}
	}
	return strings.TrimSpace(b.String())
}

func formatRepoPolicyMarkdown(raw string) string {
	var pol quarantine.RepoPolicyResourceDTO
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return ""
	}
	eff := pol.ResolvedPolicy.Effective
	return fmt.Sprintf("**Active Effective Policy (`%s`)**: template=`%s`, shadow_mode=`%v`, autonomy_paused=`%v`, enforcement=`%s`, burn_in_runs=`%d`, sla_days=`%d`, auto_unquarantine=`%v`.",
		pol.RepoGithubFullName, eff.AutonomyTemplate, eff.ShadowMode, eff.AutonomyPaused, eff.DefaultEnforcementMode, eff.BurnInRuns, eff.SLADays, eff.AutoUnquarantineAfterBurnIn)
}

func formatBundleMarkdown(raw string) string {
	var bundle quarantine.QuarantineDiagnosticBundleDTO
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return "Quarantine bundle retrieved."
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**Quarantine Bundle (`%s`)**:\n", bundle.Quarantine.CanonicalName))
	b.WriteString(fmt.Sprintf("- State: `%s` | Mode: `%s` | Masked CI hits: `%d` | Open drift incidents: `%d` | Reruns: `%d`\n",
		bundle.Quarantine.Status, bundle.Quarantine.EnforcementMode, bundle.Quarantine.MaskedCIHits, len(bundle.DriftIncidents), len(bundle.Reruns)))
	if bundle.HumanOverride != nil {
		b.WriteString(fmt.Sprintf("- **Human Override (`%s`)**: %s", bundle.HumanOverride.Decision, bundle.HumanOverride.Reason))
		if bundle.HumanOverride.CooldownUntil != nil {
			b.WriteString(fmt.Sprintf(" (cooldown until %s)", bundle.HumanOverride.CooldownUntil.UTC().Format(time.RFC3339)))
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

func formatApprovalsMarkdown(raw string) string {
	var payload struct {
		Count int                             `json:"count"`
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return "Pending approvals queried."
	}
	if payload.Count == 0 {
		return "**Pending Approvals**: 0 open HITL approval requests."
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**Pending Approvals (%d open)**:\n", payload.Count))
	limit := len(payload.Items)
	if limit > 5 {
		limit = 5
	}
	for i := 0; i < limit; i++ {
		item := payload.Items[i]
		b.WriteString(fmt.Sprintf("- `%s` on `%s` (%s, proposed by `%s`)\n",
			item.RequestType, item.CanonicalName, item.RepoGithubFullName, item.ProposedByActor))
	}
	return strings.TrimSpace(b.String())
}

func formatAnalyticsMarkdown(raw string) string {
	var ov quarantine.AnalyticsOverviewDTO
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return "Analytics overview queried."
	}
	s := ov.Summary
	return fmt.Sprintf("**Analytics Overview (%dd window)**: `%d` CI runs (`%d` unblocked, `%.1f%%`), `%d` known failures masked, `%d` skipped by manifest, `%d` active quarantines (`%.1f%%` of `%d` budget capacity), `%d` SLA breached.",
		ov.WindowDays, s.CIRunsTotal, s.CIRunsUnblocked, s.CIUnblockedRatePct, s.MaskedKnownFailures, s.SkippedByManifestCount, s.ActiveQuarantines, s.BudgetUtilizationPct, s.TotalBudgetCapacity, s.SLABreachedActive)
}

func defaultFollowupsForContext(c QueryContext) []string {
	if c.QuarantineRecordID != nil {
		return []string{
			"Explain this quarantine record and any human override",
			"Diagnose repository setup and Burn-In readiness",
			"Draft policy change to set burn_in_runs to 5",
		}
	}
	if c.RepoID != nil {
		return []string{
			"Diagnose repo setup and webhook readiness",
			"Draft policy change to enable shadow mode",
			"Summarize pending approvals and analytics",
		}
	}
	return []string{
		"Summarize pending approvals",
		"Show 30-day CI noise-saved analytics overview",
		"Draft org policy change to set burn_in_runs to 5",
	}
}

func normalizeQueryRequest(req QueryRequest) (QueryRequest, error) {
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		return QueryRequest{}, fmt.Errorf("%w: message is required", ErrValidation)
	}
	if utf8.RuneCountInString(msg) > MaxMessageChars {
		return QueryRequest{}, fmt.Errorf("%w: message exceeds max %d characters", ErrValidation, MaxMessageChars)
	}

	if len(req.History) > MaxHistoryTurns {
		req.History = req.History[len(req.History)-MaxHistoryTurns:]
	}
	normHistory := make([]HistoryTurn, 0, len(req.History))
	for _, h := range req.History {
		role := strings.ToLower(strings.TrimSpace(h.Role))
		if role != "user" && role != "assistant" {
			return QueryRequest{}, fmt.Errorf("%w: history role must be 'user' or 'assistant'", ErrValidation)
		}
		content := strings.TrimSpace(h.Content)
		if content == "" {
			continue
		}
		normHistory = append(normHistory, HistoryTurn{
			Role:    role,
			Content: truncateUTF8(content, MaxHistoryTurnChars),
		})
	}

	ctxNorm := QueryContext{
		Pathname:           truncateUTF8(strings.TrimSpace(req.Context.Pathname), 200),
		RepoID:             nonNilUUIDPtr(req.Context.RepoID),
		RepoFullName:       truncateUTF8(strings.TrimSpace(req.Context.RepoFullName), 200),
		QuarantineRecordID: nonNilUUIDPtr(req.Context.QuarantineRecordID),
		TestSpecID:         nonNilUUIDPtr(req.Context.TestSpecID),
		DriftIncidentID:    nonNilUUIDPtr(req.Context.DriftIncidentID),
	}

	return QueryRequest{
		Message: msg,
		Context: ctxNorm,
		History: normHistory,
	}, nil
}

func nonNilUUIDPtr(id *uuid.UUID) *uuid.UUID {
	if id == nil || *id == uuid.Nil {
		return nil
	}
	copied := *id
	return &copied
}

func extractToolText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc != nil {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func classifyClientError(err error) string {
	if err == nil {
		return "ok"
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "rate limit") || strings.Contains(low, "ceiling") || strings.Contains(low, "429") {
		return "rate_limited"
	}
	return "error"
}

func summarizeMCPError(err error) string {
	if err == nil {
		return ""
	}
	return truncateUTF8(strings.TrimSpace(err.Error()), 200)
}

func summarizeResourceOutput(uri, raw string) string {
	if strings.HasSuffix(uri, "/policy") {
		var pol quarantine.RepoPolicyResourceDTO
		if err := json.Unmarshal([]byte(raw), &pol); err == nil {
			return fmt.Sprintf("Loaded resolved policy for %s (template=%s, shadow=%v)", pol.RepoGithubFullName, pol.ResolvedPolicy.Effective.AutonomyTemplate, pol.ResolvedPolicy.Effective.ShadowMode)
		}
	}
	if strings.HasSuffix(uri, "/active") {
		var act struct {
			Items []any `json:"items"`
		}
		if err := json.Unmarshal([]byte(raw), &act); err == nil {
			return fmt.Sprintf("Loaded %d active quarantines", len(act.Items))
		}
	}
	if strings.Contains(uri, "/bundle") {
		var b quarantine.QuarantineDiagnosticBundleDTO
		if err := json.Unmarshal([]byte(raw), &b); err == nil {
			return fmt.Sprintf("Loaded %s bundle for %s (state=%s)", b.DetailLevel, b.Quarantine.CanonicalName, b.Quarantine.Status)
		}
	}
	return "Loaded MCP resource"
}

func summarizeToolOutput(tool, raw string) string {
	switch tool {
	case "diagnose_repo_setup":
		var d quarantine.RepoSetupDiagnosticsDTO
		if err := json.Unmarshal([]byte(raw), &d); err == nil {
			return fmt.Sprintf("Diagnosed %s (%d findings, %d runs/7d)", d.RepoGithubFullName, len(d.Findings), d.Ingest.TotalRuns7d)
		}
	case "list_pending_approvals":
		var p struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal([]byte(raw), &p); err == nil {
			return fmt.Sprintf("Found %d pending approvals", p.Count)
		}
	case "get_analytics_overview":
		var ov quarantine.AnalyticsOverviewDTO
		if err := json.Unmarshal([]byte(raw), &ov); err == nil {
			return fmt.Sprintf("Loaded %dd analytics (%d CI runs, %d active quarantines)", ov.WindowDays, ov.Summary.CIRunsTotal, ov.Summary.ActiveQuarantines)
		}
	case "draft_policy_change":
		var d quarantine.DraftPolicyChangeDTO
		if err := json.Unmarshal([]byte(raw), &d); err == nil {
			return fmt.Sprintf("Dry-run %s policy draft (%d changes, %d clamped)", d.Scope, len(d.Changes), len(d.Clamped))
		}
	}
	return "Executed read-only MCP tool"
}

func extractVerifiedIDs(target, raw string, repoIDOut **uuid.UUID, recordIDOut **uuid.UUID) {
	if strings.Contains(target, "/bundle") {
		var b quarantine.QuarantineDiagnosticBundleDTO
		if err := json.Unmarshal([]byte(raw), &b); err == nil && b.Quarantine.ID != uuid.Nil {
			rid := b.Quarantine.RepoID
			recID := b.Quarantine.ID
			*repoIDOut = &rid
			*recordIDOut = &recID
		}
		return
	}
	var generic struct {
		RepoID *uuid.UUID `json:"repo_id"`
	}
	if err := json.Unmarshal([]byte(raw), &generic); err == nil && generic.RepoID != nil && *generic.RepoID != uuid.Nil {
		rid := *generic.RepoID
		*repoIDOut = &rid
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}
