package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	JobKindAITelemetryAudit = "telemetry.ai_audit_sweep"

	DetectorRunawayToolLoop      = "runaway_tool_loop"
	DetectorThinkingTokenBloat   = "thinking_token_bloat"
	DetectorLowROIAgentProposals = "low_roi_agent_proposals"
	DetectorOversizedBundle      = "oversized_bundle"
	DetectorLLMRetryBurnSpike    = "llm_retry_burn_spike"
	DetectorLLMBudgetWarning     = "llm_budget_warning"
	DetectorLLMBudgetCapReached  = "llm_budget_cap_reached"
	DetectorMCPEgressCeiling     = "mcp_egress_ceiling"

	AlertStatusOpen         = "OPEN"
	AlertStatusAcknowledged = "ACKNOWLEDGED"
	AlertStatusResolved     = "RESOLVED"

	llmErrorSpikeMinCalls          = 5
	llmErrorSpikeRateThreshold     = 0.20
	llmTokenBloatSingleCallCeiling = 16_000
	lowROIMinDecidedProposals      = 5
	lowROIApprovalRateThreshold    = 0.40
	budgetWarningRatio             = 0.80
)

// AITelemetryAuditArgs triggers a tenant-isolated periodic sweep over LLM usage, MCP invocations,
// and agent proposal outcomes to detect wasteful spend and performance anomalies.
type AITelemetryAuditArgs struct{}

func (AITelemetryAuditArgs) Kind() string { return JobKindAITelemetryAudit }

func (AITelemetryAuditArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 3,
	}
}

// RecordLLMUsageInput captures non-sensitive metadata for a single platform LLM/embedding call.
type RecordLLMUsageInput struct {
	RepoID                 *uuid.UUID
	QuarantineRecordID     *uuid.UUID
	TestSpecID             *uuid.UUID
	Provider               string
	Model                  string
	PromptVersion          string
	Operation              string // drift_embed | drift_judge | pr_relevance_judge | ui_assistant
	InputTokens            int
	CachedInputTokens      int
	OutputTokens           int
	ThinkingTokens         int
	TotalTokens            int
	LatencyMs              int
	HTTPStatus             int
	RetryAttempt           int
	EstimatedCostUSDMicros int64
	OutcomeVerdict         string
	Confidence             *float64
	ErrorCode              string
	CircuitBroken          bool
}

// RecordMCPInvocationInput captures metadata for one /mcp resource read or tool call.
type RecordMCPInvocationInput struct {
	RepoID                  *uuid.UUID
	QuarantineRecordID      *uuid.UUID
	ClientName              string
	ClientVersion           string
	Method                  string // resources/read | tools/call
	TargetName              string
	DetailLevel             string // "" | summary | full
	RequestBytes            int
	ResponseBytes           int
	EstimatedResponseTokens int
	LatencyMs               int
	Status                  string // ok | 403_forbidden | 404_not_found | 409_conflict | 429_rate_limited | error
	ErrorCode               string
	ProductiveTransition    bool
	AdvisoryAgentTokensUsed *int
}

// LLMBudgetCheckResult describes whether an outbound platform LLM call is allowed or circuit-broken.
type LLMBudgetCheckResult struct {
	Allowed            bool
	Reason             string
	MonthlyTokensUsed  int64
	MonthlyTokenBudget int
	DailyCostUSDMicros int64
	DailyCostCapMicros int64
	RecentErrorRate    float64
	RecentCalls15m     int64
}

// MCPRateLimitResult describes whether an /mcp call targeting a quarantine record is permitted.
type MCPRateLimitResult struct {
	Allowed      bool
	RecentCalls  int64
	LimitPer15m  int
	AutoRevoked  bool
	InvocationID uuid.UUID
	Reason       string
}

// MCPEgressCheckResult describes whether an /mcp call is permitted under daily org & repo egress ceilings.
type MCPEgressCheckResult struct {
	Allowed           bool
	DailyTokensUsed   int64
	DailyTokenCeiling int
	Scope             string
}

// AITelemetrySummaryInput filters GET /api/v1/analytics/ai-telemetry.
type AITelemetrySummaryInput struct {
	Days   int
	RepoID *uuid.UUID
}

// AILlmTotalsDTO aggregates platform-metered LLM metrics over the requested window.
type AILlmTotalsDTO struct {
	RequestsTotal          int64   `json:"requests_total"`
	ErrorsTotal            int64   `json:"errors_total"`
	CircuitBrokenTotal     int64   `json:"circuit_broken_total"`
	InputTokens            int64   `json:"input_tokens"`
	CachedInputTokens      int64   `json:"cached_input_tokens"`
	OutputTokens           int64   `json:"output_tokens"`
	ThinkingTokens         int64   `json:"thinking_tokens"`
	TotalTokens            int64   `json:"total_tokens"`
	EstimatedCostUSDMicros int64   `json:"estimated_cost_usd_micros"`
	EstimatedCostUSD       float64 `json:"estimated_cost_usd"`
}

// AIMcpTotalsDTO aggregates /mcp invocation metrics over the requested window.
type AIMcpTotalsDTO struct {
	CallsTotal              int64 `json:"calls_total"`
	ErrorsTotal             int64 `json:"errors_total"`
	RateLimitedTotal        int64 `json:"rate_limited_total"`
	ProductiveTransitions   int64 `json:"productive_transitions"`
	EstimatedResponseTokens int64 `json:"estimated_response_tokens"`
}

// AIBudgetStatusDTO compares current monthly/daily spend against active resolved policy budgets.
type AIBudgetStatusDTO struct {
	MonthlyTokensUsed            int64   `json:"monthly_tokens_used"`
	MonthlyTokenBudget           int     `json:"monthly_token_budget"`
	MonthlyUtilizationPct        float64 `json:"monthly_utilization_pct"`
	DailyCostUSDMicros           int64   `json:"daily_cost_usd_micros"`
	DailyCostCapUSD              float64 `json:"daily_cost_cap_usd"`
	DailyCostUtilizationPct      float64 `json:"daily_cost_utilization_pct"`
	DailyMCPResponseTokens       int64   `json:"daily_mcp_response_tokens"`
	DailyMCPResponseTokenCeiling int     `json:"daily_mcp_response_token_ceiling"`
	BudgetCapReached             bool    `json:"budget_cap_reached"`
}

// AIDailyPointDTO represents one UTC day in the AI/MCP telemetry time series.
type AIDailyPointDTO struct {
	Date                   string  `json:"date"`
	LLMRequestsTotal       int64   `json:"llm_requests_total"`
	LLMErrorsTotal         int64   `json:"llm_errors_total"`
	LLMCircuitBrokenTotal  int64   `json:"llm_circuit_broken_total"`
	LLMInputTokens         int64   `json:"llm_input_tokens"`
	LLMCachedInputTokens   int64   `json:"llm_cached_input_tokens"`
	LLMOutputTokens        int64   `json:"llm_output_tokens"`
	LLMThinkingTokens      int64   `json:"llm_thinking_tokens"`
	LLMTotalTokens         int64   `json:"llm_total_tokens"`
	LLMEstimatedCostUSD    float64 `json:"llm_estimated_cost_usd"`
	MCPCallsTotal          int64   `json:"mcp_calls_total"`
	MCPErrorsTotal         int64   `json:"mcp_errors_total"`
	MCPRateLimitedTotal    int64   `json:"mcp_rate_limited_total"`
	MCPProductiveCount     int64   `json:"mcp_productive_transitions"`
	MCPEstimatedRespTokens int64   `json:"mcp_estimated_response_tokens"`
}

// LLMOperationBreakdownDTO groups internal LLM spend by (operation, model).
type LLMOperationBreakdownDTO struct {
	Operation              string  `json:"operation"`
	Model                  string  `json:"model"`
	RequestCount           int64   `json:"request_count"`
	ErrorCount             int64   `json:"error_count"`
	InputTokens            int64   `json:"input_tokens"`
	CachedInputTokens      int64   `json:"cached_input_tokens"`
	OutputTokens           int64   `json:"output_tokens"`
	ThinkingTokens         int64   `json:"thinking_tokens"`
	TotalTokens            int64   `json:"total_tokens"`
	EstimatedCostUSDMicros int64   `json:"estimated_cost_usd_micros"`
	AvgLatencyMs           float64 `json:"avg_latency_ms"`
}

// MCPTargetBreakdownDTO groups /mcp usage by (method, target_name).
type MCPTargetBreakdownDTO struct {
	Method                  string  `json:"method"`
	TargetName              string  `json:"target_name"`
	CallCount               int64   `json:"call_count"`
	ErrorCount              int64   `json:"error_count"`
	RateLimitedCount        int64   `json:"rate_limited_count"`
	ProductiveCount         int64   `json:"productive_count"`
	EstimatedResponseTokens int64   `json:"estimated_response_tokens"`
	AvgLatencyMs            float64 `json:"avg_latency_ms"`
}

// AITelemetrySummaryDTO is returned by GET /api/v1/analytics/ai-telemetry.
type AITelemetrySummaryDTO struct {
	WindowDays            int                           `json:"window_days"`
	WindowStart           string                        `json:"window_start"`
	WindowEnd             string                        `json:"window_end"`
	RepoID                *uuid.UUID                    `json:"repo_id,omitempty"`
	LLMTotals             AILlmTotalsDTO                `json:"llm_totals"`
	MCPTotals             AIMcpTotalsDTO                `json:"mcp_totals"`
	BudgetStatus          AIBudgetStatusDTO             `json:"budget_status"`
	OpenWasteAlertsCount  int64                         `json:"open_waste_alerts_count"`
	DailySeries           []AIDailyPointDTO             `json:"daily_series"`
	LLMByOperation        []LLMOperationBreakdownDTO    `json:"llm_by_operation"`
	MCPByTarget           []MCPTargetBreakdownDTO       `json:"mcp_by_target"`
	HumanAgreementSummary []LLMHumanAgreementSummaryDTO `json:"human_agreement_summary"`
	GeneratedAt           time.Time                     `json:"generated_at"`
}

// AIWasteAlertDTO is the API representation of an ai_waste_alerts row.
type AIWasteAlertDTO struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	RepoID             *uuid.UUID      `json:"repo_id,omitempty"`
	QuarantineRecordID *uuid.UUID      `json:"quarantine_record_id,omitempty"`
	DetectorType       string          `json:"detector_type"`
	Severity           string          `json:"severity"`
	DedupeKey          string          `json:"dedupe_key"`
	Status             string          `json:"status"`
	Title              string          `json:"title"`
	Summary            string          `json:"summary"`
	RecommendedAction  string          `json:"recommended_action"`
	Metadata           json.RawMessage `json:"metadata"`
	AcknowledgedByUser *string         `json:"acknowledged_by_user,omitempty"`
	AcknowledgedAt     *time.Time      `json:"acknowledged_at,omitempty"`
	ResolvedAt         *time.Time      `json:"resolved_at,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// ListAIWasteAlertsFilter filters GET /api/v1/analytics/ai-waste-alerts.
type ListAIWasteAlertsFilter struct {
	RepoID       *uuid.UUID
	Status       string
	DetectorType string
	Limit        int32
	Offset       int32
}

// ListAIWasteAlertsResponse is returned by GET /api/v1/analytics/ai-waste-alerts.
type ListAIWasteAlertsResponse struct {
	Items      []AIWasteAlertDTO `json:"items"`
	HasMore    bool              `json:"has_more"`
	NextOffset *int32            `json:"next_offset,omitempty"`
}

// RecordLLMUsageEvent persists a single LLM/embedding usage event and updates daily AI rollups
// atomically inside WithTenantTx, then emits low-cardinality Prometheus metrics and optional OTLP spans.
func (s *Service) RecordLLMUsageEvent(ctx context.Context, in RecordLLMUsageInput) error {
	_, err := s.RecordLLMUsageEventReturningID(ctx, in)
	return err
}

// RecordLLMUsageEventReturningID persists a single LLM/embedding usage event and returns its
// inserted UUID so downstream records/incidents can bind Layer 3 feedback to the exact evaluation.
func (s *Service) RecordLLMUsageEventReturningID(ctx context.Context, in RecordLLMUsageInput) (uuid.UUID, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return uuid.Nil, tenant.ErrMissingTenantContext
	}
	provider := strings.TrimSpace(in.Provider)
	if provider == "" {
		provider = "unknown"
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		model = "unknown"
	}
	op := strings.TrimSpace(in.Operation)
	switch op {
	case "drift_embed", "drift_judge", "pr_relevance_judge", "ui_assistant":
	default:
		return uuid.Nil, fmt.Errorf("%w: invalid llm operation %q", ErrValidation, op)
	}
	retryAttempt := in.RetryAttempt
	if retryAttempt < 1 {
		retryAttempt = 1
	}

	norm := telemetry.LLMUsage{
		Provider:               provider,
		Model:                  model,
		PromptVersion:          truncateError(strings.TrimSpace(in.PromptVersion), 128),
		InputTokens:            in.InputTokens,
		CachedInputTokens:      in.CachedInputTokens,
		OutputTokens:           in.OutputTokens,
		ThinkingTokens:         in.ThinkingTokens,
		TotalTokens:            in.TotalTokens,
		LatencyMs:              in.LatencyMs,
		HTTPStatus:             in.HTTPStatus,
		EstimatedCostUSDMicros: in.EstimatedCostUSDMicros,
	}.Normalize()

	var confParam pgtype.Float8
	if in.Confidence != nil && !math.IsNaN(*in.Confidence) && !math.IsInf(*in.Confidence, 0) {
		c := *in.Confidence
		if c < 0 {
			c = 0
		}
		if c > 1 {
			c = 1
		}
		confParam = pgtype.Float8{Float64: c, Valid: true}
	}

	errCode := truncateError(strings.TrimSpace(in.ErrorCode), 120)
	verdict := truncateError(strings.TrimSpace(in.OutcomeVerdict), 64)
	isErr := errCode != "" || norm.HTTPStatus >= 400
	errDelta := int32(0)
	if isErr {
		errDelta = 1
	}
	cbDelta := int32(0)
	if in.CircuitBroken {
		cbDelta = 1
	}

	todayUTC := utcDateOnly(time.Now().UTC())
	var insertedID uuid.UUID
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		evRow, err := q.InsertLLMUsageEvent(ctx, sqlcdb.InsertLLMUsageEventParams{
			OrgID:                  tc.OrgID,
			RepoID:                 in.RepoID,
			QuarantineRecordID:     in.QuarantineRecordID,
			TestSpecID:             in.TestSpecID,
			Provider:               norm.Provider,
			Model:                  norm.Model,
			PromptVersion:          norm.PromptVersion,
			Operation:              op,
			InputTokens:            clampToInt32(norm.InputTokens),
			CachedInputTokens:      clampToInt32(norm.CachedInputTokens),
			OutputTokens:           clampToInt32(norm.OutputTokens),
			ThinkingTokens:         clampToInt32(norm.ThinkingTokens),
			TotalTokens:            clampToInt32(norm.TotalTokens),
			LatencyMs:              clampToInt32(norm.LatencyMs),
			HttpStatus:             clampToInt32(norm.HTTPStatus),
			RetryAttempt:           clampToInt32(retryAttempt),
			EstimatedCostUsdMicros: norm.EstimatedCostUSDMicros,
			OutcomeVerdict:         verdict,
			Confidence:             confParam,
			ErrorCode:              errCode,
			CircuitBroken:          in.CircuitBroken,
		})
		if err != nil {
			return err
		}
		insertedID = evRow.ID

		return q.UpsertAnalyticsDailyAIMetricsLLM(ctx, sqlcdb.UpsertAnalyticsDailyAIMetricsLLMParams{
			OrgID:                     tc.OrgID,
			BucketDate:                pgtype.Date{Time: todayUTC, Valid: true},
			LlmRequestsTotal:          1,
			LlmErrorsTotal:            errDelta,
			LlmCircuitBrokenTotal:     cbDelta,
			LlmInputTokens:            int64(norm.InputTokens),
			LlmCachedInputTokens:      int64(norm.CachedInputTokens),
			LlmOutputTokens:           int64(norm.OutputTokens),
			LlmThinkingTokens:         int64(norm.ThinkingTokens),
			LlmTotalTokens:            int64(norm.TotalTokens),
			LlmEstimatedCostUsdMicros: norm.EstimatedCostUSDMicros,
			RepoID:                    in.RepoID,
		})
	})
	if err != nil {
		return uuid.Nil, err
	}

	metricStatus := "ok"
	if in.CircuitBroken {
		metricStatus = "circuit_broken"
	} else if isErr {
		metricStatus = "error"
	}
	s.metricsRegistry().RecordLLMRequest(
		norm.Provider,
		norm.Model,
		op,
		metricStatus,
		norm.InputTokens,
		norm.OutputTokens,
		norm.ThinkingTokens,
		norm.LatencyMs,
	)
	if exp := s.spanExp(); exp != nil {
		exp.ExportLLMSpan(telemetry.LLMSpanEvent{
			Provider:       norm.Provider,
			Model:          norm.Model,
			Operation:      op,
			PromptVersion:  norm.PromptVersion,
			InputTokens:    norm.InputTokens,
			OutputTokens:   norm.OutputTokens,
			ThinkingTokens: norm.ThinkingTokens,
			LatencyMs:      norm.LatencyMs,
			HTTPStatus:     norm.HTTPStatus,
			CircuitBroken:  in.CircuitBroken,
			ErrorCode:      errCode,
		})
	}
	return insertedID, nil
}

// CheckLLMBudgetAndCircuitBreaker evaluates org/repo monthly token budget, daily USD cap,
// and recent 15m upstream 5xx/429 error rate BEFORE calling external LLM providers.
// Never blocks CI ingestion (Invariants #11 & #12): callers degrade gracefully to deterministic
// fallback / UNCERTAIN triage when Allowed == false.
func (s *Service) CheckLLMBudgetAndCircuitBreaker(ctx context.Context, repoID *uuid.UUID) (LLMBudgetCheckResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return LLMBudgetCheckResult{}, tenant.ErrMissingTenantContext
	}

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	window15m := now.Add(-15 * time.Minute)

	var res LLMBudgetCheckResult
	var raisedAlerts []sqlcdb.AiWasteAlert
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Always enforce org-wide spend strictly against org policy so repo-level overrides
		// can never bypass org FinOps ceilings (CWE-862).
		orgSnap, err := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, nil)
		if err != nil {
			return err
		}
		orgSpend, err := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
			OrgID:        tc.OrgID,
			BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
			BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
			RepoID:       nil,
		})
		if err != nil {
			return err
		}
		errStats, err := q.GetRecentLLMErrorRate(ctx, sqlcdb.GetRecentLLMErrorRateParams{
			OrgID:     tc.OrgID,
			CreatedAt: window15m,
		})
		if err != nil {
			return err
		}

		orgDailyCapMicros := int64(math.Round(orgSnap.Effective.AIDailyCostCapUSD * 1_000_000))
		orgMonthlyBudget := orgSnap.Effective.AIMonthlyTokenBudget
		var errRate float64
		if errStats.TotalCalls > 0 {
			errRate = float64(errStats.ErrorCalls) / float64(errStats.TotalCalls)
		}

		res = LLMBudgetCheckResult{
			Allowed:            true,
			MonthlyTokensUsed:  orgSpend.MonthlyLlmTokens,
			MonthlyTokenBudget: orgMonthlyBudget,
			DailyCostUSDMicros: orgSpend.DailyLlmCostUsdMicros,
			DailyCostCapMicros: orgDailyCapMicros,
			RecentErrorRate:    errRate,
			RecentCalls15m:     errStats.TotalCalls,
		}

		// 1a. Check 100% org-wide monthly token budget OR daily USD cost cap.
		orgTokenCapHit := orgMonthlyBudget > 0 && orgSpend.MonthlyLlmTokens >= int64(orgMonthlyBudget)
		orgCostCapHit := orgDailyCapMicros > 0 && orgSpend.DailyLlmCostUsdMicros >= orgDailyCapMicros
		if orgTokenCapHit || orgCostCapHit {
			res.Allowed = false
			res.Reason = DetectorLLMBudgetCapReached
			meta, _ := json.Marshal(map[string]any{
				"scope":                 "org",
				"monthly_tokens_used":   orgSpend.MonthlyLlmTokens,
				"monthly_token_budget":  orgMonthlyBudget,
				"daily_cost_usd_micros": orgSpend.DailyLlmCostUsdMicros,
				"daily_cost_cap_micros": orgDailyCapMicros,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:             tc.OrgID,
				RepoID:            nil,
				DetectorType:      DetectorLLMBudgetCapReached,
				Severity:          "critical",
				DedupeKey:         fmt.Sprintf("budget_cap:org:%s", todayUTC.Format("2006-01-02")),
				Title:             "Organization LLM budget cap reached — degraded to deterministic mode",
				Summary:           fmt.Sprintf("Org LLM usage reached cap (monthly tokens %d/%d, daily cost $%.2f/$%.2f). External LLM calls are paused while CI ingestion stays unaffected.", orgSpend.MonthlyLlmTokens, orgMonthlyBudget, float64(orgSpend.DailyLlmCostUsdMicros)/1e6, orgSnap.Effective.AIDailyCostCapUSD),
				RecommendedAction: "Review AI Telemetry breakdown or raise ai_monthly_token_budget / ai_daily_cost_cap_usd in organization policy.",
				Metadata:          meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raisedAlerts = append(raisedAlerts, alert)
			}
			return nil
		}

		// 1b. If repo-scoped, additionally enforce repo-scoped spend against repo-level policy.
		if repoID != nil && *repoID != uuid.Nil {
			repoSnap, rErr := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, repoID)
			if rErr != nil {
				return rErr
			}
			repoSpend, sErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
				OrgID:        tc.OrgID,
				BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
				BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
				RepoID:       repoID,
			})
			if sErr != nil {
				return sErr
			}
			repoDailyCapMicros := int64(math.Round(repoSnap.Effective.AIDailyCostCapUSD * 1_000_000))
			repoMonthlyBudget := repoSnap.Effective.AIMonthlyTokenBudget
			if (repoMonthlyBudget > 0 && repoSpend.MonthlyLlmTokens >= int64(repoMonthlyBudget)) ||
				(repoDailyCapMicros > 0 && repoSpend.DailyLlmCostUsdMicros >= repoDailyCapMicros) {
				res.Allowed = false
				res.Reason = DetectorLLMBudgetCapReached
				res.MonthlyTokensUsed = repoSpend.MonthlyLlmTokens
				res.MonthlyTokenBudget = repoMonthlyBudget
				res.DailyCostUSDMicros = repoSpend.DailyLlmCostUsdMicros
				res.DailyCostCapMicros = repoDailyCapMicros
				meta, _ := json.Marshal(map[string]any{
					"scope":                 "repo",
					"repo_id":               repoID,
					"monthly_tokens_used":   repoSpend.MonthlyLlmTokens,
					"monthly_token_budget":  repoMonthlyBudget,
					"daily_cost_usd_micros": repoSpend.DailyLlmCostUsdMicros,
					"daily_cost_cap_micros": repoDailyCapMicros,
				})
				alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
					OrgID:             tc.OrgID,
					RepoID:            repoID,
					DetectorType:      DetectorLLMBudgetCapReached,
					Severity:          "critical",
					DedupeKey:         fmt.Sprintf("budget_cap:repo:%s:%s", repoID.String(), todayUTC.Format("2006-01-02")),
					Title:             "Repository LLM budget cap reached — degraded to deterministic mode",
					Summary:           fmt.Sprintf("Repository LLM usage reached cap (monthly tokens %d/%d, daily cost $%.2f/$%.2f).", repoSpend.MonthlyLlmTokens, repoMonthlyBudget, float64(repoSpend.DailyLlmCostUsdMicros)/1e6, repoSnap.Effective.AIDailyCostCapUSD),
					RecommendedAction: "Review repository AI Telemetry breakdown or adjust repo policy budgets.",
					Metadata:          meta,
				})
				if aErr != nil {
					return aErr
				}
				if created {
					raisedAlerts = append(raisedAlerts, alert)
				}
				return nil
			}
			// Emit repo-level 80% warning without blocking when repo budget is tighter than org budget.
			repoTokenWarn := repoMonthlyBudget > 0 && float64(repoSpend.MonthlyLlmTokens) >= float64(repoMonthlyBudget)*budgetWarningRatio
			repoCostWarn := repoDailyCapMicros > 0 && float64(repoSpend.DailyLlmCostUsdMicros) >= float64(repoDailyCapMicros)*budgetWarningRatio
			if repoTokenWarn || repoCostWarn {
				meta, _ := json.Marshal(map[string]any{
					"scope":                 "repo",
					"repo_id":               repoID,
					"monthly_tokens_used":   repoSpend.MonthlyLlmTokens,
					"monthly_token_budget":  repoMonthlyBudget,
					"daily_cost_usd_micros": repoSpend.DailyLlmCostUsdMicros,
					"daily_cost_cap_micros": repoDailyCapMicros,
				})
				alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
					OrgID:             tc.OrgID,
					RepoID:            repoID,
					DetectorType:      DetectorLLMBudgetWarning,
					Severity:          "warning",
					DedupeKey:         fmt.Sprintf("budget_warn:repo:%s:%s", repoID.String(), todayUTC.Format("2006-01-02")),
					Title:             "Repository LLM budget reached 80% threshold",
					Summary:           fmt.Sprintf("Repository LLM spend crossed 80%% warning threshold (monthly tokens %d/%d, daily cost $%.2f/$%.2f).", repoSpend.MonthlyLlmTokens, repoMonthlyBudget, float64(repoSpend.DailyLlmCostUsdMicros)/1e6, repoSnap.Effective.AIDailyCostCapUSD),
					RecommendedAction: "Inspect top LLM operations for this repository before hitting the 100% cap.",
					Metadata:          meta,
				})
				if aErr != nil {
					return aErr
				}
				if created {
					raisedAlerts = append(raisedAlerts, alert)
				}
			}
		}

		// 2. Emit 80% org warning without blocking.
		tokenWarn := orgMonthlyBudget > 0 && float64(orgSpend.MonthlyLlmTokens) >= float64(orgMonthlyBudget)*budgetWarningRatio
		costWarn := orgDailyCapMicros > 0 && float64(orgSpend.DailyLlmCostUsdMicros) >= float64(orgDailyCapMicros)*budgetWarningRatio
		if tokenWarn || costWarn {
			meta, _ := json.Marshal(map[string]any{
				"monthly_tokens_used":   orgSpend.MonthlyLlmTokens,
				"monthly_token_budget":  orgMonthlyBudget,
				"daily_cost_usd_micros": orgSpend.DailyLlmCostUsdMicros,
				"daily_cost_cap_micros": orgDailyCapMicros,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:             tc.OrgID,
				RepoID:            nil,
				DetectorType:      DetectorLLMBudgetWarning,
				Severity:          "warning",
				DedupeKey:         fmt.Sprintf("budget_warn:%s", todayUTC.Format("2006-01-02")),
				Title:             "Platform LLM budget reached 80% threshold",
				Summary:           fmt.Sprintf("LLM spend crossed 80%% warning threshold (monthly tokens %d/%d, daily cost $%.2f/$%.2f).", orgSpend.MonthlyLlmTokens, orgMonthlyBudget, float64(orgSpend.DailyLlmCostUsdMicros)/1e6, orgSnap.Effective.AIDailyCostCapUSD),
				RecommendedAction: "Inspect top LLM operations and check for thinking-token bloat or noisy retries before hitting the 100% cap.",
				Metadata:          meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raisedAlerts = append(raisedAlerts, alert)
			}
		}

		// 3. Check 15m upstream 5xx/429 retry burn spike (>20%, min 5 calls).
		if errStats.TotalCalls >= llmErrorSpikeMinCalls && errRate > llmErrorSpikeRateThreshold {
			res.Allowed = false
			res.Reason = DetectorLLMRetryBurnSpike
			meta, _ := json.Marshal(map[string]any{
				"total_calls_15m": errStats.TotalCalls,
				"error_calls_15m": errStats.ErrorCalls,
				"error_rate":      errRate,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:             tc.OrgID,
				RepoID:            nil,
				DetectorType:      DetectorLLMRetryBurnSpike,
				Severity:          "critical",
				DedupeKey:         fmt.Sprintf("llm_5xx_spike:%s", now.Truncate(15*time.Minute).Format("2006-01-02T15:04")),
				Title:             "Upstream LLM 5xx/429 burn spike — circuit breaker active",
				Summary:           fmt.Sprintf("%.0f%% of recent LLM calls (%d/%d in last 15m) failed. Temporarily degraded to deterministic triage.", errRate*100, errStats.ErrorCalls, errStats.TotalCalls),
				RecommendedAction: "Check upstream LLM provider status and API key quota; deterministic Stage 1 and PR-diff overlap checks remain active.",
				Metadata:          meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raisedAlerts = append(raisedAlerts, alert)
			}
		}

		return nil
	})
	if err != nil {
		return LLMBudgetCheckResult{}, err
	}
	for _, a := range raisedAlerts {
		s.metricsRegistry().RecordWasteAlert(a.DetectorType, a.Severity)
	}
	return res, nil
}

// CheckMCPDailyEgressCeiling enforces server-side org-wide and optional repo-scoped daily /mcp
// response token ceilings BEFORE returning additional context. Raises a deduplicated warning alert
// and returns Allowed=false when the ceiling is reached.
func (s *Service) CheckMCPDailyEgressCeiling(ctx context.Context, repoID *uuid.UUID) (MCPEgressCheckResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return MCPEgressCheckResult{}, tenant.ErrMissingTenantContext
	}
	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)

	var out MCPEgressCheckResult
	var raisedAlerts []sqlcdb.AiWasteAlert

	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var err error
		out, raisedAlerts, err = checkMCPDailyEgressCeilingTx(ctx, q, tc.OrgID, repoID, monthStart, todayUTC)
		return err
	})
	if err != nil {
		return MCPEgressCheckResult{}, err
	}
	for _, a := range raisedAlerts {
		s.metricsRegistry().RecordWasteAlert(a.DetectorType, a.Severity)
	}
	return out, nil
}

func checkMCPDailyEgressCeilingTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID uuid.UUID,
	repoID *uuid.UUID,
	monthStart time.Time,
	todayUTC time.Time,
) (MCPEgressCheckResult, []sqlcdb.AiWasteAlert, error) {
	var raised []sqlcdb.AiWasteAlert

	orgSnap, err := resolveOrgOrRepoPolicyTx(ctx, q, orgID, nil)
	if err != nil {
		return MCPEgressCheckResult{}, nil, err
	}
	orgCeiling := orgSnap.Effective.MCPDailyResponseTokenCeiling
	orgSpend, err := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
		OrgID:        orgID,
		BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
		BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
		RepoID:       nil,
	})
	if err != nil {
		return MCPEgressCheckResult{}, nil, err
	}
	if orgCeiling > 0 && orgSpend.DailyMcpResponseTokens >= int64(orgCeiling) {
		meta, _ := json.Marshal(map[string]any{
			"scope":                     "org",
			"daily_mcp_response_tokens": orgSpend.DailyMcpResponseTokens,
			"daily_ceiling":             orgCeiling,
		})
		alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
			OrgID:             orgID,
			RepoID:            nil,
			DetectorType:      DetectorMCPEgressCeiling,
			Severity:          "warning",
			DedupeKey:         fmt.Sprintf("mcp_egress:org:%s", todayUTC.Format("2006-01-02")),
			Title:             "Organization daily /mcp context egress token ceiling reached",
			Summary:           fmt.Sprintf("Server-metered org /mcp response tokens reached %d / %d today; further context egress is rate-limited.", orgSpend.DailyMcpResponseTokens, orgCeiling),
			RecommendedAction: "Default MCP clients to ?detail=summary and verify etag caching to avoid redundant diagnostic bundle reads.",
			Metadata:          meta,
		})
		if aErr != nil {
			return MCPEgressCheckResult{}, nil, aErr
		}
		if created {
			raised = append(raised, alert)
		}
		return MCPEgressCheckResult{
			Allowed:           false,
			DailyTokensUsed:   orgSpend.DailyMcpResponseTokens,
			DailyTokenCeiling: orgCeiling,
			Scope:             "org",
		}, raised, nil
	}

	if repoID != nil && *repoID != uuid.Nil {
		repoSnap, rErr := resolveOrgOrRepoPolicyTx(ctx, q, orgID, repoID)
		if rErr != nil {
			return MCPEgressCheckResult{}, nil, rErr
		}
		repoCeiling := repoSnap.Effective.MCPDailyResponseTokenCeiling
		repoSpend, sErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
			OrgID:        orgID,
			BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
			BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
			RepoID:       repoID,
		})
		if sErr != nil {
			return MCPEgressCheckResult{}, nil, sErr
		}
		if repoCeiling > 0 && repoSpend.DailyMcpResponseTokens >= int64(repoCeiling) {
			meta, _ := json.Marshal(map[string]any{
				"scope":                     "repo",
				"repo_id":                   repoID,
				"daily_mcp_response_tokens": repoSpend.DailyMcpResponseTokens,
				"daily_ceiling":             repoCeiling,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:             orgID,
				RepoID:            repoID,
				DetectorType:      DetectorMCPEgressCeiling,
				Severity:          "warning",
				DedupeKey:         fmt.Sprintf("mcp_egress:repo:%s:%s", repoID.String(), todayUTC.Format("2006-01-02")),
				Title:             "Repository daily /mcp context egress token ceiling reached",
				Summary:           fmt.Sprintf("Server-metered repository /mcp response tokens reached %d / %d today; further context egress is rate-limited.", repoSpend.DailyMcpResponseTokens, repoCeiling),
				RecommendedAction: "Default MCP clients to ?detail=summary or adjust mcp_daily_response_token_ceiling in repo policy.",
				Metadata:          meta,
			})
			if aErr != nil {
				return MCPEgressCheckResult{}, nil, aErr
			}
			if created {
				raised = append(raised, alert)
			}
			return MCPEgressCheckResult{
				Allowed:           false,
				DailyTokensUsed:   repoSpend.DailyMcpResponseTokens,
				DailyTokenCeiling: repoCeiling,
				Scope:             "repo",
			}, raised, nil
		}
	}

	return MCPEgressCheckResult{
		Allowed:           true,
		DailyTokensUsed:   orgSpend.DailyMcpResponseTokens,
		DailyTokenCeiling: orgCeiling,
		Scope:             "org",
	}, raised, nil
}

// ReserveMCPRecordSlot atomically serializes per-(org_id, actor_id, quarantine_record_id) admission
// using a transaction-scoped advisory lock, checks both the 15m non-productive loop limit and daily
// org/repo MCP egress ceiling, and reserves an invocation row before returning Allowed=true so
// concurrent requests cannot overshoot the configured limit.
func (s *Service) ReserveMCPRecordSlot(ctx context.Context, in RecordMCPInvocationInput) (MCPRateLimitResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return MCPRateLimitResult{}, tenant.ErrMissingTenantContext
	}
	if in.QuarantineRecordID == nil || *in.QuarantineRecordID == uuid.Nil {
		return MCPRateLimitResult{Allowed: true}, nil
	}
	recordID := *in.QuarantineRecordID

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	windowStart := now.Add(-15 * time.Minute)

	var (
		out          MCPRateLimitResult
		raisedAlerts []sqlcdb.AiWasteAlert
	)
	var apiKeyID, scopedTokenID *uuid.UUID
	if id, ok := parseActorUUIDPrefix(tc.ActorID, "api_key:"); ok {
		apiKeyID = &id
	}
	if id, ok := parseActorUUIDPrefix(tc.ActorID, "agent_token:"); ok {
		scopedTokenID = &id
	}
	var advisoryParam pgtype.Int4
	if in.AdvisoryAgentTokensUsed != nil && *in.AdvisoryAgentTokensUsed >= 0 {
		advisoryParam = pgtype.Int4{Int32: clampToInt32(*in.AdvisoryAgentTokensUsed), Valid: true}
	}
	detailLevel := strings.TrimSpace(in.DetailLevel)
	if detailLevel != "summary" && detailLevel != "full" {
		detailLevel = ""
	}
	target := truncateError(strings.TrimSpace(in.TargetName), 160)
	if target == "" {
		target = "unknown"
	}

	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Verify record exists in tc.OrgID before taking lock or inserting FK-bound rows.
		metaRow, mErr := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    recordID,
		})
		if mErr != nil {
			if errors.Is(mErr, pgx.ErrNoRows) {
				// Let caller proceed to return 404 NotFound cleanly without FK violations.
				out = MCPRateLimitResult{Allowed: true}
				return nil
			}
			return mErr
		}
		effectiveRepoID := &metaRow.RepoID

		// Serialize concurrent admissions for the exact (org_id, actor_id, record_id) triple.
		if err := q.AcquireMCPRateLimitLock(ctx, sqlcdb.AcquireMCPRateLimitLockParams{
			Hashtext:   tc.OrgID.String() + ":" + tc.ActorID,
			Hashtext_2: recordID.String(),
		}); err != nil {
			return err
		}

		// 1. Pre-response org & repo daily MCP response token egress ceiling check.
		egressRes, egAlerts, egErr := checkMCPDailyEgressCeilingTx(ctx, q, tc.OrgID, effectiveRepoID, monthStart, todayUTC)
		if egErr != nil {
			return egErr
		}
		raisedAlerts = append(raisedAlerts, egAlerts...)
		if !egressRes.Allowed {
			out = MCPRateLimitResult{
				Allowed: false,
				Reason:  DetectorMCPEgressCeiling,
			}
			return nil
		}

		// 2. Per-record 15m runaway loop rate limit check.
		snap, err := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, effectiveRepoID)
		if err != nil {
			return err
		}
		limit := snap.Effective.MCPRecordRateLimitPer15m
		if limit < policy.MinMCPRecordRateLimitPer15m {
			limit = policy.MinMCPRecordRateLimitPer15m
		}

		recPtr := recordID
		counts, err := q.CountRecentMCPCallsForActorRecord(ctx, sqlcdb.CountRecentMCPCallsForActorRecordParams{
			OrgID:              tc.OrgID,
			ActorID:            tc.ActorID,
			QuarantineRecordID: &recPtr,
			CreatedAt:          windowStart,
		})
		if err != nil {
			return err
		}

		out = MCPRateLimitResult{
			Allowed:     true,
			RecentCalls: counts.NonProductiveSinceLastProgress,
			LimitPer15m: limit,
		}
		absCap15m := max(limit*3, limit+10)
		if counts.NonProductiveSinceLastProgress >= int64(limit) || counts.TotalCalls >= int64(absCap15m) {
			out.Allowed = false
			out.Reason = DetectorRunawayToolLoop
			if snap.Effective.AIAutoRevokeRunawayAgentToken {
				if tokID, ok := parseActorUUIDPrefix(tc.ActorID, "agent_token:"); ok {
					if rErr := q.RevokeAgentScopedToken(ctx, sqlcdb.RevokeAgentScopedTokenParams{
						OrgID: tc.OrgID,
						ID:    tokID,
					}); rErr != nil {
						return rErr
					}
					out.AutoRevoked = true
				}
			}

			meta, _ := json.Marshal(map[string]any{
				"actor_id":                      tc.ActorID,
				"actor_type":                    tc.ActorType,
				"quarantine_record_id":          recordID,
				"recent_calls_15m":              counts.TotalCalls,
				"non_productive_since_progress": counts.NonProductiveSinceLastProgress,
				"limit_per_15m":                 limit,
				"auto_revoked_token":            out.AutoRevoked,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:              tc.OrgID,
				RepoID:             effectiveRepoID,
				QuarantineRecordID: &recPtr,
				DetectorType:       DetectorRunawayToolLoop,
				Severity:           "critical",
				DedupeKey:          fmt.Sprintf("runaway_loop:%s:%s", tc.ActorID, recordID.String()),
				Title:              "Runaway /mcp tool-call loop rate-limited",
				Summary:            fmt.Sprintf("Actor %s made %d non-productive /mcp calls since last progress (%d total in 15m) on quarantine record %s (limit %d).", tc.ActorID, counts.NonProductiveSinceLastProgress, counts.TotalCalls, recordID, limit),
				RecommendedAction:  "Inspect client retry logic or bundle prompt; switch to ?detail=summary and check human_override context before retrying.",
				Metadata:           meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raisedAlerts = append(raisedAlerts, alert)
			}
			return nil
		}

		// Atomically reserve the invocation row while holding the advisory lock so concurrent
		// calls from the same actor immediately observe the incremented count.
		row, err := q.InsertMCPToolInvocation(ctx, sqlcdb.InsertMCPToolInvocationParams{
			OrgID:                   tc.OrgID,
			RepoID:                  effectiveRepoID,
			QuarantineRecordID:      &recPtr,
			ActorID:                 tc.ActorID,
			ActorType:               tc.ActorType,
			ApiKeyID:                apiKeyID,
			AgentScopedTokenID:      scopedTokenID,
			ClientName:              truncateError(strings.TrimSpace(in.ClientName), 120),
			ClientVersion:           truncateError(strings.TrimSpace(in.ClientVersion), 64),
			Method:                  in.Method,
			TargetName:              target,
			DetailLevel:             detailLevel,
			RequestBytes:            clampToInt32(max(in.RequestBytes, 0)),
			ResponseBytes:           0,
			EstimatedResponseTokens: 0,
			LatencyMs:               0,
			Status:                  "ok",
			ErrorCode:               "",
			ProductiveTransition:    false,
			AdvisoryAgentTokensUsed: advisoryParam,
		})
		if err != nil {
			return err
		}
		out.InvocationID = row.ID
		return nil
	})
	if err != nil {
		return MCPRateLimitResult{}, err
	}
	for _, a := range raisedAlerts {
		s.metricsRegistry().RecordWasteAlert(a.DetectorType, a.Severity)
	}
	return out, nil
}

// FinalizeMCPInvocation completes an atomically reserved mcp_tool_invocations row with its final
// status, response byte/token size, latency, and productive_transition flag, updates daily AI rollups,
// and emits Prometheus + OTLP telemetry.
func (s *Service) FinalizeMCPInvocation(ctx context.Context, invocationID uuid.UUID, in RecordMCPInvocationInput) error {
	if invocationID == uuid.Nil {
		return s.RecordMCPInvocation(ctx, in)
	}
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.ErrMissingTenantContext
	}
	status := strings.TrimSpace(in.Status)
	switch status {
	case "ok", "403_forbidden", "404_not_found", "409_conflict", "429_rate_limited", "error":
	default:
		status = "error"
	}
	respBytes := max(in.ResponseBytes, 0)
	estTokens := in.EstimatedResponseTokens
	if estTokens <= 0 && respBytes > 0 {
		estTokens = telemetry.EstimateTextTokens(respBytes)
	}
	latencyMs := max(in.LatencyMs, 0)
	errCode := truncateError(strings.TrimSpace(in.ErrorCode), 120)
	target := truncateError(strings.TrimSpace(in.TargetName), 160)
	if target == "" {
		target = "unknown"
	}
	detailLevel := strings.TrimSpace(in.DetailLevel)
	if detailLevel != "summary" && detailLevel != "full" {
		detailLevel = ""
	}

	errDelta := int32(0)
	if status != "ok" {
		errDelta = 1
	}
	rlDelta := int32(0)
	if status == "429_rate_limited" {
		rlDelta = 1
	}
	prodDelta := int32(0)
	if in.ProductiveTransition {
		prodDelta = 1
	}

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var raisedAlerts []sqlcdb.AiWasteAlert

	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if err := q.FinalizeMCPToolInvocation(ctx, sqlcdb.FinalizeMCPToolInvocationParams{
			OrgID:                   tc.OrgID,
			ID:                      invocationID,
			ResponseBytes:           clampToInt32(respBytes),
			EstimatedResponseTokens: clampToInt32(estTokens),
			LatencyMs:               clampToInt32(latencyMs),
			Status:                  status,
			ErrorCode:               errCode,
			ProductiveTransition:    in.ProductiveTransition,
			RepoID:                  in.RepoID,
		}); err != nil {
			return err
		}
		if err := q.UpsertAnalyticsDailyAIMetricsMCP(ctx, sqlcdb.UpsertAnalyticsDailyAIMetricsMCPParams{
			OrgID:                      tc.OrgID,
			BucketDate:                 pgtype.Date{Time: todayUTC, Valid: true},
			McpCallsTotal:              1,
			McpErrorsTotal:             errDelta,
			McpRateLimitedTotal:        rlDelta,
			McpProductiveTransitions:   prodDelta,
			McpEstimatedResponseTokens: int64(estTokens),
			RepoID:                     in.RepoID,
		}); err != nil {
			return err
		}
		if estTokens > 0 {
			_, alerts, aErr := checkMCPDailyEgressCeilingTx(ctx, q, tc.OrgID, in.RepoID, monthStart, todayUTC)
			if aErr != nil {
				return aErr
			}
			raisedAlerts = alerts
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, a := range raisedAlerts {
		s.metricsRegistry().RecordWasteAlert(a.DetectorType, a.Severity)
	}
	s.metricsRegistry().RecordMCPCall(in.Method, target, status, latencyMs)
	if exp := s.spanExp(); exp != nil {
		exp.ExportMCPSpan(telemetry.MCPSpanEvent{
			Method:                  in.Method,
			TargetName:              target,
			DetailLevel:             detailLevel,
			Status:                  status,
			ErrorCode:               errCode,
			ResponseBytes:           respBytes,
			EstimatedResponseTokens: estTokens,
			LatencyMs:               latencyMs,
			ProductiveTransition:    in.ProductiveTransition,
		})
	}
	return nil
}

// CheckMCPRecordRateLimit is preserved for read-only/ad-hoc callers; /mcp handlers use ReserveMCPRecordSlot
// for atomic admission under concurrency.
func (s *Service) CheckMCPRecordRateLimit(ctx context.Context, repoID *uuid.UUID, recordID uuid.UUID) (MCPRateLimitResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return MCPRateLimitResult{}, tenant.ErrMissingTenantContext
	}
	if recordID == uuid.Nil {
		return MCPRateLimitResult{Allowed: true}, nil
	}

	now := time.Now().UTC()
	windowStart := now.Add(-15 * time.Minute)
	var out MCPRateLimitResult
	var raisedAlert *sqlcdb.AiWasteAlert

	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		effectiveRepoID := repoID
		if effectiveRepoID == nil {
			if meta, mErr := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
				OrgID: tc.OrgID,
				ID:    recordID,
			}); mErr == nil {
				rid := meta.RepoID
				effectiveRepoID = &rid
			}
		}
		snap, err := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, effectiveRepoID)
		if err != nil {
			return err
		}
		limit := snap.Effective.MCPRecordRateLimitPer15m
		if limit < policy.MinMCPRecordRateLimitPer15m {
			limit = policy.MinMCPRecordRateLimitPer15m
		}

		recPtr := recordID
		counts, err := q.CountRecentMCPCallsForActorRecord(ctx, sqlcdb.CountRecentMCPCallsForActorRecordParams{
			OrgID:              tc.OrgID,
			ActorID:            tc.ActorID,
			QuarantineRecordID: &recPtr,
			CreatedAt:          windowStart,
		})
		if err != nil {
			return err
		}

		out = MCPRateLimitResult{
			Allowed:     true,
			RecentCalls: counts.NonProductiveSinceLastProgress,
			LimitPer15m: limit,
		}
		absCap15m := max(limit*3, limit+10)
		if counts.NonProductiveSinceLastProgress >= int64(limit) || counts.TotalCalls >= int64(absCap15m) {
			out.Allowed = false
			if snap.Effective.AIAutoRevokeRunawayAgentToken {
				if tokID, ok := parseActorUUIDPrefix(tc.ActorID, "agent_token:"); ok {
					if rErr := q.RevokeAgentScopedToken(ctx, sqlcdb.RevokeAgentScopedTokenParams{
						OrgID: tc.OrgID,
						ID:    tokID,
					}); rErr != nil {
						return rErr
					}
					out.AutoRevoked = true
				}
			}

			meta, _ := json.Marshal(map[string]any{
				"actor_id":                      tc.ActorID,
				"actor_type":                    tc.ActorType,
				"quarantine_record_id":          recordID,
				"recent_calls_15m":              counts.TotalCalls,
				"non_productive_since_progress": counts.NonProductiveSinceLastProgress,
				"limit_per_15m":                 limit,
				"auto_revoked_token":            out.AutoRevoked,
			})
			alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:              tc.OrgID,
				RepoID:             effectiveRepoID,
				QuarantineRecordID: &recPtr,
				DetectorType:       DetectorRunawayToolLoop,
				Severity:           "critical",
				DedupeKey:          fmt.Sprintf("runaway_loop:%s:%s", tc.ActorID, recordID.String()),
				Title:              "Runaway /mcp tool-call loop rate-limited",
				Summary:            fmt.Sprintf("Actor %s made %d non-productive /mcp calls since last progress (%d total in 15m) on quarantine record %s (limit %d).", tc.ActorID, counts.NonProductiveSinceLastProgress, counts.TotalCalls, recordID, limit),
				RecommendedAction:  "Inspect client retry logic or bundle prompt; switch to ?detail=summary and check human_override context before retrying.",
				Metadata:           meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raisedAlert = &alert
			}
		}
		return nil
	})
	if err != nil {
		return MCPRateLimitResult{}, err
	}
	if raisedAlert != nil {
		s.metricsRegistry().RecordWasteAlert(raisedAlert.DetectorType, raisedAlert.Severity)
	}
	return out, nil
}

// RecordMCPInvocation persists a metered /mcp call into mcp_tool_invocations and
// analytics_daily_ai_metrics inside WithTenantTx, checks daily MCP response token egress ceiling,
// and emits low-cardinality Prometheus metrics + optional OTLP spans.
func (s *Service) RecordMCPInvocation(ctx context.Context, in RecordMCPInvocationInput) error {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.ErrMissingTenantContext
	}
	method := strings.TrimSpace(in.Method)
	if method != "resources/read" && method != "tools/call" {
		return fmt.Errorf("%w: invalid mcp method %q", ErrValidation, method)
	}
	target := truncateError(strings.TrimSpace(in.TargetName), 160)
	if target == "" {
		target = "unknown"
	}
	status := strings.TrimSpace(in.Status)
	switch status {
	case "ok", "403_forbidden", "404_not_found", "409_conflict", "429_rate_limited", "error":
	default:
		status = "error"
	}
	detailLevel := strings.TrimSpace(in.DetailLevel)
	if detailLevel != "summary" && detailLevel != "full" {
		detailLevel = ""
	}
	reqBytes := max(in.RequestBytes, 0)
	respBytes := max(in.ResponseBytes, 0)
	estTokens := in.EstimatedResponseTokens
	if estTokens <= 0 && respBytes > 0 {
		estTokens = telemetry.EstimateTextTokens(respBytes)
	}
	latencyMs := max(in.LatencyMs, 0)
	errCode := truncateError(strings.TrimSpace(in.ErrorCode), 120)

	var apiKeyID, scopedTokenID *uuid.UUID
	if id, ok := parseActorUUIDPrefix(tc.ActorID, "api_key:"); ok {
		apiKeyID = &id
	}
	if id, ok := parseActorUUIDPrefix(tc.ActorID, "agent_token:"); ok {
		scopedTokenID = &id
	}
	var advisoryParam pgtype.Int4
	if in.AdvisoryAgentTokensUsed != nil && *in.AdvisoryAgentTokensUsed >= 0 {
		advisoryParam = pgtype.Int4{Int32: clampToInt32(*in.AdvisoryAgentTokensUsed), Valid: true}
	}

	errDelta := int32(0)
	if status != "ok" {
		errDelta = 1
	}
	rlDelta := int32(0)
	if status == "429_rate_limited" {
		rlDelta = 1
	}
	prodDelta := int32(0)
	if in.ProductiveTransition {
		prodDelta = 1
	}

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var raisedAlert *sqlcdb.AiWasteAlert

	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.InsertMCPToolInvocation(ctx, sqlcdb.InsertMCPToolInvocationParams{
			OrgID:                   tc.OrgID,
			RepoID:                  in.RepoID,
			QuarantineRecordID:      in.QuarantineRecordID,
			ActorID:                 tc.ActorID,
			ActorType:               tc.ActorType,
			ApiKeyID:                apiKeyID,
			AgentScopedTokenID:      scopedTokenID,
			ClientName:              truncateError(strings.TrimSpace(in.ClientName), 120),
			ClientVersion:           truncateError(strings.TrimSpace(in.ClientVersion), 64),
			Method:                  method,
			TargetName:              target,
			DetailLevel:             detailLevel,
			RequestBytes:            clampToInt32(reqBytes),
			ResponseBytes:           clampToInt32(respBytes),
			EstimatedResponseTokens: clampToInt32(estTokens),
			LatencyMs:               clampToInt32(latencyMs),
			Status:                  status,
			ErrorCode:               errCode,
			ProductiveTransition:    in.ProductiveTransition,
			AdvisoryAgentTokensUsed: advisoryParam,
		}); err != nil {
			return err
		}

		if err := q.UpsertAnalyticsDailyAIMetricsMCP(ctx, sqlcdb.UpsertAnalyticsDailyAIMetricsMCPParams{
			OrgID:                      tc.OrgID,
			BucketDate:                 pgtype.Date{Time: todayUTC, Valid: true},
			McpCallsTotal:              1,
			McpErrorsTotal:             errDelta,
			McpRateLimitedTotal:        rlDelta,
			McpProductiveTransitions:   prodDelta,
			McpEstimatedResponseTokens: int64(estTokens),
			RepoID:                     in.RepoID,
		}); err != nil {
			return err
		}

		// Check org-wide daily MCP response token egress ceiling strictly against org policy
		// (advisory self-reported tokens are NEVER used for ceiling enforcement).
		if estTokens > 0 {
			orgSnap, pErr := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, nil)
			if pErr != nil {
				return pErr
			}
			if orgSnap.Effective.MCPDailyResponseTokenCeiling > 0 {
				spend, sErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
					OrgID:        tc.OrgID,
					BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
					BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
					RepoID:       nil,
				})
				if sErr != nil {
					return sErr
				}
				if spend.DailyMcpResponseTokens >= int64(orgSnap.Effective.MCPDailyResponseTokenCeiling) {
					meta, _ := json.Marshal(map[string]any{
						"daily_mcp_response_tokens": spend.DailyMcpResponseTokens,
						"daily_ceiling":             orgSnap.Effective.MCPDailyResponseTokenCeiling,
					})
					alert, created, aErr := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
						OrgID:             tc.OrgID,
						RepoID:            nil,
						DetectorType:      DetectorMCPEgressCeiling,
						Severity:          "warning",
						DedupeKey:         fmt.Sprintf("mcp_egress:%s", todayUTC.Format("2006-01-02")),
						Title:             "Daily /mcp context egress token ceiling reached",
						Summary:           fmt.Sprintf("Server-metered /mcp response tokens reached %d / %d today.", spend.DailyMcpResponseTokens, orgSnap.Effective.MCPDailyResponseTokenCeiling),
						RecommendedAction: "Default MCP clients to ?detail=summary and verify etag caching to avoid redundant diagnostic bundle reads.",
						Metadata:          meta,
					})
					if aErr != nil {
						return aErr
					}
					if created {
						raisedAlert = &alert
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	if raisedAlert != nil {
		s.metricsRegistry().RecordWasteAlert(raisedAlert.DetectorType, raisedAlert.Severity)
	}
	s.metricsRegistry().RecordMCPCall(method, target, status, latencyMs)
	if exp := s.spanExp(); exp != nil {
		exp.ExportMCPSpan(telemetry.MCPSpanEvent{
			Method:                  method,
			TargetName:              target,
			DetailLevel:             detailLevel,
			Status:                  status,
			ErrorCode:               errCode,
			ResponseBytes:           respBytes,
			EstimatedResponseTokens: estTokens,
			LatencyMs:               latencyMs,
			ProductiveTransition:    in.ProductiveTransition,
		})
	}
	return nil
}

// RaiseOversizedBundleAlert records a deduplicated oversized_bundle warning alert when a
// diagnostic bundle exceeds mcp_bundle_max_est_tokens and triggers automatic compaction.
func (s *Service) RaiseOversizedBundleAlert(ctx context.Context, repoID uuid.UUID, recordID uuid.UUID, rawEstTokens, maxEstTokens int) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return
	}
	var raised *sqlcdb.AiWasteAlert
	_ = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		meta, _ := json.Marshal(map[string]any{
			"raw_estimated_tokens": rawEstTokens,
			"max_bundle_tokens":    maxEstTokens,
			"auto_compacted":       true,
		})
		rID := repoID
		recID := recordID
		alert, created, err := createAlertIfNotOpenTx(ctx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
			OrgID:              tc.OrgID,
			RepoID:             &rID,
			QuarantineRecordID: &recID,
			DetectorType:       DetectorOversizedBundle,
			Severity:           "warning",
			DedupeKey:          fmt.Sprintf("oversized_bundle:%s", recordID.String()),
			Title:              "Oversized /mcp diagnostic bundle auto-compacted",
			Summary:            fmt.Sprintf("Bundle for record %s estimated %d tokens (threshold %d) and was auto-compacted to protect client context budgets.", recordID, rawEstTokens, maxEstTokens),
			RecommendedAction:  "Use ?detail=summary by default and inspect full artifacts via presigned URLs only when needed.",
			Metadata:           meta,
		})
		if err == nil && created {
			raised = &alert
		}
		return err
	})
	if raised != nil {
		s.metricsRegistry().RecordWasteAlert(raised.DetectorType, raised.Severity)
	}
}

// GetAITelemetrySummary returns tenant-isolated AI/MCP FinOps telemetry backed by pre-computed
// analytics_daily_ai_metrics rollups and bounded operation/tool breakdowns.
func (s *Service) GetAITelemetrySummary(ctx context.Context, in AITelemetrySummaryInput) (AITelemetrySummaryDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return AITelemetrySummaryDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return AITelemetrySummaryDTO{}, ErrRecordScopeMismatch
	}

	days := in.Days
	if days == 0 {
		days = DefaultAnalyticsWindowDays
	}
	if days < MinAnalyticsWindowDays || days > MaxAnalyticsWindowDays {
		return AITelemetrySummaryDTO{}, fmt.Errorf("%w: days must be between %d and %d", ErrValidation, MinAnalyticsWindowDays, MaxAnalyticsWindowDays)
	}

	repoFilter := in.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return AITelemetrySummaryDTO{}, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	now := time.Now().UTC()
	endDate := utcDateOnly(now)
	startDate := endDate.AddDate(0, 0, -(days - 1))
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	windowEndExclusive := endDate.AddDate(0, 0, 1)

	var out AITelemetrySummaryDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if repoFilter != nil {
			if _, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *repoFilter,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
		}

		snap, err := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, repoFilter)
		if err != nil {
			return err
		}

		dailyRows, err := q.ListAnalyticsDailyAISeries(ctx, sqlcdb.ListAnalyticsDailyAISeriesParams{
			OrgID:        tc.OrgID,
			BucketDate:   pgtype.Date{Time: startDate, Valid: true},
			BucketDate_2: pgtype.Date{Time: endDate, Valid: true},
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		opRows, err := q.ListLLMOperationBreakdown(ctx, sqlcdb.ListLLMOperationBreakdownParams{
			OrgID:       tc.OrgID,
			CreatedAt:   startDate,
			CreatedAt_2: windowEndExclusive,
			RepoID:      repoFilter,
		})
		if err != nil {
			return err
		}

		mcpRows, err := q.ListMCPTargetBreakdown(ctx, sqlcdb.ListMCPTargetBreakdownParams{
			OrgID:       tc.OrgID,
			CreatedAt:   startDate,
			CreatedAt_2: windowEndExclusive,
			RepoID:      repoFilter,
		})
		if err != nil {
			return err
		}

		spend, err := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
			OrgID:        tc.OrgID,
			BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
			BucketDate_2: pgtype.Date{Time: endDate, Valid: true},
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		openAlerts, err := q.CountOpenAIWasteAlerts(ctx, sqlcdb.CountOpenAIWasteAlertsParams{
			OrgID:  tc.OrgID,
			RepoID: repoFilter,
		})
		if err != nil {
			return err
		}

		fbRows, err := q.ListLLMHumanAgreementSummary(ctx, sqlcdb.ListLLMHumanAgreementSummaryParams{
			OrgID:       tc.OrgID,
			CreatedAt:   startDate,
			CreatedAt_2: windowEndExclusive,
			RepoID:      repoFilter,
		})
		if err != nil {
			return err
		}

		rowByDate := make(map[string]sqlcdb.ListAnalyticsDailyAISeriesRow, len(dailyRows))
		for _, r := range dailyRows {
			if r.BucketDate.Valid {
				rowByDate[r.BucketDate.Time.UTC().Format("2006-01-02")] = r
			}
		}

		var llmTotals AILlmTotalsDTO
		var mcpTotals AIMcpTotalsDTO
		series := make([]AIDailyPointDTO, 0, days)
		for d := 0; d < days; d++ {
			dateStr := startDate.AddDate(0, 0, d).Format("2006-01-02")
			pt := AIDailyPointDTO{Date: dateStr}
			if r, ok := rowByDate[dateStr]; ok {
				pt.LLMRequestsTotal = r.LlmRequestsTotal
				pt.LLMErrorsTotal = r.LlmErrorsTotal
				pt.LLMCircuitBrokenTotal = r.LlmCircuitBrokenTotal
				pt.LLMInputTokens = r.LlmInputTokens
				pt.LLMCachedInputTokens = r.LlmCachedInputTokens
				pt.LLMOutputTokens = r.LlmOutputTokens
				pt.LLMThinkingTokens = r.LlmThinkingTokens
				pt.LLMTotalTokens = r.LlmTotalTokens
				pt.LLMEstimatedCostUSD = roundUSD(float64(r.LlmEstimatedCostUsdMicros) / 1e6)
				pt.MCPCallsTotal = r.McpCallsTotal
				pt.MCPErrorsTotal = r.McpErrorsTotal
				pt.MCPRateLimitedTotal = r.McpRateLimitedTotal
				pt.MCPProductiveCount = r.McpProductiveTransitions
				pt.MCPEstimatedRespTokens = r.McpEstimatedResponseTokens

				llmTotals.RequestsTotal += r.LlmRequestsTotal
				llmTotals.ErrorsTotal += r.LlmErrorsTotal
				llmTotals.CircuitBrokenTotal += r.LlmCircuitBrokenTotal
				llmTotals.InputTokens += r.LlmInputTokens
				llmTotals.CachedInputTokens += r.LlmCachedInputTokens
				llmTotals.OutputTokens += r.LlmOutputTokens
				llmTotals.ThinkingTokens += r.LlmThinkingTokens
				llmTotals.TotalTokens += r.LlmTotalTokens
				llmTotals.EstimatedCostUSDMicros += r.LlmEstimatedCostUsdMicros

				mcpTotals.CallsTotal += r.McpCallsTotal
				mcpTotals.ErrorsTotal += r.McpErrorsTotal
				mcpTotals.RateLimitedTotal += r.McpRateLimitedTotal
				mcpTotals.ProductiveTransitions += r.McpProductiveTransitions
				mcpTotals.EstimatedResponseTokens += r.McpEstimatedResponseTokens
			}
			series = append(series, pt)
		}
		llmTotals.EstimatedCostUSD = roundUSD(float64(llmTotals.EstimatedCostUSDMicros) / 1e6)

		llmOps := make([]LLMOperationBreakdownDTO, 0, len(opRows))
		for _, r := range opRows {
			llmOps = append(llmOps, LLMOperationBreakdownDTO{
				Operation:              r.Operation,
				Model:                  r.Model,
				RequestCount:           r.RequestCount,
				ErrorCount:             r.ErrorCount,
				InputTokens:            r.InputTokens,
				CachedInputTokens:      r.CachedInputTokens,
				OutputTokens:           r.OutputTokens,
				ThinkingTokens:         r.ThinkingTokens,
				TotalTokens:            r.TotalTokens,
				EstimatedCostUSDMicros: r.EstimatedCostUsdMicros,
				AvgLatencyMs:           math.Round(r.AvgLatencyMs*10) / 10,
			})
		}

		mcpTargets := make([]MCPTargetBreakdownDTO, 0, len(mcpRows))
		for _, r := range mcpRows {
			mcpTargets = append(mcpTargets, MCPTargetBreakdownDTO{
				Method:                  r.Method,
				TargetName:              r.TargetName,
				CallCount:               r.CallCount,
				ErrorCount:              r.ErrorCount,
				RateLimitedCount:        r.RateLimitedCount,
				ProductiveCount:         r.ProductiveCount,
				EstimatedResponseTokens: r.EstimatedResponseTokens,
				AvgLatencyMs:            math.Round(r.AvgLatencyMs*10) / 10,
			})
		}

		dailyCapMicros := int64(math.Round(snap.Effective.AIDailyCostCapUSD * 1e6))
		monthlyPct := 0.0
		if snap.Effective.AIMonthlyTokenBudget > 0 {
			monthlyPct = math.Round((float64(spend.MonthlyLlmTokens)/float64(snap.Effective.AIMonthlyTokenBudget))*1000) / 10
		}
		dailyCostPct := 0.0
		if dailyCapMicros > 0 {
			dailyCostPct = math.Round((float64(spend.DailyLlmCostUsdMicros)/float64(dailyCapMicros))*1000) / 10
		}

		humanAgreement := make([]LLMHumanAgreementSummaryDTO, 0, len(fbRows))
		for _, r := range fbRows {
			ratePct := 0.0
			if r.TotalFeedback > 0 {
				ratePct = math.Round((float64(r.AgreedCount)/float64(r.TotalFeedback))*1000) / 10
			}
			humanAgreement = append(humanAgreement, LLMHumanAgreementSummaryDTO{
				LLMOperation:           r.LlmOperation,
				Model:                  r.Model,
				PromptVersion:          r.PromptVersion,
				TotalFeedback:          r.TotalFeedback,
				AgreedCount:            r.AgreedCount,
				DisagreedCount:         r.DisagreedCount,
				RevertedCount:          r.RevertedCount,
				AgreementRatePct:       ratePct,
				AvgAgreedConfidence:    math.Round(r.AvgAgreedConfidence*1000) / 1000,
				AvgDisagreedConfidence: math.Round(r.AvgDisagreedConfidence*1000) / 1000,
			})
		}

		out = AITelemetrySummaryDTO{
			WindowDays:  days,
			WindowStart: startDate.Format("2006-01-02"),
			WindowEnd:   endDate.Format("2006-01-02"),
			RepoID:      repoFilter,
			LLMTotals:   llmTotals,
			MCPTotals:   mcpTotals,
			BudgetStatus: AIBudgetStatusDTO{
				MonthlyTokensUsed:            spend.MonthlyLlmTokens,
				MonthlyTokenBudget:           snap.Effective.AIMonthlyTokenBudget,
				MonthlyUtilizationPct:        monthlyPct,
				DailyCostUSDMicros:           spend.DailyLlmCostUsdMicros,
				DailyCostCapUSD:              snap.Effective.AIDailyCostCapUSD,
				DailyCostUtilizationPct:      dailyCostPct,
				DailyMCPResponseTokens:       spend.DailyMcpResponseTokens,
				DailyMCPResponseTokenCeiling: snap.Effective.MCPDailyResponseTokenCeiling,
				BudgetCapReached: (snap.Effective.AIMonthlyTokenBudget > 0 && spend.MonthlyLlmTokens >= int64(snap.Effective.AIMonthlyTokenBudget)) ||
					(dailyCapMicros > 0 && spend.DailyLlmCostUsdMicros >= dailyCapMicros),
			},
			OpenWasteAlertsCount:  openAlerts,
			DailySeries:           series,
			LLMByOperation:        llmOps,
			MCPByTarget:           mcpTargets,
			HumanAgreementSummary: humanAgreement,
			GeneratedAt:           now,
		}
		return nil
	})
	return out, err
}

// ListAIWasteAlerts returns paginated tenant-scoped AI/MCP wasteful-spend alerts.
func (s *Service) ListAIWasteAlerts(ctx context.Context, f ListAIWasteAlertsFilter) (ListAIWasteAlertsResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ListAIWasteAlertsResponse{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return ListAIWasteAlertsResponse{}, ErrRecordScopeMismatch
	}

	repoFilter := f.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return ListAIWasteAlertsResponse{}, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	var statusParam pgtype.Text
	st := strings.TrimSpace(f.Status)
	if st == "" {
		statusParam = pgtype.Text{String: AlertStatusOpen, Valid: true}
	} else if !strings.EqualFold(st, "all") {
		upper := strings.ToUpper(st)
		switch upper {
		case AlertStatusOpen, AlertStatusAcknowledged, AlertStatusResolved:
			statusParam = pgtype.Text{String: upper, Valid: true}
		default:
			return ListAIWasteAlertsResponse{}, fmt.Errorf("%w: invalid alert status %q", ErrValidation, st)
		}
	}

	var detParam pgtype.Text
	if dt := strings.TrimSpace(f.DetectorType); dt != "" {
		switch dt {
		case DetectorRunawayToolLoop, DetectorThinkingTokenBloat, DetectorLowROIAgentProposals,
			DetectorOversizedBundle, DetectorLLMRetryBurnSpike, DetectorLLMBudgetWarning,
			DetectorLLMBudgetCapReached, DetectorMCPEgressCeiling:
			detParam = pgtype.Text{String: dt, Valid: true}
		default:
			return ListAIWasteAlertsResponse{}, fmt.Errorf("%w: invalid detector_type %q", ErrValidation, dt)
		}
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var resp ListAIWasteAlertsResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListAIWasteAlerts(ctx, sqlcdb.ListAIWasteAlertsParams{
			OrgID:        tc.OrgID,
			Limit:        limit + 1,
			Offset:       offset,
			RepoID:       repoFilter,
			Status:       statusParam,
			DetectorType: detParam,
		})
		if err != nil {
			return err
		}
		hasMore := len(rows) > int(limit)
		if hasMore {
			rows = rows[:limit]
		}
		items := make([]AIWasteAlertDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toAIWasteAlertDTO(r))
		}
		var nextOffset *int32
		if hasMore {
			n := offset + int32(len(items))
			nextOffset = &n
		}
		resp = ListAIWasteAlertsResponse{
			Items:      items,
			HasMore:    hasMore,
			NextOffset: nextOffset,
		}
		return nil
	})
	return resp, err
}

// AcknowledgeAIWasteAlert marks an OPEN waste alert as ACKNOWLEDGED.
// Requires human approval authority (actor_type='user' + quarantine:approve, Invariant #15).
func (s *Service) AcknowledgeAIWasteAlert(ctx context.Context, alertID uuid.UUID) (AIWasteAlertDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return AIWasteAlertDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return AIWasteAlertDTO{}, ErrRecordScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "acknowledge AI waste alert"); err != nil {
		return AIWasteAlertDTO{}, err
	}

	var out AIWasteAlertDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		existing, err := q.GetAIWasteAlertByID(ctx, sqlcdb.GetAIWasteAlertByIDParams{
			OrgID: tc.OrgID,
			ID:    alertID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if existing.RepoID == nil {
			if tc.RepoID != nil {
				return ErrRepoScopeMismatch
			}
		} else if !tc.AllowsRepo(*existing.RepoID) {
			return ErrRepoScopeMismatch
		}
		if existing.Status != AlertStatusOpen {
			return ErrWasteAlertAlreadyResolved
		}

		updated, err := q.AcknowledgeAIWasteAlert(ctx, sqlcdb.AcknowledgeAIWasteAlertParams{
			OrgID:              tc.OrgID,
			ID:                 alertID,
			AcknowledgedByUser: pgtype.Text{String: tc.ActorID, Valid: true},
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrWasteAlertAlreadyResolved
			}
			return err
		}
		out = toAIWasteAlertDTO(updated)
		return nil
	})
	return out, err
}

// AITelemetryAuditWorker periodically sweeps every organization inside tenant.WithTenantTx
// to detect thinking-token bloat, 5xx retry burn spikes, low-ROI agent proposals,
// runaway MCP tool-call loops, and budget thresholds.
type AITelemetryAuditWorker struct {
	river.WorkerDefaults[AITelemetryAuditArgs]
	pool   *pgxpool.Pool
	svc    *Service
	logger *slog.Logger
}

func (w *AITelemetryAuditWorker) Work(ctx context.Context, _ *river.Job[AITelemetryAuditArgs]) error {
	orgIDs, err := sqlcdb.New(w.pool).ListRiverOrgIDs(ctx)
	if err != nil {
		return fmt.Errorf("list org ids for AI telemetry audit sweep: %w", err)
	}
	var errs []error
	for _, orgID := range orgIDs {
		if err := w.auditOrg(ctx, orgID); err != nil {
			if w.logger != nil {
				w.logger.Warn("AI telemetry audit failed for org", "org_id", orgID, "error", err)
			}
			errs = append(errs, fmt.Errorf("org %s: %w", orgID, err))
		}
	}
	return errors.Join(errs...)
}

func (w *AITelemetryAuditWorker) auditOrg(ctx context.Context, orgID uuid.UUID) error {
	tc := tenant.Context{
		OrgID:     orgID,
		ActorID:   "river:" + JobKindAITelemetryAudit,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	window15m := now.Add(-15 * time.Minute)
	window24h := now.Add(-24 * time.Hour)
	window7d := now.Add(-7 * 24 * time.Hour)
	var raised []sqlcdb.AiWasteAlert

	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		snap, err := resolveOrgOrRepoPolicyTx(tenantCtx, q, orgID, nil)
		if err != nil {
			return err
		}

		// 1. Thinking / token-bloat outliers (last 24h).
		bloatRows, err := q.ListThinkingTokenBloatCandidates(tenantCtx, sqlcdb.ListThinkingTokenBloatCandidatesParams{
			OrgID:       orgID,
			CreatedAt:   window24h,
			TotalTokens: llmTokenBloatSingleCallCeiling,
		})
		if err != nil {
			return err
		}
		for _, row := range bloatRows {
			ratio := 0.0
			if row.OutputTokens > 0 {
				ratio = float64(row.ThinkingTokens) / float64(row.OutputTokens)
			}
			meta, _ := json.Marshal(map[string]any{
				"model":                    row.Model,
				"operation":                row.Operation,
				"output_tokens":            row.OutputTokens,
				"thinking_tokens":          row.ThinkingTokens,
				"total_tokens":             row.TotalTokens,
				"thinking_to_output_ratio": math.Round(ratio*100) / 100,
			})
			alert, created, aErr := createAlertIfNotOpenTx(tenantCtx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:              orgID,
				RepoID:             row.RepoID,
				QuarantineRecordID: row.QuarantineRecordID,
				DetectorType:       DetectorThinkingTokenBloat,
				Severity:           "warning",
				DedupeKey:          fmt.Sprintf("thinking_bloat:%s:%s:%s", row.Model, row.Operation, todayUTC.Format("2006-01-02")),
				Title:              fmt.Sprintf("Thinking/token bloat outlier on %s (%s)", row.Model, row.Operation),
				Summary:            fmt.Sprintf("Model %s used %d thinking tokens for %d output tokens (total %d tokens) during %s.", row.Model, row.ThinkingTokens, row.OutputTokens, row.TotalTokens, row.Operation),
				RecommendedAction:  "Switch structured JSON classification operations to a non-reasoning flash-lite model (e.g. gemini-flash-lite-latest) to cut token burn.",
				Metadata:           meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raised = append(raised, alert)
			}
		}

		// 2. Upstream LLM 5xx/429 retry burn spike (last 15m).
		errStats, err := q.GetRecentLLMErrorRate(tenantCtx, sqlcdb.GetRecentLLMErrorRateParams{
			OrgID:     orgID,
			CreatedAt: window15m,
		})
		if err != nil {
			return err
		}
		if errStats.TotalCalls >= llmErrorSpikeMinCalls {
			rate := float64(errStats.ErrorCalls) / float64(errStats.TotalCalls)
			if rate > llmErrorSpikeRateThreshold {
				meta, _ := json.Marshal(map[string]any{
					"total_calls_15m": errStats.TotalCalls,
					"error_calls_15m": errStats.ErrorCalls,
					"error_rate":      math.Round(rate*1000) / 1000,
				})
				alert, created, aErr := createAlertIfNotOpenTx(tenantCtx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
					OrgID:             orgID,
					DetectorType:      DetectorLLMRetryBurnSpike,
					Severity:          "critical",
					DedupeKey:         fmt.Sprintf("llm_5xx_spike:%s", now.Truncate(15*time.Minute).Format("2006-01-02T15:04")),
					Title:             "Upstream LLM 5xx/429 retry burn spike detected",
					Summary:           fmt.Sprintf("%.0f%% of LLM calls (%d/%d in last 15m) returned errors.", rate*100, errStats.ErrorCalls, errStats.TotalCalls),
					RecommendedAction: "Verify upstream provider availability and quota; budget circuit breaker automatically degrades to deterministic triage.",
					Metadata:          meta,
				})
				if aErr != nil {
					return aErr
				}
				if created {
					raised = append(raised, alert)
				}
			}
		}

		// 3. Low-ROI noisy agent proposals (<40% approved over rolling 7d, min 5 decided).
		roiRows, err := q.ListLowROIAgentProposalStats(tenantCtx, sqlcdb.ListLowROIAgentProposalStatsParams{
			OrgID:      orgID,
			DecidedAt:  &window7d,
			MinDecided: int64(lowROIMinDecidedProposals),
		})
		if err != nil {
			return err
		}
		for _, row := range roiRows {
			rate := float64(row.ApprovedCount) / float64(row.DecidedCount)
			if rate < lowROIApprovalRateThreshold {
				repoCopy := row.RepoID
				meta, _ := json.Marshal(map[string]any{
					"proposed_by_actor": row.ProposedByActor,
					"decided_count":     row.DecidedCount,
					"approved_count":    row.ApprovedCount,
					"rejected_count":    row.RejectedCount,
					"approval_rate":     math.Round(rate*1000) / 1000,
				})
				alert, created, aErr := createAlertIfNotOpenTx(tenantCtx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
					OrgID:             orgID,
					RepoID:            &repoCopy,
					DetectorType:      DetectorLowROIAgentProposals,
					Severity:          "warning",
					DedupeKey:         fmt.Sprintf("low_roi_agent:%s:%s", row.ProposedByActor, row.RepoID.String()),
					Title:             fmt.Sprintf("Low-ROI agent proposal acceptance rate (%.0f%%)", rate*100),
					Summary:           fmt.Sprintf("Agent %s had only %d/%d proposals approved (%.0f%% < 40%%) over the past 7 days.", row.ProposedByActor, row.ApprovedCount, row.DecidedCount, rate*100),
					RecommendedAction: "Tighten auto_propose_min_distinct_prs or review/revoke noisy agent API keys.",
					Metadata:          meta,
				})
				if aErr != nil {
					return aErr
				}
				if created {
					raised = append(raised, alert)
				}
			}
		}

		// 4. Runaway /mcp tool-call loops (last 15m, evaluated per candidate's repo-scoped policy).
		_ = snap
		loopRows, err := q.ListRunawayMCPLoopCandidates(tenantCtx, sqlcdb.ListRunawayMCPLoopCandidatesParams{
			OrgID:     orgID,
			CreatedAt: window15m,
			MinCalls:  int64(policy.MinMCPRecordRateLimitPer15m),
		})
		if err != nil {
			return err
		}
		for _, row := range loopRows {
			var candRepoID *uuid.UUID
			if row.RepoIDText != "" {
				if parsed, pErr := uuid.Parse(row.RepoIDText); pErr == nil && parsed != uuid.Nil {
					candRepoID = &parsed
				}
			}
			candSnap, pErr := resolveOrgOrRepoPolicyTx(tenantCtx, q, orgID, candRepoID)
			if pErr != nil {
				return pErr
			}
			candLimit := candSnap.Effective.MCPRecordRateLimitPer15m
			if candLimit < policy.MinMCPRecordRateLimitPer15m {
				candLimit = policy.MinMCPRecordRateLimitPer15m
			}
			absCap15m := max(candLimit*3, candLimit+10)
			if row.NonProductiveSinceLastProgress < int64(candLimit) && row.CallCount < int64(absCap15m) {
				continue
			}

			autoRevoked := false
			if candSnap.Effective.AIAutoRevokeRunawayAgentToken && row.AgentScopedTokenIDText != "" {
				if tokID, pErr := uuid.Parse(row.AgentScopedTokenIDText); pErr == nil {
					if rErr := q.RevokeAgentScopedToken(tenantCtx, sqlcdb.RevokeAgentScopedTokenParams{
						OrgID: orgID,
						ID:    tokID,
					}); rErr != nil {
						return rErr
					}
					autoRevoked = true
				}
			}
			recKey := ""
			if row.QuarantineRecordID != nil {
				recKey = row.QuarantineRecordID.String()
			}
			meta, _ := json.Marshal(map[string]any{
				"actor_id":                      row.ActorID,
				"actor_type":                    row.ActorType,
				"call_count_15m":                row.CallCount,
				"non_productive_since_progress": row.NonProductiveSinceLastProgress,
				"limit_per_15m":                 candLimit,
				"auto_revoked_token":            autoRevoked,
			})
			alert, created, aErr := createAlertIfNotOpenTx(tenantCtx, q, sqlcdb.CreateAIWasteAlertIfNotOpenParams{
				OrgID:              orgID,
				RepoID:             candRepoID,
				QuarantineRecordID: row.QuarantineRecordID,
				DetectorType:       DetectorRunawayToolLoop,
				Severity:           "critical",
				DedupeKey:          fmt.Sprintf("runaway_loop:%s:%s", row.ActorID, recKey),
				Title:              "Runaway /mcp tool-call loop detected",
				Summary:            fmt.Sprintf("Actor %s invoked %d non-productive /mcp calls since last progress (%d total in 15m) on record %s.", row.ActorID, row.NonProductiveSinceLastProgress, row.CallCount, recKey),
				RecommendedAction:  "Inspect agent retry loop and enable ai_auto_revoke_runaway_agent_token if needed.",
				Metadata:           meta,
			})
			if aErr != nil {
				return aErr
			}
			if created {
				raised = append(raised, alert)
			}
		}

		return nil
	})
	if err != nil {
		return err
	}
	if w.svc != nil {
		for _, a := range raised {
			w.svc.metricsRegistry().RecordWasteAlert(a.DetectorType, a.Severity)
		}
	}
	return nil
}

func resolveOrgOrRepoPolicyTx(ctx context.Context, q *sqlcdb.Queries, orgID uuid.UUID, repoID *uuid.UUID) (policy.ResolvedPolicySnapshot, error) {
	if repoID != nil && *repoID != uuid.Nil {
		snap, _, err := resolveSpecPolicyWithRepoTx(ctx, q, orgID, *repoID, nil)
		if err == nil {
			return snap, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return policy.ResolvedPolicySnapshot{}, err
		}
	}
	org, err := q.GetOrganizationByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.Resolve(nil, "org:default", nil, "", nil), nil
		}
		return policy.ResolvedPolicySnapshot{}, err
	}
	return policy.Resolve(org.PlanLimits, "org:"+org.Slug, nil, "", nil), nil
}

func createAlertIfNotOpenTx(ctx context.Context, q *sqlcdb.Queries, params sqlcdb.CreateAIWasteAlertIfNotOpenParams) (sqlcdb.AiWasteAlert, bool, error) {
	if len(params.Metadata) == 0 {
		params.Metadata = []byte("{}")
	}
	alert, err := q.CreateAIWasteAlertIfNotOpen(ctx, params)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Deduplicated against an existing OPEN alert with the same (org_id, dedupe_key).
			return sqlcdb.AiWasteAlert{}, false, nil
		}
		return sqlcdb.AiWasteAlert{}, false, err
	}
	return alert, true, nil
}

func toAIWasteAlertDTO(r sqlcdb.AiWasteAlert) AIWasteAlertDTO {
	var ackBy *string
	if r.AcknowledgedByUser.Valid {
		s := r.AcknowledgedByUser.String
		ackBy = &s
	}
	meta := r.Metadata
	if len(meta) == 0 {
		meta = []byte("{}")
	}
	return AIWasteAlertDTO{
		ID:                 r.ID,
		OrgID:              r.OrgID,
		RepoID:             r.RepoID,
		QuarantineRecordID: r.QuarantineRecordID,
		DetectorType:       r.DetectorType,
		Severity:           r.Severity,
		DedupeKey:          r.DedupeKey,
		Status:             r.Status,
		Title:              r.Title,
		Summary:            r.Summary,
		RecommendedAction:  r.RecommendedAction,
		Metadata:           meta,
		AcknowledgedByUser: ackBy,
		AcknowledgedAt:     r.AcknowledgedAt,
		ResolvedAt:         r.ResolvedAt,
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
	}
}

func parseActorUUIDPrefix(actorID, prefix string) (uuid.UUID, bool) {
	if !strings.HasPrefix(actorID, prefix) {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(strings.TrimPrefix(actorID, prefix))
	if err != nil || id == uuid.Nil {
		return uuid.Nil, false
	}
	return id, true
}

func roundUSD(v float64) float64 {
	return math.Round(v*1_000_000) / 1_000_000
}

func utcDateOnly(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func clampToInt32(v int) int32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}
