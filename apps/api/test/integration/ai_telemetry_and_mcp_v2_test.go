package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type countingDriftJudge struct {
	calls atomic.Int32
}

func (c *countingDriftJudge) Model() string { return "gemini-flash-lite-latest" }

func (c *countingDriftJudge) Classify(_ context.Context, _ drift.DriftInput) (drift.JudgeVerdict, error) {
	c.calls.Add(1)
	return drift.JudgeVerdict{
		Verdict:     drift.VerdictNewFailureSignature,
		Confidence:  0.94,
		DiffSummary: "Distinct failure signature",
		Model:       "gemini-flash-lite-latest",
		Usage: telemetry.LLMUsage{
			Provider:       "gemini",
			Model:          "gemini-flash-lite-latest",
			PromptVersion:  "drift_judge_v1",
			InputTokens:    180,
			OutputTokens:   45,
			ThinkingTokens: 12,
			TotalTokens:    237,
			LatencyMs:      42,
			HTTPStatus:     200,
		},
	}, nil
}

func TestAITelemetry_LLMUsageBudgetCircuitBreakerAndFailOpen(t *testing.T) {
	ctx := context.Background()

	orgA := seedOrg(t, "ai-tel-a")
	orgB := seedOrg(t, "ai-tel-b")
	repoA := seedRepo(t, orgA.ID, "acme/finops-web")
	repoB := seedRepo(t, orgB.ID, "globex/other-web")

	_, keyAUser := seedAPIKey(t, orgA.ID, nil, "orgA-user", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})
	_, keyAAgent := seedAPIKey(t, orgA.ID, nil, "orgA-agent", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, keyBUser := seedAPIKey(t, orgB.ID, nil, "orgB-user", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})

	// Configure Org A with minimum monthly token budget (10,000), and attempt a repo-level
	// override with 500,000,000 to verify repo overrides CANNOT bypass org FinOps caps (HIGH #1).
	resp, body := doJSONRequest(t, http.MethodPut, "/api/v1/orgs/current/policy", keyAUser, map[string]any{
		"ai_monthly_token_budget": 10000,
		"ai_daily_cost_cap_usd":   5.0,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT org policy failed (%d): %s", resp.StatusCode, string(body))
	}
	rRepoPol, bRepoPol := doJSONRequest(t, http.MethodPut, "/api/v1/repos/"+repoA.String()+"/policy", keyAUser, map[string]any{
		"ai_monthly_token_budget": 500000000,
		"ai_daily_cost_cap_usd":   10000.0,
	})
	if rRepoPol.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo policy failed (%d): %s", rRepoPol.StatusCode, string(bRepoPol))
	}

	// Start dedicated River + HTTP server with countingDriftJudge.
	judge := &countingDriftJudge{}
	qSvc := quarantine.NewService(sharedEnv.appPool)
	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: true,
		MaxWorkers:   4,
		DriftJudge:   judge,
		TestOnly:     true,
	})
	if err != nil {
		t.Fatalf("NewRiverClient: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	runCtx, cancelRun := context.WithCancel(ctx)
	if err := riverClient.Start(runCtx); err != nil {
		cancelRun()
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})
	t.Cleanup(cancelRun)

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter: riverClient,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	// 1. Quarantine a spec in Org A, then trigger a Stage 1 miss so DriftClassifyWorker invokes judge once and meters tokens.
	recID := createDirectQuarantine(t, srv.URL, keyAUser, repoA, "tests/budget.spec.ts", "tracks llm tokens")

	ingestDriftMiss := func(errMsg string) {
		t.Helper()
		payload := map[string]any{
			"repo_id":    repoA,
			"run_type":   "ci",
			"branch":     "main",
			"commit_sha": "abcdef123456",
			"observations": []map[string]any{
				{
					"suite":         "e2e",
					"file_path":     "tests/budget.spec.ts",
					"test_title":    "tracks llm tokens",
					"variant":       "chromium",
					"raw_outcome":   "failed",
					"error_type":    "TypeError",
					"error_message": errMsg,
					"stack_trace":   "at tests/budget.spec.ts:22:5",
				},
			},
		}
		r, b := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyAUser, payload)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("ingest failed (%d): %s", r.StatusCode, string(b))
		}
	}

	ingestDriftMiss("Cannot read properties of undefined (reading 'cartTotal')")

	// Wait for DriftClassifyWorker to invoke judge and record telemetry.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if judge.calls.Load() >= 1 {
			r, b := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", keyAUser, nil)
			if r.StatusCode == http.StatusOK {
				var summary quarantine.AITelemetrySummaryDTO
				if json.Unmarshal(b, &summary) == nil && summary.LLMTotals.RequestsTotal >= 1 {
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if judge.calls.Load() != 1 {
		t.Fatalf("expected judge called once, got %d", judge.calls.Load())
	}

	// Verify GET /api/v1/analytics/ai-telemetry returns metered tokens & cost for Org A.
	r, b := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", keyAUser, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET ai-telemetry failed (%d): %s", r.StatusCode, string(b))
	}
	var sumA quarantine.AITelemetrySummaryDTO
	if err := json.Unmarshal(b, &sumA); err != nil {
		t.Fatalf("decode ai-telemetry: %v", err)
	}
	if sumA.LLMTotals.RequestsTotal != 1 || sumA.LLMTotals.InputTokens != 180 || sumA.LLMTotals.OutputTokens != 45 || sumA.LLMTotals.ThinkingTokens != 12 {
		t.Fatalf("unexpected metered LLM totals: %+v", sumA.LLMTotals)
	}
	if len(sumA.LLMByOperation) != 1 || sumA.LLMByOperation[0].Operation != "drift_judge" {
		t.Fatalf("expected drift_judge in LLMByOperation, got %+v", sumA.LLMByOperation)
	}

	// Negative cross-tenant RLS check: Org B sees zero LLM usage from Org A.
	rB, bB := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", keyBUser, nil)
	if rB.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET ai-telemetry failed (%d): %s", rB.StatusCode, string(bB))
	}
	var sumB quarantine.AITelemetrySummaryDTO
	if err := json.Unmarshal(bB, &sumB); err != nil {
		t.Fatalf("decode org B ai-telemetry: %v", err)
	}
	if sumB.LLMTotals.RequestsTotal != 0 || sumB.LLMTotals.TotalTokens != 0 {
		t.Fatalf("RLS LEAK: Org B saw Org A telemetry: %+v", sumB.LLMTotals)
	}
	_ = repoB

	// 2. Exhaust Org A's monthly token budget (10,000) via recorded usage event, then trigger a new Stage 1 miss.
	// DriftClassifyWorker MUST circuit-break BEFORE calling external DriftJudge (calls stays 1),
	// emit llm_budget_cap_reached waste alert, degrade to UNCERTAIN, and CI ingestion MUST still succeed (200 OK).
	orgACtx := tenant.WithContext(ctx, tenant.Context{
		OrgID:     orgA.ID,
		ActorID:   "test:seed",
		ActorType: "system",
	})
	if err := qSvc.RecordLLMUsageEvent(orgACtx, quarantine.RecordLLMUsageInput{
		RepoID:             &repoA,
		QuarantineRecordID: &recID,
		Provider:           "gemini",
		Model:              "gemini-flash-lite-latest",
		PromptVersion:      "drift_judge_v1",
		Operation:          "drift_judge",
		InputTokens:        9500,
		OutputTokens:       600,
		TotalTokens:        10100,
		LatencyMs:          120,
		HTTPStatus:         200,
		RetryAttempt:       1,
		OutcomeVerdict:     "UNCERTAIN",
	}); err != nil {
		t.Fatalf("seed budget-exhausting LLM usage: %v", err)
	}

	// Quarantine a second spec so its Stage 1 miss triggers a fresh DriftClassifyWorker execution.
	_ = createDirectQuarantine(t, srv.URL, keyAUser, repoA, "tests/budget-cap.spec.ts", "degrades gracefully at budget cap")
	capPayload := map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "fedcba654321",
		"observations": []map[string]any{
			{
				"suite":         "e2e",
				"file_path":     "tests/budget-cap.spec.ts",
				"test_title":    "degrades gracefully at budget cap",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "ReferenceError",
				"error_message": "window.checkoutWidget is not defined",
				"stack_trace":   "at tests/budget-cap.spec.ts:14:3",
			},
		},
	}
	rCap, bCap := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyAUser, capPayload)
	if rCap.StatusCode != http.StatusCreated {
		t.Fatalf("CI ingest MUST NOT fail when AI budget is exhausted (got %d): %s", rCap.StatusCode, string(bCap))
	}

	// Wait deterministically for ALL drift.classify River jobs to reach state='completed'
	// (failing immediately on cancelled/discarded), verify the persisted drift incident has
	// llm_verdict='UNCERTAIN', llm_budget_cap_reached alert exists, and external DriftJudge was NOT called!
	waitForAllRiverJobsCompleted(t, "drift.classify", 10*time.Second)

	rInc, bInc := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/drift-incidents?repo_id="+repoA.String(), keyAUser, nil)
	if rInc.StatusCode != http.StatusOK {
		t.Fatalf("list drift incidents failed (%d): %s", rInc.StatusCode, string(bInc))
	}
	var incList struct {
		Items []quarantine.DriftIncidentSummaryDTO `json:"items"`
	}
	if err := json.Unmarshal(bInc, &incList); err != nil {
		t.Fatalf("decode drift incidents: %v", err)
	}
	foundCircuitBrokenUncertain := false
	for _, inc := range incList.Items {
		if inc.LLMVerdict == drift.VerdictUncertain && inc.JudgeModel == "circuit_breaker" {
			foundCircuitBrokenUncertain = true
			break
		}
	}
	if !foundCircuitBrokenUncertain {
		t.Fatalf("expected persisted UNCERTAIN drift incident from circuit_breaker, got %+v", incList.Items)
	}

	// Regression check (#5): offset > MaxInt32 must be rejected with 400 Bad Request.
	rBadOff, _ := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?offset=4294967296", keyAUser, nil)
	if rBadOff.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for overflowing offset=4294967296, got %d", rBadOff.StatusCode)
	}

	// Regression check (#2): 5 non-retryable HTTP 400 errors must NOT trip the 5xx/429 retry-storm breaker.
	orgBCtx := tenant.WithContext(ctx, tenant.Context{
		OrgID:     orgB.ID,
		ActorID:   "test:4xx",
		ActorType: "system",
	})
	for i := 0; i < 5; i++ {
		if err := qSvc.RecordLLMUsageEvent(orgBCtx, quarantine.RecordLLMUsageInput{
			RepoID:     &repoB,
			Provider:   "gemini",
			Model:      "gemini-flash-lite-latest",
			Operation:  "pr_relevance_judge",
			HTTPStatus: 400,
			ErrorCode:  "http_400",
		}); err != nil {
			t.Fatalf("seed 400 event %d: %v", i, err)
		}
	}
	cb400, err := qSvc.CheckLLMBudgetAndCircuitBreaker(orgBCtx, &repoB)
	if err != nil {
		t.Fatalf("CheckLLMBudgetAndCircuitBreaker on 400s: %v", err)
	}
	if !cb400.Allowed {
		t.Fatalf("non-retryable HTTP 400 errors must NOT trip the 5xx/429 circuit breaker (reason=%s)", cb400.Reason)
	}

	rA, bA := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?detector_type=llm_budget_cap_reached", keyAUser, nil)
	if rA.StatusCode != http.StatusOK {
		t.Fatalf("list budget cap alerts failed (%d): %s", rA.StatusCode, string(bA))
	}
	var capList quarantine.ListAIWasteAlertsResponse
	if err := json.Unmarshal(bA, &capList); err != nil || len(capList.Items) == 0 {
		t.Fatalf("expected llm_budget_cap_reached waste alert when monthly token budget exceeded (err=%v len=%d)", err, len(capList.Items))
	}
	capAlertID := capList.Items[0].ID
	if judge.calls.Load() != 1 {
		t.Fatalf("CIRCUIT BREAKER VIOLATION: external DriftJudge was invoked despite 100%% budget cap (calls=%d)", judge.calls.Load())
	}

	// Regression check (HIGH #2): repo-scoped human user key CANNOT acknowledge an org-wide (repo_id=NULL) waste alert (403).
	_, keyARepoUser := seedAPIKey(t, orgA.ID, &repoA, "orgA-repo-user", "user", []string{
		"repos:read", "quarantine:read", "quarantine:approve",
	})
	rRepoAck, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/analytics/ai-waste-alerts/"+capAlertID.String()+"/acknowledge", keyARepoUser, nil)
	if rRepoAck.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when repo-scoped user attempts to acknowledge org-wide waste alert, got %d", rRepoAck.StatusCode)
	}

	// Negative agent RBAC check: actor_type='agent' cannot acknowledge waste alerts (403).
	rAgt, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/analytics/ai-waste-alerts/"+capAlertID.String()+"/acknowledge", keyAAgent, nil)
	if rAgt.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when agent attempts to acknowledge waste alert, got %d", rAgt.StatusCode)
	}

	// Negative cross-tenant RLS check: Org B cannot view or acknowledge Org A's alert (404).
	rBAck, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/analytics/ai-waste-alerts/"+capAlertID.String()+"/acknowledge", keyBUser, nil)
	if rBAck.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Org B tries to acknowledge Org A alert, got %d", rBAck.StatusCode)
	}
	rBAlerts, bBAlerts := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-waste-alerts", keyBUser, nil)
	if rBAlerts.StatusCode != http.StatusOK {
		t.Fatalf("Org B list alerts failed (%d): %s", rBAlerts.StatusCode, string(bBAlerts))
	}
	var orgBList quarantine.ListAIWasteAlertsResponse
	if err := json.Unmarshal(bBAlerts, &orgBList); err != nil {
		t.Fatalf("decode org B alerts: %v", err)
	}
	if len(orgBList.Items) != 0 {
		t.Fatalf("RLS LEAK: Org B saw %d alerts from Org A", len(orgBList.Items))
	}

	// Human user in Org A acknowledges the alert cleanly; second acknowledge returns 409 Conflict.
	rAck, bAck := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/analytics/ai-waste-alerts/"+capAlertID.String()+"/acknowledge", keyAUser, nil)
	if rAck.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 acknowledging alert, got %d: %s", rAck.StatusCode, string(bAck))
	}
	rAck2, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/analytics/ai-waste-alerts/"+capAlertID.String()+"/acknowledge", keyAUser, nil)
	if rAck2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 re-acknowledging already acknowledged alert, got %d", rAck2.StatusCode)
	}
}

func TestAITelemetry_WasteDetectorSweepAndAlertLifecycle(t *testing.T) {
	ctx := context.Background()

	org := seedOrg(t, "ai-sweep")
	repoID := seedRepo(t, org.ID, "acme/sweep-repo")
	_, userKey := seedAPIKey(t, org.ID, nil, "sweep-user", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})
	_, agentKey := seedAPIKey(t, org.ID, nil, "sweep-agent", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: true,
		MaxWorkers:   2,
		TestOnly:     true,
	})
	if err != nil {
		t.Fatalf("NewRiverClient: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	runCtx, cancelRun := context.WithCancel(ctx)
	if err := riverClient.Start(runCtx); err != nil {
		cancelRun()
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})
	t.Cleanup(cancelRun)

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter: riverClient,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	orgCtx := tenant.WithContext(ctx, tenant.Context{
		OrgID:     org.ID,
		ActorID:   "test:sweep",
		ActorType: "system",
	})

	// Seed 1: Thinking-token bloat event (201 thinking tokens for 10 output tokens — observed in 5A!).
	if err := qSvc.RecordLLMUsageEvent(orgCtx, quarantine.RecordLLMUsageInput{
		RepoID:         &repoID,
		Provider:       "gemini",
		Model:          "gemini-3-flash-preview",
		PromptVersion:  "pr_relevance_v1",
		Operation:      "pr_relevance_judge",
		InputTokens:    120,
		OutputTokens:   10,
		ThinkingTokens: 201,
		TotalTokens:    331,
		LatencyMs:      850,
		HTTPStatus:     200,
		RetryAttempt:   1,
		OutcomeVerdict: "UNRELATED",
	}); err != nil {
		t.Fatalf("seed thinking bloat event: %v", err)
	}

	// Seed 2: 5xx retry burn spike (>20% errors over 15m, min 5 calls).
	for i := 0; i < 6; i++ {
		httpStatus := 200
		errCode := ""
		if i < 3 {
			httpStatus = 503
			errCode = "upstream_503"
		}
		if err := qSvc.RecordLLMUsageEvent(orgCtx, quarantine.RecordLLMUsageInput{
			RepoID:       &repoID,
			Provider:     "gemini",
			Model:        "gemini-flash-lite-latest",
			Operation:    "drift_judge",
			InputTokens:  50,
			OutputTokens: 10,
			TotalTokens:  60,
			LatencyMs:    300,
			HTTPStatus:   httpStatus,
			RetryAttempt: 2,
			ErrorCode:    errCode,
		}); err != nil {
			t.Fatalf("seed 5xx event %d: %v", i, err)
		}
	}

	// Seed 3: Low-ROI noisy agent proposals (5 proposals by same agent: 1 approved, 4 rejected = 20% < 40%).
	for i := 0; i < 5; i++ {
		propBody := map[string]any{
			"action":  "propose",
			"repo_id": repoID,
			"identity": map[string]any{
				"suite":      "e2e",
				"file_path":  "tests/noisy.spec.ts",
				"test_title": "noisy agent spec " + uuid.NewString()[:6],
				"variant":    "chromium",
			},
			"reason_summary": "Automated agent proposal",
		}
		rP, bP := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", agentKey, propBody)
		if rP.StatusCode != http.StatusCreated {
			t.Fatalf("create agent proposal %d failed (%d): %s", i, rP.StatusCode, string(bP))
		}
		var detail struct {
			ID uuid.UUID `json:"id"`
		}
		if err := json.Unmarshal(bP, &detail); err != nil {
			t.Fatalf("decode proposal detail: %v", err)
		}
		rAL, bAL := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/quarantines/"+detail.ID.String()+"/approvals", userKey, nil)
		if rAL.StatusCode != http.StatusOK {
			t.Fatalf("list approvals failed (%d): %s", rAL.StatusCode, string(bAL))
		}
		var approvalsResp struct {
			Items []quarantine.ApprovalRequestDTO `json:"items"`
		}
		if err := json.Unmarshal(bAL, &approvalsResp); err != nil || len(approvalsResp.Items) == 0 {
			t.Fatalf("decode approvals: err=%v len=%d body=%s", err, len(approvalsResp.Items), string(bAL))
		}
		decision := "reject"
		if i == 0 {
			decision = "approve"
		}
		rDec, bDec := doCustomJSONRequest(t, srv.URL, http.MethodPost,
			"/api/v1/quarantines/"+detail.ID.String()+"/approvals/"+approvalsResp.Items[0].ID.String(),
			userKey,
			map[string]any{"decision": decision, "notes": "human review"},
		)
		if rDec.StatusCode != http.StatusOK {
			t.Fatalf("decide approval %d failed (%d): %s", i, rDec.StatusCode, string(bDec))
		}
	}

	// Run AITelemetryAuditWorker sweep via River twice, deterministically waiting for EACH job ID
	// to reach state='completed' in river.river_job (Checklist Domain 7: zero time.Sleep assertions).
	for run := 0; run < 2; run++ {
		inserted, err := riverClient.Insert(ctx, quarantine.AITelemetryAuditArgs{}, nil)
		if err != nil {
			t.Fatalf("insert AITelemetryAuditArgs run %d: %v", run, err)
		}
		waitForRiverJobIDState(t, inserted.Job.ID, "completed", 10*time.Second)
	}

	rA, bA := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?status=OPEN", userKey, nil)
	if rA.StatusCode != http.StatusOK {
		t.Fatalf("list OPEN alerts failed (%d): %s", rA.StatusCode, string(bA))
	}
	var list quarantine.ListAIWasteAlertsResponse
	if err := json.Unmarshal(bA, &list); err != nil {
		t.Fatalf("decode OPEN alerts: %v", err)
	}
	seen := map[string]int{}
	for _, item := range list.Items {
		seen[item.DetectorType]++
	}

	for _, want := range []string{"thinking_token_bloat", "llm_retry_burn_spike", "low_roi_agent_proposals"} {
		if seen[want] != 1 {
			t.Fatalf("expected exactly 1 deduplicated OPEN alert for %s, got %+v", want, seen)
		}
	}
}

func TestMCPv2_ResourcesToolsMeteringAndRunawayLoopGuard(t *testing.T) {
	ctx := context.Background()

	orgA := seedOrg(t, "mcpv2-a")
	orgB := seedOrg(t, "mcpv2-b")
	repoA := seedRepo(t, orgA.ID, "acme/mcp-v2-app")
	repoB := seedRepo(t, orgB.ID, "globex/secret-app")

	_, keyAUser := seedAPIKey(t, orgA.ID, nil, "orgA-user", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})
	_, keyAAgent := seedAPIKey(t, orgA.ID, nil, "orgA-agent", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, keyBUser := seedAPIKey(t, orgB.ID, nil, "orgB-user", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})

	// Set org hard ceiling + tight per-record MCP rate limit (3 calls / 15m) + runaway auto-revoke.
	resp, body := doJSONRequest(t, http.MethodPut, "/api/v1/orgs/current/policy", keyAUser, map[string]any{
		"hard_max_sla_days":                  14,
		"hard_max_daily_agent_tokens":        250000,
		"mcp_record_rate_limit_per_15m":      3,
		"ai_auto_revoke_runaway_agent_token": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT orgA policy failed (%d): %s", resp.StatusCode, string(body))
	}

	// Create a proposed quarantine in Org A and reject it as a human so we can test Human Override Transparency.
	rProp, bProp := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyAAgent, map[string]any{
		"action":  "propose",
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/payments/checkout.spec.ts",
			"test_title": "charges card cleanly",
			"variant":    "chromium",
		},
		"reason_summary": "Flaked on PR #10",
	})
	if rProp.StatusCode != http.StatusCreated {
		t.Fatalf("create proposal failed (%d): %s", rProp.StatusCode, string(bProp))
	}
	var propDetail struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(bProp, &propDetail); err != nil {
		t.Fatalf("decode proposal: %v", err)
	}
	rAppr, bAppr := doJSONRequest(t, http.MethodGet, "/api/v1/quarantines/"+propDetail.ID.String()+"/approvals", keyAUser, nil)
	if rAppr.StatusCode != http.StatusOK {
		t.Fatalf("get approvals failed (%d): %s", rAppr.StatusCode, string(bAppr))
	}
	var approvalsResp struct {
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	if err := json.Unmarshal(bAppr, &approvalsResp); err != nil || len(approvalsResp.Items) == 0 {
		t.Fatalf("decode approvals: err=%v len=%d body=%s", err, len(approvalsResp.Items), string(bAppr))
	}
	rRej, bRej := doJSONRequest(t, http.MethodPost,
		"/api/v1/quarantines/"+propDetail.ID.String()+"/approvals/"+approvalsResp.Items[0].ID.String(),
		keyAUser,
		map[string]any{"decision": "reject", "notes": "Real Stripe API regression — do not quarantine"},
	)
	if rRej.StatusCode != http.StatusOK {
		t.Fatalf("reject approval failed (%d): %s", rRej.StatusCode, string(bRej))
	}

	// Create a second active quarantine in Org A and a pending proposal for list_pending_approvals.
	activeRecID := createDirectQuarantine(t, sharedEnv.server.URL, keyAUser, repoA, "tests/search.spec.ts", "searches catalog")
	_, _ = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyAAgent, map[string]any{
		"action":  "propose",
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/cart.spec.ts",
			"test_title": "adds item to cart",
			"variant":    "chromium",
		},
		"reason_summary": "Pending human review",
	})

	sessionA := connectMCPClient(t, sharedEnv.server.URL, keyAAgent)
	sessionB := connectMCPClient(t, sharedEnv.server.URL, keyBUser)

	// 1. New resource: quarantine://repos/{repo}/policy
	polRes, err := sessionA.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + url.PathEscape("acme/mcp-v2-app") + "/policy",
	})
	if err != nil {
		t.Fatalf("ReadResource repo policy failed: %v", err)
	}
	var repoPol quarantine.RepoPolicyResourceDTO
	if err := json.Unmarshal([]byte(polRes.Contents[0].Text), &repoPol); err != nil {
		t.Fatalf("decode repo policy resource: %v", err)
	}
	if repoPol.RepoID != repoA || repoPol.ResolvedPolicy.Effective.SLADays != 14 {
		t.Fatalf("unexpected repo policy resource: %+v", repoPol)
	}
	// Cross-tenant negative test: Org B cannot read Org A's policy resource.
	if _, err := sessionB.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + repoA.String() + "/policy",
	}); err == nil {
		t.Fatalf("RLS LEAK: Org B read Org A policy resource")
	}
	_ = repoB

	// 2. Tiered bundle (?detail=summary vs ?detail=full) + etag + Human Override Transparency!
	sumRes, err := sessionA.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "quarantine://records/" + propDetail.ID.String() + "/bundle?detail=summary",
	})
	if err != nil {
		t.Fatalf("ReadResource summary bundle failed: %v", err)
	}
	var sumBundle quarantine.QuarantineDiagnosticBundleDTO
	if err := json.Unmarshal([]byte(sumRes.Contents[0].Text), &sumBundle); err != nil {
		t.Fatalf("decode summary bundle: %v", err)
	}
	if sumBundle.DetailLevel != "summary" || sumBundle.ETag == "" || sumBundle.BundleVersion == "" {
		t.Fatalf("expected detail_level=summary and non-empty etag/bundle_version, got %+v", sumBundle)
	}
	if sumBundle.HumanOverride == nil || !strings.Contains(sumBundle.HumanOverride.Reason, "Real Stripe API regression") {
		t.Fatalf("expected human_override transparency populated from rejected approval, got %+v", sumBundle.HumanOverride)
	}

	// 3. New diagnostic & read tools: diagnose_repo_setup, get_analytics_overview, list_pending_approvals, draft_policy_change
	diagRes, err := sessionA.CallTool(ctx, &mcp.CallToolParams{
		Name:      "diagnose_repo_setup",
		Arguments: map[string]any{"repo": repoA.String()},
	})
	if err != nil || diagRes.IsError {
		t.Fatalf("diagnose_repo_setup failed: err=%v res=%+v", err, diagRes)
	}
	var diagOut quarantine.RepoSetupDiagnosticsDTO
	if err := json.Unmarshal([]byte(diagRes.Content[0].(*mcp.TextContent).Text), &diagOut); err != nil {
		t.Fatalf("decode diagnose_repo_setup: %v", err)
	}
	if diagOut.RepoID != repoA || diagOut.Budget.ActiveCount < 1 {
		t.Fatalf("unexpected diagnose_repo_setup output: %+v", diagOut)
	}

	anRes, err := sessionA.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_analytics_overview",
		Arguments: map[string]any{"days": 7, "repo_id": repoA.String()},
	})
	if err != nil || anRes.IsError {
		t.Fatalf("get_analytics_overview failed: err=%v res=%+v", err, anRes)
	}

	appRes, err := sessionA.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_pending_approvals",
		Arguments: map[string]any{"repo_id": repoA.String()},
	})
	if err != nil || appRes.IsError {
		t.Fatalf("list_pending_approvals failed: err=%v res=%+v", err, appRes)
	}
	var pendingOut struct {
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	if err := json.Unmarshal([]byte(appRes.Content[0].(*mcp.TextContent).Text), &pendingOut); err != nil {
		t.Fatalf("decode list_pending_approvals: %v", err)
	}
	if len(pendingOut.Items) != 1 {
		t.Fatalf("expected 1 pending approval for Org A repo, got %d", len(pendingOut.Items))
	}

	// draft_policy_change: validates & previews clamping (sla_days=60 clamped to org hard ceiling 14),
	// returns requires_human_confirmation=true, and NEVER mutates persisted repo policy!
	draftRes, err := sessionA.CallTool(ctx, &mcp.CallToolParams{
		Name: "draft_policy_change",
		Arguments: map[string]any{
			"scope": "repo",
			"repo":  repoA.String(),
			"proposed_overrides": map[string]any{
				"sla_days":     60,
				"burn_in_runs": 5,
			},
		},
	})
	if err != nil || draftRes.IsError {
		t.Fatalf("draft_policy_change failed: err=%v res=%+v", err, draftRes)
	}
	var draftOut quarantine.DraftPolicyChangeDTO
	if err := json.Unmarshal([]byte(draftRes.Content[0].(*mcp.TextContent).Text), &draftOut); err != nil {
		t.Fatalf("decode draft_policy_change: %v", err)
	}
	if !draftOut.RequiresHumanConfirmation || !draftOut.DryRunOnly {
		t.Fatalf("draft_policy_change MUST be dry-run & require human confirmation: %+v", draftOut)
	}
	if draftOut.Preview.Effective.SLADays != 14 || len(draftOut.Preview.Clamped) == 0 {
		t.Fatalf("expected sla_days clamped to org hard limit 14 in draft preview, got %+v", draftOut.Preview)
	}
	// Confirm persisted policy was NOT mutated by the agent tool!
	rEff, bEff := doJSONRequest(t, http.MethodGet, "/api/v1/repos/"+repoA.String()+"/effective-policy", keyAUser, nil)
	if rEff.StatusCode != http.StatusOK {
		t.Fatalf("get effective-policy failed (%d): %s", rEff.StatusCode, string(bEff))
	}
	var liveEff quarantine.EffectivePolicyWithBudget
	if err := json.Unmarshal(bEff, &liveEff); err != nil {
		t.Fatalf("decode live effective policy: %v", err)
	}
	if liveEff.Effective.BurnInRuns == 5 {
		t.Fatalf("INVARIANT VIOLATION: draft_policy_change mutated persisted repo policy!")
	}

	// Regression check (HIGH #3): overflow agent_tokens_used (> MaxInt32) must be rejected cleanly.
	if overflowRes, overflowErr := sessionA.CallTool(ctx, &mcp.CallToolParams{
		Name: "propose_quarantine",
		Arguments: map[string]any{
			"repo_id":           repoA.String(),
			"file_path":         "tests/overflow.spec.ts",
			"test_title":        "overflow tokens check",
			"reason_summary":    "should reject int32 overflow",
			"agent_tokens_used": 2147483648,
		},
	}); overflowErr == nil && (overflowRes == nil || !overflowRes.IsError) {
		t.Fatalf("expected propose_quarantine with agent_tokens_used=2147483648 to fail validation")
	}

	// Regression check (HIGH #4): non-existent/cross-tenant record probe must still be metered without FK 23503 rollback.
	if _, err := sessionB.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "quarantine://records/" + activeRecID.String() + "/bundle?detail=summary",
	}); err == nil {
		t.Fatalf("RLS LEAK: Org B read Org A diagnostic bundle")
	}
	rTelB, bTelB := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", keyBUser, nil)
	if rTelB.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET ai-telemetry failed (%d): %s", rTelB.StatusCode, string(bTelB))
	}
	var telB quarantine.AITelemetrySummaryDTO
	if err := json.Unmarshal(bTelB, &telB); err != nil {
		t.Fatalf("decode org B ai-telemetry: %v", err)
	}
	if telB.MCPTotals.ErrorsTotal < 1 {
		t.Fatalf("expected Org B 404/cross-tenant bundle probe to be metered in MCPTotals.ErrorsTotal, got %+v", telB.MCPTotals)
	}

	// 4. Verify all /mcp calls above were metered in GET /api/v1/analytics/ai-telemetry!
	rTel, bTel := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", keyAUser, nil)
	if rTel.StatusCode != http.StatusOK {
		t.Fatalf("GET ai-telemetry failed (%d): %s", rTel.StatusCode, string(bTel))
	}
	var tel quarantine.AITelemetrySummaryDTO
	if err := json.Unmarshal(bTel, &tel); err != nil {
		t.Fatalf("decode ai-telemetry: %v", err)
	}
	if tel.MCPTotals.CallsTotal < 6 {
		t.Fatalf("expected >=6 metered MCP calls, got %+v", tel.MCPTotals)
	}

	// 5. Runaway Tool-Call Loop Guard + Automatic Scoped Agent Token Revocation:
	// Mint a short-lived single-record qtk_agt_ token for activeRecID, exceed mcp_record_rate_limit_per_15m=3,
	// assert 4th non-productive call is rate-limited, runaway_tool_loop alert is raised, and token is auto-revoked (401).
	rawTok := "qtk_agt_" + randomHex(24)
	tokSum := sha256.Sum256([]byte(rawTok))
	_, err = sharedEnv.adminPool.Exec(ctx, `
		INSERT INTO agent_scoped_tokens (
			org_id, repo_id, quarantine_record_id, token_prefix, token_hash,
			scopes, issued_for_event, issued_by_actor, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'agent.dispatch.manual', 'test', now() + interval '1 hour')
	`, orgA.ID, repoA, activeRecID, rawTok[:16], hex.EncodeToString(tokSum[:]), []string{"quarantine:read", "quarantine:propose"})
	if err != nil {
		t.Fatalf("seed runaway agent scoped token: %v", err)
	}

	scopedSession := connectMCPClient(t, sharedEnv.server.URL, rawTok)
	bundleURI := "quarantine://records/" + activeRecID.String() + "/bundle?detail=summary"
	for i := 0; i < 3; i++ {
		if _, err := scopedSession.ReadResource(ctx, &mcp.ReadResourceParams{URI: bundleURI}); err != nil {
			t.Fatalf("allowed bundle read %d failed unexpectedly: %v", i+1, err)
		}
	}
	// 4th non-productive read exceeds mcp_record_rate_limit_per_15m=3 -> rate limited + token auto-revoked!
	if _, err := scopedSession.ReadResource(ctx, &mcp.ReadResourceParams{URI: bundleURI}); err == nil {
		t.Fatalf("expected 4th non-productive call on same record to be rate-limited")
	}

	// Verify runaway_tool_loop alert exists in Org A.
	rAl, bAl := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?detector_type=runaway_tool_loop", keyAUser, nil)
	if rAl.StatusCode != http.StatusOK {
		t.Fatalf("list runaway alerts failed (%d): %s", rAl.StatusCode, string(bAl))
	}
	var loopAlerts quarantine.ListAIWasteAlertsResponse
	if err := json.Unmarshal(bAl, &loopAlerts); err != nil {
		t.Fatalf("decode loop alerts: %v", err)
	}
	if len(loopAlerts.Items) != 1 {
		t.Fatalf("expected 1 runaway_tool_loop alert, got %d", len(loopAlerts.Items))
	}

	// Because ai_auto_revoke_runaway_agent_token=true, the scoped token MUST now fail auth with 401!
	rRev, _ := doJSONRequest(t, http.MethodGet, "/api/v1/quarantines/"+activeRecID.String(), rawTok, nil)
	if rRev.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected auto-revoked runaway agent token to return 401, got %d", rRev.StatusCode)
	}

	// Regression check (#9): atomic per-record admission serialization prevents concurrent overshoot.
	// With limit=3 and 2 prior non-productive reads, 2 concurrent reads must admit ONLY 1 and reject the other!
	rawTok2 := "qtk_agt_" + randomHex(24)
	tokSum2 := sha256.Sum256([]byte(rawTok2))
	_, err = sharedEnv.adminPool.Exec(ctx, `
		INSERT INTO agent_scoped_tokens (
			org_id, repo_id, quarantine_record_id, token_prefix, token_hash,
			scopes, issued_for_event, issued_by_actor, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'agent.dispatch.manual', 'test', now() + interval '1 hour')
	`, orgA.ID, repoA, activeRecID, rawTok2[:16], hex.EncodeToString(tokSum2[:]), []string{"quarantine:read"})
	if err != nil {
		t.Fatalf("seed concurrent test token: %v", err)
	}
	concSess1 := connectMCPClient(t, sharedEnv.server.URL, rawTok2)
	concSess2 := connectMCPClient(t, sharedEnv.server.URL, rawTok2)
	for i := 0; i < 2; i++ {
		if _, err := concSess1.ReadResource(ctx, &mcp.ReadResourceParams{URI: bundleURI}); err != nil {
			t.Fatalf("priming bundle read %d failed: %v", i+1, err)
		}
	}
	var (
		wg          sync.WaitGroup
		concOK      atomic.Int32
		concBlocked atomic.Int32
	)
	startGate := make(chan struct{})
	for _, sess := range []*mcp.ClientSession{concSess1, concSess2} {
		wg.Add(1)
		go func(s *mcp.ClientSession) {
			defer wg.Done()
			<-startGate
			if _, rErr := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: bundleURI}); rErr != nil {
				concBlocked.Add(1)
			} else {
				concOK.Add(1)
			}
		}(sess)
	}
	close(startGate)
	wg.Wait()
	if concOK.Load() != 1 || concBlocked.Load() != 1 {
		t.Fatalf("atomic admission race: expected 1 admitted and 1 rate-limited under limit=3, got ok=%d blocked=%d", concOK.Load(), concBlocked.Load())
	}

	// Regression check (#10): pre-response daily MCP egress token ceiling blocks subsequent repo policy reads.
	rEgrPol, bEgrPol := doJSONRequest(t, http.MethodPut, "/api/v1/repos/"+repoA.String()+"/policy", keyAUser, map[string]any{
		"mcp_daily_response_token_ceiling": 10000,
	})
	if rEgrPol.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo egress ceiling failed (%d): %s", rEgrPol.StatusCode, string(bEgrPol))
	}
	qSvcDirect := quarantine.NewService(sharedEnv.appPool)
	orgACtxDirect := tenant.WithContext(ctx, tenant.Context{
		OrgID:     orgA.ID,
		ActorID:   "test:egress",
		ActorType: "system",
	})
	if err := qSvcDirect.RecordMCPInvocation(orgACtxDirect, quarantine.RecordMCPInvocationInput{
		RepoID:                  &repoA,
		Method:                  "resources/read",
		TargetName:              "quarantine://repos/{repo}/policy",
		ResponseBytes:           44000,
		EstimatedResponseTokens: 11000,
		Status:                  "ok",
	}); err != nil {
		t.Fatalf("seed daily MCP egress usage: %v", err)
	}
	if _, err := sessionA.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + repoA.String() + "/policy",
	}); err == nil {
		t.Fatalf("expected repo policy read to be rate-limited once daily MCP response token ceiling is reached")
	}
}

func TestMetricsEndpoint_LowCardinalityAndAuthGuard(t *testing.T) {
	reg := telemetry.NewMetricsRegistry()
	reg.RecordLLMRequest("gemini", "gemini-flash-lite-latest", "drift_judge", "ok", 120, 30, 5, 40)
	reg.RecordMCPCall("tools/call", "diagnose_repo_setup", "ok", 18)
	reg.RecordWasteAlert("runaway_tool_loop", "critical")

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		MetricsRegistry:          reg,
		PrometheusMetricsEnabled: true,
		MetricsBearerToken:       "prom-scrape-secret-token",
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	// Unauthenticated /metrics must fail closed with 401.
	resp, err := srv.Client().Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /metrics, got %d", resp.StatusCode)
	}

	// Authorized scrape returns valid Prometheus text format with zero high-cardinality tenant/entity labels.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer prom-scrape-secret-token")
	resp2, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /metrics auth: %v", err)
	}
	defer resp2.Body.Close()
	bodyBytes, _ := io.ReadAll(resp2.Body)
	body := string(bodyBytes)

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authorized /metrics, got %d: %s", resp2.StatusCode, body)
	}
	for _, want := range []string{
		"quarantine_llm_requests_total",
		"quarantine_llm_tokens_total",
		"quarantine_mcp_calls_total",
		"quarantine_ai_waste_alerts_total",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", want, body)
		}
	}
	for _, forbiddenLabel := range []string{"org_id=", "repo_id=", "quarantine_record_id="} {
		if strings.Contains(body, forbiddenLabel) {
			t.Fatalf("CARDINALITY VIOLATION: found forbidden label %q in /metrics output", forbiddenLabel)
		}
	}
}

func doCustomJSONRequest(t *testing.T, baseURL, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, b
}

func waitForRiverJobIDState(t *testing.T, jobID int64, wantState string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var state string
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT state::text FROM `+db.RiverSchema+`.river_job WHERE id = $1`,
			jobID,
		).Scan(&state)
		if err == nil && state == wantState {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for river job %d to reach state %q", jobID, wantState)
}

func waitForAllRiverJobsCompleted(t *testing.T, kind string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var pending, failed int
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT
			    COUNT(*) FILTER (WHERE state NOT IN ('completed', 'cancelled', 'discarded')),
			    COUNT(*) FILTER (WHERE state IN ('cancelled', 'discarded'))
			 FROM `+db.RiverSchema+`.river_job
			 WHERE kind = $1`,
			kind,
		).Scan(&pending, &failed)
		if err == nil {
			if failed > 0 {
				t.Fatalf("river job(s) of kind %q reached unsuccessful terminal state (cancelled/discarded=%d)", kind, failed)
			}
			if pending == 0 {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for all river jobs of kind %q to reach completed", kind)
}
