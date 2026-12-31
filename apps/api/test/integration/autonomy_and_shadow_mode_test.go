package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func doAuthedJSON(t *testing.T, srv *httptest.Server, method, path, bearerToken string, payload any) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, srv.URL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return string(b)
}

func decodeJSON(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("decode JSON (%s): %v", string(b), err)
	}
}

func newAutonomyTestServer(
	t *testing.T,
	prClient github.PullRequestClient,
	judge relevance.RelevanceJudge,
	driftEmbedder drift.Embedder,
	driftJudge drift.DriftJudge,
) (*httptest.Server, *quarantine.Service, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	qSvc := quarantine.NewService(sharedEnv.appPool)
	if prClient != nil {
		qSvc.SetPullRequestClient(prClient)
	}

	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:            db.RiverSchema,
		StartWorkers:      true,
		MaxWorkers:        4,
		FastRetryForTest:  true,
		PullRequestClient: prClient,
		RelevanceJudge:    judge,
		DriftEmbedder:     driftEmbedder,
		DriftJudge:        driftJudge,
	})
	if err != nil {
		cancel()
		t.Fatalf("create river client: %v", err)
	}
	if err := rc.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start river client: %v", err)
	}

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:       rc,
		PullRequestClient: prClient,
	})
	srv := httptest.NewServer(router)

	cleanup := func() {
		srv.Close()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = rc.Stop(stopCtx)
		cancel()
	}
	return srv, qSvc, cleanup
}

func waitForRiverJobsCompleted(t *testing.T, kind string, orgID uuid.UUID, minCompleted int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var completed, failed int
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT
				COUNT(*) FILTER (WHERE state = 'completed'),
				COUNT(*) FILTER (WHERE state IN ('discarded', 'cancelled'))
			 FROM `+db.RiverSchema+`.river_job
			 WHERE kind = $1
			   AND args->>'org_id' = $2`,
			kind, orgID.String(),
		).Scan(&completed, &failed)
		if err == nil {
			if failed > 0 {
				t.Fatalf("expected %s jobs for org %s to complete cleanly, but %d reached discarded/cancelled", kind, orgID, failed)
			}
			if completed >= minCompleted {
				return
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d %s River jobs to complete for org %s", minCompleted, kind, orgID)
}

func waitForProposalJobsCompleted(t *testing.T, orgID uuid.UUID, minCompleted int, timeout time.Duration) {
	t.Helper()
	waitForRiverJobsCompleted(t, "proposal.evaluate", orgID, minCompleted, timeout)
}

func TestSlice6B_AutonomyTemplatesOrgCeilingsAndPauseKillSwitch(t *testing.T) {
	srv := httptest.NewServer(httpapi.NewRouter(sharedEnv.appPool))
	defer srv.Close()

	orgA := seedOrg(t, "autonomy-tpl-a")
	orgB := seedOrg(t, "autonomy-tpl-b")
	repoA := seedRepo(t, orgA.ID, "acme/autonomy-app")
	_ = seedRepo(t, orgB.ID, "beta/autonomy-app")

	_, humanKeyA := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve"})
	_, agentKeyA := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{"repos:read", "quarantine:read", "quarantine:propose"})
	_, humanKeyB := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve"})

	// 1. Default template is supervised_hitl (safe defaults, zero autonomy).
	var initEff struct {
		Effective struct {
			AutonomyTemplate            string  `json:"autonomy_template"`
			ShadowMode                  bool    `json:"shadow_mode"`
			AutonomyPaused              bool    `json:"autonomy_paused"`
			AutoQuarantineMode          string  `json:"auto_quarantine_mode"`
			AutoQuarantineMinPRs        int     `json:"auto_quarantine_min_distinct_prs"`
			AutoQuarantineMinConfidence float64 `json:"auto_quarantine_min_confidence"`
			AutoUnquarantineAfterBurnIn bool    `json:"auto_unquarantine_after_burnin"`
			ReproposeCooldownHours      int     `json:"repropose_cooldown_hours"`
			HardMaxAutoQuarantineRatio  float64 `json:"hard_max_auto_quarantine_ratio"`
		} `json:"effective"`
		Clamped []struct {
			Key         string `json:"key"`
			LimitSource string `json:"limit_source"`
		} `json:"clamped"`
	}
	res := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET effective-policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	decodeJSON(t, res, &initEff)
	if initEff.Effective.AutonomyTemplate != "supervised_hitl" ||
		initEff.Effective.AutoQuarantineMode != "propose" ||
		initEff.Effective.AutoUnquarantineAfterBurnIn ||
		initEff.Effective.ShadowMode ||
		initEff.Effective.AutonomyPaused {
		t.Fatalf("unexpected platform defaults: %+v", initEff.Effective)
	}

	// 2. Repo rejects org-only hard_* autonomy ceilings with 400.
	badRepo := doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), humanKeyA, map[string]any{
		"hard_disallow_auto_quarantine": true,
	})
	if badRepo.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for org hard limit on repo policy, got %d: %s", badRepo.StatusCode, readBody(t, badRepo))
	}
	badRepo.Body.Close()

	// 3. Apply evidence_autonomous template at repo layer -> auto_soft_fail + auto_unquarantine_after_burnin.
	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), humanKeyA, map[string]any{
		"autonomy_template": "evidence_autonomous",
		"burn_in_runs":      2,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	decodeJSON(t, res, &initEff)
	if initEff.Effective.AutonomyTemplate != "evidence_autonomous" ||
		initEff.Effective.AutoQuarantineMode != "auto_soft_fail" ||
		!initEff.Effective.AutoUnquarantineAfterBurnIn ||
		initEff.Effective.AutoQuarantineMinPRs != 3 {
		t.Fatalf("expected evidence_autonomous template values, got %+v", initEff.Effective)
	}

	// 4. Org hard ceilings clamp repo template and burn_in_runs deterministically with Clamped provenance.
	res = doAuthedJSON(t, srv, http.MethodPut, "/api/v1/orgs/current/policy", humanKeyA, map[string]any{
		"hard_disallow_auto_quarantine":  true,
		"hard_min_burn_in_runs":          5,
		"hard_max_auto_quarantine_ratio": 0.20,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT org policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET effective-policy after org ceilings expected 200, got %d", res.StatusCode)
	}
	decodeJSON(t, res, &initEff)
	if initEff.Effective.AutoQuarantineMode != "propose" {
		t.Fatalf("expected hard_disallow_auto_quarantine to clamp mode to propose, got %q", initEff.Effective.AutoQuarantineMode)
	}
	if initEff.Effective.HardMaxAutoQuarantineRatio != 0.20 {
		t.Fatalf("expected hard_max_auto_quarantine_ratio=0.20, got %v", initEff.Effective.HardMaxAutoQuarantineRatio)
	}
	sawAutoClamp, sawBurnInClamp := false, false
	for _, c := range initEff.Clamped {
		if c.Key == "auto_quarantine_mode" && c.LimitSource == "org_hard_limit" {
			sawAutoClamp = true
		}
		if c.Key == "burn_in_runs" && c.LimitSource == "org_hard_limit" {
			sawBurnInClamp = true
		}
	}
	if !sawAutoClamp || !sawBurnInClamp {
		t.Fatalf("expected both auto_quarantine_mode and burn_in_runs clamped by org_hard_limit, got %+v", initEff.Clamped)
	}

	// 5. Clear hard_disallow_auto_quarantine so evidence_autonomous is live, then test Pause Autonomy kill-switch.
	res = doAuthedJSON(t, srv, http.MethodPut, "/api/v1/orgs/current/policy", humanKeyA, map[string]any{
		"hard_min_burn_in_runs": 2,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clear org hard_disallow expected 200, got %d", res.StatusCode)
	}
	res.Body.Close()

	// Agent cannot pause autonomy (Invariant #15 -> 403).
	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repoA), agentKeyA, map[string]any{
		"paused": true,
		"reason": "agent attempt",
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when agent attempts autonomy pause, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Cross-tenant Org B cannot pause Org A repo (RLS -> 404).
	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repoA), humanKeyB, map[string]any{
		"paused": true,
	})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant repo autonomy pause, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Human pauses repo autonomy: immediately degrades to supervised_hitl without losing saved template.
	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repoA), humanKeyA, map[string]any{
		"paused": true,
		"reason": "incident freeze",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST repo pause expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	decodeJSON(t, res, &initEff)
	if !initEff.Effective.AutonomyPaused ||
		initEff.Effective.AutoQuarantineMode != "propose" ||
		initEff.Effective.AutoUnquarantineAfterBurnIn ||
		initEff.Effective.AutonomyTemplate != "evidence_autonomous" {
		t.Fatalf("expected repo pause to degrade autonomy while preserving template, got %+v", initEff.Effective)
	}

	// Resume repo autonomy: restores evidence_autonomous immediately.
	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repoA), humanKeyA, map[string]any{
		"paused": false,
		"reason": "freeze lifted",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST repo resume expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	decodeJSON(t, res, &initEff)
	if initEff.Effective.AutonomyPaused ||
		initEff.Effective.AutoQuarantineMode != "auto_soft_fail" ||
		!initEff.Effective.AutoUnquarantineAfterBurnIn {
		t.Fatalf("expected resume to restore evidence_autonomous, got %+v", initEff.Effective)
	}

	// Org-level kill-switch overrides repo even when repo is not paused, AND returns
	// organization.plan_limits as a JSON object preserving existing keys (Findings #2 & #6).
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/orgs/current/autonomy/pause", humanKeyA, map[string]any{
		"paused": true,
		"reason": "org-wide freeze",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST org pause expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var orgPauseResp struct {
		Organization struct {
			PlanLimits map[string]any `json:"plan_limits"`
		} `json:"organization"`
	}
	decodeJSON(t, res, &orgPauseResp)
	if orgPauseResp.Organization.PlanLimits["autonomy_paused"] != true || orgPauseResp.Organization.PlanLimits["hard_min_burn_in_runs"] != float64(2) {
		t.Fatalf("expected org pause response to expose JSON plan_limits object preserving hard_min_burn_in_runs, got %+v", orgPauseResp.Organization.PlanLimits)
	}

	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET effective-policy during org pause expected 200, got %d", res.StatusCode)
	}
	decodeJSON(t, res, &initEff)
	if !initEff.Effective.AutonomyPaused ||
		initEff.Effective.AutoQuarantineMode != "propose" ||
		initEff.Effective.AutoUnquarantineAfterBurnIn {
		t.Fatalf("expected org kill-switch to override repo autonomy, got %+v", initEff.Effective)
	}
}

func TestSlice6B_EvidenceAutonomousAutoSoftFail_RatioCap_HumanLock_And1ClickUndo(t *testing.T) {
	prStub := &stubPRFilesMap{}
	judge := &spyRelevanceJudge{
		model: "gemini-flash-lite-latest",
		verdict: relevance.RelevanceVerdict{
			Verdict:    relevance.VerdictUnrelated,
			Confidence: 0.96,
			Summary:    "Completely unrelated docs edits across 3 PRs.",
			Usage: telemetry.LLMUsage{
				Provider:               "gemini",
				Model:                  "gemini-flash-lite-latest",
				PromptVersion:          "rel-v1",
				InputTokens:            250,
				OutputTokens:           20,
				TotalTokens:            270,
				LatencyMs:              85,
				HTTPStatus:             200,
				EstimatedCostUSDMicros: 35,
			},
		},
	}

	srv, _, cleanup := newAutonomyTestServer(t, prStub, judge, nil, nil)
	defer cleanup()

	orgA := seedOrg(t, "autonomy-exec-a")
	orgB := seedOrg(t, "autonomy-exec-b")
	repoA := seedRepo(t, orgA.ID, "acme/auto-e2e")
	_ = seedRepo(t, orgB.ID, "beta/auto-e2e")

	_, humanKeyA := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve", "runs:ingest"})
	_, agentKeyA := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{"repos:read", "quarantine:read", "quarantine:propose"})
	_, humanKeyB := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve"})

	// Configure org ratio ceiling 0.25 (max 1 auto-quarantine out of 4 tracked specs) and repo evidence_autonomous.
	res := doAuthedJSON(t, srv, http.MethodPut, "/api/v1/orgs/current/policy", humanKeyA, map[string]any{
		"hard_max_auto_quarantine_ratio": 0.25,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT org policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), humanKeyA, map[string]any{
		"autonomy_template":                "evidence_autonomous",
		"auto_quarantine_min_distinct_prs": 3,
		"auto_quarantine_min_confidence":   0.90,
		"repropose_cooldown_hours":         24,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Seed 4 tracked specs via a clean main-branch run so tracked_specs = 4.
	seedRun := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKeyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "main-seed-1",
		"observations": []map[string]any{
			{"suite": "playwright", "file_path": "tests/checkout/cart.spec.ts", "test_title": "adds item to cart", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "playwright", "file_path": "tests/payments/charge.spec.ts", "test_title": "charges credit card", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "playwright", "file_path": "tests/search/query.spec.ts", "test_title": "filters products", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "playwright", "file_path": "tests/profile/avatar.spec.ts", "test_title": "uploads avatar", "variant": "chromium", "raw_outcome": "passed"},
		},
	})
	if seedRun.StatusCode != http.StatusCreated {
		t.Fatalf("seed run expected 201, got %d: %s", seedRun.StatusCode, readBody(t, seedRun))
	}
	var seedIngest struct {
		Results []struct {
			TestSpecID uuid.UUID `json:"test_spec_id"`
			FilePath   string    `json:"file_path"`
		} `json:"results"`
	}
	decodeJSON(t, seedRun, &seedIngest)
	specByPath := map[string]uuid.UUID{}
	for _, r := range seedIngest.Results {
		specByPath[r.FilePath] = r.TestSpecID
	}

	// Lock payments spec via PUT /api/v1/specs/{id}/human-lock (and verify negative RBAC & RLS).
	paymentsSpecID := specByPath["tests/payments/charge.spec.ts"]
	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/specs/%s/human-lock", paymentsSpecID), agentKeyA, map[string]any{
		"human_locked": true,
		"reason":       "agent attempt",
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent human-lock, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/specs/%s/human-lock", paymentsSpecID), humanKeyB, map[string]any{
		"human_locked": true,
		"reason":       "cross-tenant attempt",
	})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant human-lock, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/specs/%s/human-lock", paymentsSpecID), humanKeyA, map[string]any{
		"human_locked": true,
		"reason":       "critical billing flow",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT human-lock expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var lockedSpec struct {
		HumanLocked     bool   `json:"human_locked"`
		HumanLockReason string `json:"human_lock_reason"`
	}
	decodeJSON(t, res, &lockedSpec)
	if !lockedSpec.HumanLocked || lockedSpec.HumanLockReason != "critical billing flow" {
		t.Fatalf("unexpected locked spec response: %+v", lockedSpec)
	}

	// Set up 3 unrelated docs PRs (101, 102, 103).
	for _, pr := range []int32{101, 102, 103} {
		prStub.Set(pr, []github.PullRequestFile{{Filename: fmt.Sprintf("docs/note-%d.md", pr), Status: "modified"}})
	}

	ingestFailureOnPR := func(pr int32, filePath, title string) {
		t.Helper()
		r := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKeyA, map[string]any{
			"repo_id":    repoA,
			"run_type":   "ci",
			"branch":     fmt.Sprintf("pr-%d", pr),
			"commit_sha": fmt.Sprintf("sha-%d", pr),
			"pr_number":  pr,
			"observations": []map[string]any{
				{
					"suite":         "playwright",
					"file_path":     filePath,
					"test_title":    title,
					"variant":       "chromium",
					"raw_outcome":   "failed",
					"error_type":    "TimeoutError",
					"error_message": "locator.click: Timeout 30000ms exceeded",
					"stack_trace":   fmt.Sprintf("at %s:42:10", filePath),
				},
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("ingest failure PR %d expected 201, got %d: %s", pr, r.StatusCode, readBody(t, r))
		}
		r.Body.Close()
	}

	// 1. Trigger 3 unrelated PR failures on tests/checkout/cart.spec.ts -> auto_soft_fail activates QUARANTINED!
	for _, pr := range []int32{101, 102, 103} {
		ingestFailureOnPR(pr, "tests/checkout/cart.spec.ts", "adds item to cart")
	}
	waitForProposalJobsCompleted(t, orgA.ID, 1, 10*time.Second)

	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/quarantines?repo_id=%s&active_only=true", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET quarantines expected 200, got %d", res.StatusCode)
	}
	var qList struct {
		Items []struct {
			ID              uuid.UUID `json:"id"`
			TestSpecID      uuid.UUID `json:"test_spec_id"`
			Status          string    `json:"status"`
			EnforcementMode string    `json:"enforcement_mode"`
			CreatedByActor  string    `json:"created_by_actor"`
			AutonomyOrigin  string    `json:"autonomy_origin"`
		} `json:"items"`
	}
	decodeJSON(t, res, &qList)
	if len(qList.Items) != 1 {
		t.Fatalf("expected 1 auto-quarantined record, got %d: %+v", len(qList.Items), qList.Items)
	}
	autoRec := qList.Items[0]
	if autoRec.Status != "QUARANTINED" || autoRec.EnforcementMode != "soft_fail" || autoRec.AutonomyOrigin != "policy_engine" || autoRec.CreatedByActor != "policy-engine" {
		t.Fatalf("expected policy_engine soft_fail QUARANTINED record, got %+v", autoRec)
	}

	// 2. Now ratio is 1/4 = 0.25 (at cap). 3 unrelated PR failures on tests/search/query.spec.ts
	// would push ratio to 2/4 = 0.50 > 0.25 -> MUST NOT auto-activate (falls back to PROPOSED_QUARANTINE).
	for _, pr := range []int32{104, 105, 106} {
		prStub.Set(pr, []github.PullRequestFile{{Filename: fmt.Sprintf("README-%d.md", pr), Status: "modified"}})
		ingestFailureOnPR(pr, "tests/search/query.spec.ts", "filters products")
	}
	waitForProposalJobsCompleted(t, orgA.ID, 2, 10*time.Second)

	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/specs/%s", specByPath["tests/search/query.spec.ts"]), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET search spec expected 200, got %d", res.StatusCode)
	}
	var searchSpec struct {
		Spec struct {
			CurrentState string `json:"current_state"`
		} `json:"spec"`
	}
	decodeJSON(t, res, &searchSpec)
	if searchSpec.Spec.CurrentState != "PROPOSED_QUARANTINE" {
		t.Fatalf("expected ratio ceiling to prevent auto_soft_fail and fall back to PROPOSED_QUARANTINE, got %s", searchSpec.Spec.CurrentState)
	}

	// 3. Raise ratio cap to 0.80, then verify human-locked tests/payments/charge.spec.ts STILL cannot auto-activate!
	res = doAuthedJSON(t, srv, http.MethodPut, "/api/v1/orgs/current/policy", humanKeyA, map[string]any{
		"hard_max_auto_quarantine_ratio": 0.80,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("raise org ratio cap expected 200, got %d", res.StatusCode)
	}
	res.Body.Close()

	for _, pr := range []int32{107, 108, 109} {
		prStub.Set(pr, []github.PullRequestFile{{Filename: fmt.Sprintf("CHANGELOG-%d.md", pr), Status: "modified"}})
		ingestFailureOnPR(pr, "tests/payments/charge.spec.ts", "charges credit card")
	}
	waitForProposalJobsCompleted(t, orgA.ID, 3, 10*time.Second)

	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/specs/%s", paymentsSpecID), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET payments spec expected 200, got %d", res.StatusCode)
	}
	var paySpec struct {
		Spec struct {
			CurrentState string `json:"current_state"`
		} `json:"spec"`
	}
	decodeJSON(t, res, &paySpec)
	if paySpec.Spec.CurrentState != "PROPOSED_QUARANTINE" {
		t.Fatalf("expected human_locked spec to require human approval (PROPOSED_QUARANTINE), got %s", paySpec.Spec.CurrentState)
	}

	// 4. Invariant #15: Agent API key proposing quarantine via REST still enters PROPOSED_QUARANTINE even under evidence_autonomous!
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", agentKeyA, map[string]any{
		"action":         "propose",
		"test_spec_id":   specByPath["tests/profile/avatar.spec.ts"],
		"reason_summary": "Agent noticed intermittent timeout",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("agent propose expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var agentProp struct {
		Status         string `json:"status"`
		AutonomyOrigin string `json:"autonomy_origin"`
	}
	decodeJSON(t, res, &agentProp)
	if agentProp.Status != "PROPOSED_QUARANTINE" || agentProp.AutonomyOrigin != "agent_proposal" {
		t.Fatalf("expected agent proposal to remain PROPOSED_QUARANTINE with agent_proposal origin, got %+v", agentProp)
	}

	// 5. 1-click Undo (POST /api/v1/quarantines/{id}/revert) — negative agent/cross-tenant tests + positive undo + cooldown + MTTU exclusion + Layer 3 feedback!
	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/revert", autoRec.ID), agentKeyA, map[string]any{
		"reason": "agent cannot revert",
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent revert, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/revert", autoRec.ID), humanKeyB, map[string]any{
		"reason": "cross-tenant revert",
	})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant revert, got %d", res.StatusCode)
	}
	res.Body.Close()

	// Start a BURN_IN rerun on autoRec before reverting so we prove 1-click Undo cancels
	// active rerun_jobs cleanly (Finding #5).
	rr := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", autoRec.ID), humanKeyA, map[string]any{
		"mode": "BURN_IN",
	})
	if rr.StatusCode != http.StatusCreated {
		t.Fatalf("create BURN_IN before revert expected 201, got %d: %s", rr.StatusCode, readBody(t, rr))
	}
	var activeRerun struct {
		ID uuid.UUID `json:"id"`
	}
	decodeJSON(t, rr, &activeRerun)

	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/revert", autoRec.ID), humanKeyA, map[string]any{
		"reason":  "real checkout regression — do not auto-quarantine",
		"surface": "web",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST revert expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var revertResp struct {
		Detail struct {
			Status         string     `json:"status"`
			RevertedByUser *string    `json:"reverted_by_user"`
			RevertedAt     *time.Time `json:"reverted_at"`
			RevertReason   string     `json:"revert_reason"`
		} `json:"detail"`
		CooldownUntil *time.Time `json:"cooldown_until"`
	}
	decodeJSON(t, res, &revertResp)
	if revertResp.Detail.Status != "HEALTHY" || revertResp.Detail.RevertedByUser == nil || revertResp.Detail.RevertedAt == nil || revertResp.CooldownUntil == nil {
		t.Fatalf("expected HEALTHY reverted detail with cooldown_until, got %+v", revertResp)
	}

	// Verify the active BURN_IN rerun job was cancelled atomically by RevertQuarantine (Finding #5).
	rrCheck := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", activeRerun.ID), humanKeyA, nil)
	if rrCheck.StatusCode != http.StatusOK {
		t.Fatalf("GET rerun after revert expected 200, got %d", rrCheck.StatusCode)
	}
	var rerunAfter struct {
		Status string `json:"status"`
	}
	decodeJSON(t, rrCheck, &rerunAfter)
	if rerunAfter.Status != "CANCELLED" {
		t.Fatalf("expected active BURN_IN rerun to be CANCELLED after RevertQuarantine, got %s", rerunAfter.Status)
	}

	// Reverted auto-quarantine MUST NOT skew MTTU in GET /api/v1/analytics/overview (Invariant #25).
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/overview?days=7&repo_id=%s", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET analytics overview expected 200, got %d", res.StatusCode)
	}
	var overview struct {
		Summary struct {
			MTTUSampleSize int64 `json:"mttu_sample_size"`
		} `json:"summary"`
	}
	decodeJSON(t, res, &overview)
	if overview.Summary.MTTUSampleSize != 0 {
		t.Fatalf("expected reverted auto-quarantine excluded from MTTU, got mttu_sample_size=%d", overview.Summary.MTTUSampleSize)
	}

	// Verify Layer 3 human-agreement feedback was recorded and surfaced in GET /api/v1/analytics/ai-telemetry!
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/ai-telemetry?days=7&repo_id=%s", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET ai-telemetry expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var aiTel struct {
		HumanAgreementSummary []struct {
			LLMOperation   string `json:"llm_operation"`
			Model          string `json:"model"`
			TotalFeedback  int64  `json:"total_feedback"`
			DisagreedCount int64  `json:"disagreed_count"`
			RevertedCount  int64  `json:"reverted_count"`
		} `json:"human_agreement_summary"`
	}
	decodeJSON(t, res, &aiTel)
	if len(aiTel.HumanAgreementSummary) == 0 || aiTel.HumanAgreementSummary[0].RevertedCount != 1 || aiTel.HumanAgreementSummary[0].DisagreedCount != 1 {
		t.Fatalf("expected Layer 3 reverted human feedback in ai-telemetry, got %+v", aiTel.HumanAgreementSummary)
	}

	// Cross-tenant isolation: Org B sees zero human_agreement_summary rows.
	res = doAuthedJSON(t, srv, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=7", humanKeyB, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET ai-telemetry expected 200, got %d", res.StatusCode)
	}
	var aiTelB struct {
		HumanAgreementSummary []map[string]any `json:"human_agreement_summary"`
	}
	decodeJSON(t, res, &aiTelB)
	if len(aiTelB.HumanAgreementSummary) != 0 {
		t.Fatalf("TENANT LEAK: Org B saw Org A human_agreement_summary: %+v", aiTelB.HumanAgreementSummary)
	}

	// During repropose_cooldown_until, agent proposal on cart.spec.ts MUST be rejected with 409 Conflict!
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", agentKeyA, map[string]any{
		"action":         "propose",
		"test_spec_id":   specByPath["tests/checkout/cart.spec.ts"],
		"reason_summary": "Agent retrying right after human revert",
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when agent re-proposes during human cooldown, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()
}

func TestSlice6B_AutoUnquarantineHonorsHumanLockAndPause(t *testing.T) {
	srv, _, cleanup := newAutonomyTestServer(t, nil, nil, nil, nil)
	defer cleanup()

	org := seedOrg(t, "autonomy-burnin")
	repo := seedRepo(t, org.ID, "acme/burnin-app")
	_, humanKey := seedAPIKey(t, org.ID, nil, "human", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve", "runs:ingest"})

	// Enable guardrailed_recovery (burn_in_runs=2, auto_unquarantine_after_burnin=true).
	res := doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repo), humanKey, map[string]any{
		"autonomy_template": "guardrailed_recovery",
		"burn_in_runs":      2,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo policy expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	createAndRunBurnIn := func(filePath, title string, lockBeforeBurnIn, pauseBeforeBurnIn bool) (uuid.UUID, string) {
		t.Helper()
		qRes := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", humanKey, map[string]any{
			"action":           "quarantine",
			"repo_id":          repo,
			"enforcement_mode": "soft_fail",
			"reason_summary":   "known flake",
			"identity": map[string]any{
				"suite":      "playwright",
				"file_path":  filePath,
				"test_title": title,
				"variant":    "chromium",
			},
			"failure": map[string]any{
				"error_type":    "TimeoutError",
				"error_message": "timed out",
			},
		})
		if qRes.StatusCode != http.StatusCreated {
			t.Fatalf("create quarantine expected 201, got %d: %s", qRes.StatusCode, readBody(t, qRes))
		}
		var qDetail struct {
			ID         uuid.UUID `json:"id"`
			TestSpecID uuid.UUID `json:"test_spec_id"`
		}
		decodeJSON(t, qRes, &qDetail)

		if lockBeforeBurnIn {
			lr := doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/specs/%s/human-lock", qDetail.TestSpecID), humanKey, map[string]any{
				"human_locked": true,
				"reason":       "require human sign-off on recovery",
			})
			if lr.StatusCode != http.StatusOK {
				t.Fatalf("lock spec expected 200, got %d", lr.StatusCode)
			}
			lr.Body.Close()
		}
		if pauseBeforeBurnIn {
			pr := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repo), humanKey, map[string]any{
				"paused": true,
				"reason": "freeze recovery",
			})
			if pr.StatusCode != http.StatusOK {
				t.Fatalf("pause repo expected 200, got %d", pr.StatusCode)
			}
			pr.Body.Close()
		}

		// Create BURN_IN rerun job.
		rr := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", qDetail.ID), humanKey, map[string]any{
			"mode": "BURN_IN",
		})
		if rr.StatusCode != http.StatusCreated {
			t.Fatalf("create BURN_IN expected 201, got %d: %s", rr.StatusCode, readBody(t, rr))
		}
		var rerun struct {
			ID uuid.UUID `json:"id"`
		}
		decodeJSON(t, rr, &rerun)

		// Ingest 2 clean passes for the burn-in job.
		for i := 1; i <= 2; i++ {
			ir := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
				"repo_id":             repo,
				"run_type":            "burn_in",
				"branch":              "main",
				"commit_sha":          fmt.Sprintf("burnin-%s-%d", qDetail.ID.String()[:6], i),
				"rerun_job_id":        rerun.ID,
				"rerun_execution_key": fmt.Sprintf("exec-%s-%d", qDetail.ID.String()[:6], i),
				"observations": []map[string]any{
					{"suite": "playwright", "file_path": filePath, "test_title": title, "variant": "chromium", "raw_outcome": "passed"},
				},
			})
			if ir.StatusCode != http.StatusCreated {
				t.Fatalf("ingest burn_in %d expected 201, got %d: %s", i, ir.StatusCode, readBody(t, ir))
			}
			ir.Body.Close()
		}

		dr := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qDetail.ID), humanKey, nil)
		if dr.StatusCode != http.StatusOK {
			t.Fatalf("GET quarantine expected 200, got %d", dr.StatusCode)
		}
		var after struct {
			Status string `json:"status"`
		}
		decodeJSON(t, dr, &after)
		return qDetail.ID, after.Status
	}

	// 1. Unlocked + unpaused under guardrailed_recovery -> auto-unquarantines to HEALTHY!
	humanRecID, st1 := createAndRunBurnIn("tests/a.spec.ts", "auto recovers", false, false)
	if st1 != "HEALTHY" {
		t.Fatalf("expected guardrailed_recovery to auto-unquarantine to HEALTHY, got %s", st1)
	}

	// 2. Human-locked spec -> stops at PROPOSED_UNQUARANTINE (requires human sign-off).
	lockedRecID, st2 := createAndRunBurnIn("tests/b.spec.ts", "locked spec", true, false)
	if st2 != "PROPOSED_UNQUARANTINE" {
		t.Fatalf("expected human_locked spec to stop at PROPOSED_UNQUARANTINE, got %s", st2)
	}

	// Human-approved quarantine cannot be reverted via 1-click Undo (409 Conflict, Invariant #14).
	revRes := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/revert", lockedRecID), humanKey, map[string]any{
		"reason": "attempt revert on human quarantine",
	})
	if revRes.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict reverting non-policy-engine quarantine, got %d: %s", revRes.StatusCode, readBody(t, revRes))
	}
	revRes.Body.Close()
	_ = humanRecID

	// 3. Paused repo autonomy -> stops at PROPOSED_UNQUARANTINE!
	_, st3 := createAndRunBurnIn("tests/c.spec.ts", "paused repo", false, true)
	if st3 != "PROPOSED_UNQUARANTINE" {
		t.Fatalf("expected paused autonomy to stop at PROPOSED_UNQUARANTINE, got %s", st3)
	}

	// 4. Minor #2: Wipe analytics_daily_repo_metrics and verify reconcile_analytics_daily_repo_metrics()
	//    reconstructs auto_unquarantines_completed == 1 from domain_events.
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `DELETE FROM analytics_daily_repo_metrics WHERE org_id = $1 AND repo_id = $2`, org.ID, repo); err != nil {
		t.Fatalf("delete analytics_daily_repo_metrics: %v", err)
	}
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `SELECT reconcile_analytics_daily_repo_metrics(NULL, NULL)`); err != nil {
		t.Fatalf("reconcile_analytics_daily_repo_metrics: %v", err)
	}
	var reconciledAutoUnq int
	if err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT COALESCE(SUM(auto_unquarantines_completed), 0) FROM analytics_daily_repo_metrics WHERE org_id = $1 AND repo_id = $2`,
		org.ID, repo,
	).Scan(&reconciledAutoUnq); err != nil {
		t.Fatalf("query reconciled auto_unquarantines_completed: %v", err)
	}
	if reconciledAutoUnq != 1 {
		t.Fatalf("Minor #2 regression: expected reconciled auto_unquarantines_completed=1, got %d", reconciledAutoUnq)
	}
}

func TestSlice6B_ShadowMode_Manifest_Ingest_AndShadowROI_CrossTenantIsolation(t *testing.T) {
	prStub := &stubPRFilesMap{}
	judge := &spyRelevanceJudge{
		model: "gemini-flash-lite-latest",
		verdict: relevance.RelevanceVerdict{
			Verdict:    relevance.VerdictUnrelated,
			Confidence: 0.95,
			Summary:    "Unrelated change",
		},
	}

	srv, _, cleanup := newAutonomyTestServer(t, prStub, judge, nil, nil)
	defer cleanup()

	orgA := seedOrg(t, "shadow-a")
	orgB := seedOrg(t, "shadow-b")
	repoA := seedRepo(t, orgA.ID, "acme/shadow-repo")
	_ = seedRepo(t, orgB.ID, "beta/shadow-repo")

	_, humanKeyA := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve", "runs:ingest"})
	_, humanKeyB := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve"})

	// Quarantine 2 specs (one soft_fail, one skip) BEFORE enabling shadow_mode.
	for _, spec := range []struct {
		file, title, mode string
	}{
		{"tests/soft.spec.ts", "soft flaky test", "soft_fail"},
		{"tests/skip.spec.ts", "skip flaky test", "skip"},
	} {
		qr := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", humanKeyA, map[string]any{
			"action":           "quarantine",
			"repo_id":          repoA,
			"enforcement_mode": spec.mode,
			"reason_summary":   "known flake",
			"identity": map[string]any{
				"suite":      "playwright",
				"file_path":  spec.file,
				"test_title": spec.title,
				"variant":    "chromium",
			},
			"failure": map[string]any{
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
		})
		if qr.StatusCode != http.StatusCreated {
			t.Fatalf("seed quarantine %s expected 201, got %d: %s", spec.file, qr.StatusCode, readBody(t, qr))
		}
		qr.Body.Close()
	}

	// Enable shadow_mode + evidence_autonomous on repoA.
	res := doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), humanKeyA, map[string]any{
		"shadow_mode":                      true,
		"autonomy_template":                "evidence_autonomous",
		"auto_quarantine_min_distinct_prs": 2,
		"auto_propose_min_distinct_prs":    2,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enable shadow_mode expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// 1. GET /quarantine-manifest in Shadow Mode MUST return shadow_mode=true and empty items=[].
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/quarantine-manifest", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET manifest expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var manifest struct {
		ShadowMode bool             `json:"shadow_mode"`
		Items      []map[string]any `json:"items"`
	}
	decodeJSON(t, res, &manifest)
	if !manifest.ShadowMode || len(manifest.Items) != 0 {
		t.Fatalf("expected shadow_mode=true with 0 manifest items, got shadow_mode=%v items=%d", manifest.ShadowMode, len(manifest.Items))
	}

	// 2. POST /ingest/runs with known quarantined failure under shadow_mode:
	// Authoritative ci_verdict MUST mirror native failure ("fail") while shadow_verdict is "pass"!
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKeyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "pr-50",
		"commit_sha": "sha-50",
		"pr_number":  50,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/soft.spec.ts",
				"test_title":    "soft flaky test",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
			{
				"suite":       "playwright",
				"file_path":   "tests/skip.spec.ts",
				"test_title":  "skip flaky test",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var ingestResp struct {
		CIVerdict     string  `json:"ci_verdict"`
		ShadowMode    bool    `json:"shadow_mode"`
		ShadowVerdict *string `json:"shadow_verdict"`
	}
	decodeJSON(t, res, &ingestResp)
	if !ingestResp.ShadowMode || ingestResp.CIVerdict != "fail" || ingestResp.ShadowVerdict == nil || *ingestResp.ShadowVerdict != "pass" {
		t.Fatalf("expected shadow_mode=true ci_verdict=fail shadow_verdict=pass, got %+v", ingestResp)
	}

	// 2b. Verify Shadow Mode does NOT enqueue drift.classify on a signature mismatch AND does NOT
	// double-count a failing skip-mode spec across ShadowMaskedKnownFailures + ShadowSkippedWouldCount (Findings #1 & #7).
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKeyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "pr-51",
		"commit_sha": "sha-51",
		"pr_number":  51,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/soft.spec.ts",
				"test_title":    "soft flaky test",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "BrandNewShadowError",
				"error_message": "totally different error in shadow mode",
			},
			{
				"suite":         "playwright",
				"file_path":     "tests/skip.spec.ts",
				"test_title":    "skip flaky test",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow drift+skip ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	var shadowDriftJobs int
	if err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM `+db.RiverSchema+`.river_job WHERE kind = 'drift.classify' AND args->>'org_id' = $1`,
		orgA.ID.String(),
	).Scan(&shadowDriftJobs); err != nil {
		t.Fatalf("query shadow drift jobs: %v", err)
	}
	if shadowDriftJobs != 0 {
		t.Fatalf("expected 0 drift.classify jobs enqueued during Shadow Mode, got %d", shadowDriftJobs)
	}

	// 3. 2 unrelated PR failures on a healthy spec under shadow_mode:
	// ProposalEvaluateWorker records counterfactual autonomy.shadow.would_quarantine WITHOUT mutating spec state!
	for _, pr := range []int32{201, 202} {
		prStub.Set(pr, []github.PullRequestFile{{Filename: fmt.Sprintf("docs/shadow-%d.md", pr), Status: "modified"}})
		r := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKeyA, map[string]any{
			"repo_id":    repoA,
			"run_type":   "ci",
			"branch":     fmt.Sprintf("pr-%d", pr),
			"commit_sha": fmt.Sprintf("sha-%d", pr),
			"pr_number":  pr,
			"observations": []map[string]any{
				{
					"suite":         "playwright",
					"file_path":     "tests/shadow-candidate.spec.ts",
					"test_title":    "candidate flake",
					"variant":       "chromium",
					"raw_outcome":   "failed",
					"error_type":    "TimeoutError",
					"error_message": "Timeout 10000ms exceeded",
					"stack_trace":   "at tests/shadow-candidate.spec.ts:12:5",
				},
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("shadow candidate ingest PR %d expected 201, got %d", pr, r.StatusCode)
		}
		r.Body.Close()
	}
	waitForProposalJobsCompleted(t, orgA.ID, 1, 10*time.Second)

	// Confirm candidate spec stayed HEALTHY (shadow mode never mutates spec state).
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/specs?repo_id=%s&q=shadow-candidate", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET specs expected 200, got %d", res.StatusCode)
	}
	var specPage struct {
		Items []struct {
			CurrentState string `json:"current_state"`
		} `json:"items"`
	}
	decodeJSON(t, res, &specPage)
	if len(specPage.Items) != 1 || specPage.Items[0].CurrentState != "HEALTHY" {
		t.Fatalf("expected shadow candidate spec to remain HEALTHY, got %+v", specPage.Items)
	}

	// 4. GET /api/v1/analytics/shadow-roi reports counterfactual savings + would_auto_quarantine_count.
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/shadow-roi?days=7&repo_id=%s", repoA), humanKeyA, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET shadow-roi expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var shadowROI struct {
		Summary struct {
			ShadowRunsTotal            int64 `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock     int64 `json:"shadow_runs_would_unblock"`
			ShadowMaskedKnownFailures  int64 `json:"shadow_masked_known_failures"`
			ShadowSkippedWouldCount    int64 `json:"shadow_skipped_would_count"`
			ShadowTotalNoiseSaved      int64 `json:"shadow_total_noise_saved"`
			WouldAutoQuarantineCount   int64 `json:"would_auto_quarantine_count"`
			WouldAutoUnquarantineCount int64 `json:"would_auto_unquarantine_count"`
		} `json:"summary"`
	}
	decodeJSON(t, res, &shadowROI)
	// Run 1 had 1 soft_fail known failure + 1 skip-mode pass; Run 2 had 1 soft_fail drift + 1 skip-mode known failure.
	// Failing skip-mode spec MUST NOT double-count into ShadowMaskedKnownFailures (Finding #7):
	// ShadowMaskedKnownFailures == 1, ShadowSkippedWouldCount == 2, ShadowTotalNoiseSaved == 3.
	if shadowROI.Summary.ShadowRunsTotal < 2 ||
		shadowROI.Summary.ShadowRunsWouldUnblock < 1 ||
		shadowROI.Summary.ShadowMaskedKnownFailures != 1 ||
		shadowROI.Summary.ShadowSkippedWouldCount != 2 ||
		shadowROI.Summary.ShadowTotalNoiseSaved != 3 ||
		shadowROI.Summary.WouldAutoQuarantineCount < 1 {
		t.Fatalf("unexpected shadow ROI summary: %+v", shadowROI.Summary)
	}

	// 5. Cross-tenant isolation: Org B gets 404 for Org A repo_id and sees zeros for org-wide shadow-roi.
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/shadow-roi?days=7&repo_id=%s", repoA), humanKeyB, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant shadow-roi repo filter, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodGet, "/api/v1/analytics/shadow-roi?days=7", humanKeyB, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET shadow-roi expected 200, got %d", res.StatusCode)
	}
	var shadowROIB struct {
		Summary struct {
			ShadowRunsTotal          int64 `json:"shadow_runs_total"`
			WouldAutoQuarantineCount int64 `json:"would_auto_quarantine_count"`
		} `json:"summary"`
	}
	decodeJSON(t, res, &shadowROIB)
	if shadowROIB.Summary.ShadowRunsTotal != 0 || shadowROIB.Summary.WouldAutoQuarantineCount != 0 {
		t.Fatalf("TENANT LEAK: Org B saw Org A shadow ROI: %+v", shadowROIB.Summary)
	}
}

func TestSlice6B_Layer3HumanFeedback_ApprovalRejectionCooldownAndDrift(t *testing.T) {
	prStub := &stubPRFilesMap{}
	judge := &spyRelevanceJudge{
		model: "gemini-flash-lite-latest",
		verdict: relevance.RelevanceVerdict{
			Verdict:    relevance.VerdictUnrelated,
			Confidence: 0.91,
			Summary:    "Unrelated docs PRs",
			Usage: telemetry.LLMUsage{
				Provider:      "gemini",
				Model:         "gemini-flash-lite-latest",
				PromptVersion: "rel-v1",
				InputTokens:   180,
				OutputTokens:  15,
				TotalTokens:   195,
				HTTPStatus:    200,
			},
		},
	}

	driftEmbed := &stubEmbedder{
		model: "stub-embed-v1",
		fn: func(text string) ([]float32, error) {
			if strings.Contains(text, "NullPointer") {
				return unitVector(1, -1, 0), nil
			}
			return unitVector(0, -1, 0), nil
		},
	}
	driftJudge := &stubDriftJudge{
		model: "gemini-flash-lite-latest",
		fn: func(_ int32, _ drift.DriftInput) (drift.JudgeVerdict, error) {
			return drift.JudgeVerdict{
				Verdict:     drift.VerdictNewFailureSignature,
				Confidence:  0.94,
				DiffSummary: "Distinct NullPointer crash signature",
				Model:       "gemini-flash-lite-latest",
				Usage: telemetry.LLMUsage{
					Provider:      "gemini",
					Model:         "gemini-flash-lite-latest",
					PromptVersion: "drift-v1",
					InputTokens:   200,
					OutputTokens:  25,
					TotalTokens:   225,
					HTTPStatus:    200,
				},
			}, nil
		},
	}

	srv, _, cleanup := newAutonomyTestServer(t, prStub, judge, driftEmbed, driftJudge)
	defer cleanup()

	org := seedOrg(t, "feedback-l3")
	repo := seedRepo(t, org.ID, "acme/feedback-repo")
	_, humanKey := seedAPIKey(t, org.ID, nil, "human", "user", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:approve", "runs:ingest"})
	_, agentKey := seedAPIKey(t, org.ID, nil, "agent", "agent", []string{"repos:read", "quarantine:read", "quarantine:propose"})

	// Keep default supervised_hitl (propose only) with 24h cooldown.
	for _, pr := range []int32{301, 302} {
		prStub.Set(pr, []github.PullRequestFile{{Filename: fmt.Sprintf("docs/f-%d.md", pr), Status: "modified"}})
		r := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
			"repo_id":    repo,
			"run_type":   "ci",
			"branch":     fmt.Sprintf("pr-%d", pr),
			"commit_sha": fmt.Sprintf("sha-%d", pr),
			"pr_number":  pr,
			"observations": []map[string]any{
				{
					"suite":         "playwright",
					"file_path":     "tests/reject-me.spec.ts",
					"test_title":    "real regression",
					"variant":       "chromium",
					"raw_outcome":   "failed",
					"error_type":    "AssertionError",
					"error_message": "expected 200 got 500",
					"stack_trace":   "at tests/reject-me.spec.ts:18:9",
				},
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("ingest PR %d expected 201, got %d", pr, r.StatusCode)
		}
		r.Body.Close()
	}
	waitForProposalJobsCompleted(t, org.ID, 1, 10*time.Second)

	// Fetch PENDING approval and reject it as a human.
	res := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/approvals?repo_id=%s&decision=PENDING", repo), humanKey, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET approvals expected 200, got %d", res.StatusCode)
	}
	var approvals struct {
		Items []struct {
			ID                 uuid.UUID `json:"id"`
			QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
			TestSpecID         uuid.UUID `json:"test_spec_id"`
		} `json:"items"`
	}
	decodeJSON(t, res, &approvals)
	if len(approvals.Items) != 1 {
		t.Fatalf("expected 1 pending approval, got %d", len(approvals.Items))
	}
	ap := approvals.Items[0]

	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", ap.QuarantineRecordID, ap.ID), humanKey, map[string]any{
		"decision": "reject",
		"notes":    "real backend 500 regression",
		"surface":  "web",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST reject approval expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Verify cooldown_until is set on test_specs and blocks immediate agent re-proposal (409).
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/specs/%s", ap.TestSpecID), humanKey, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET spec expected 200, got %d", res.StatusCode)
	}
	var specDetail struct {
		Spec struct {
			ReproposeCooldownUntil  *time.Time `json:"repropose_cooldown_until"`
			LastHumanOverrideReason string     `json:"last_human_override_reason"`
		} `json:"spec"`
	}
	decodeJSON(t, res, &specDetail)
	if specDetail.Spec.ReproposeCooldownUntil == nil || !strings.Contains(specDetail.Spec.LastHumanOverrideReason, "backend 500") {
		t.Fatalf("expected cooldown_until and last_human_override_reason after reject, got %+v", specDetail.Spec)
	}

	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", agentKey, map[string]any{
		"action":         "propose",
		"test_spec_id":   ap.TestSpecID,
		"reason_summary": "Agent retrying rejected proposal during cooldown",
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict during rejection cooldown, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Verify Layer 3 human_agreement_summary recorded disagreed feedback for pr_relevance_judge.
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/ai-telemetry?days=7&repo_id=%s", repo), humanKey, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET ai-telemetry expected 200, got %d", res.StatusCode)
	}
	var aiTel struct {
		HumanAgreementSummary []struct {
			LLMOperation   string `json:"llm_operation"`
			TotalFeedback  int64  `json:"total_feedback"`
			AgreedCount    int64  `json:"agreed_count"`
			DisagreedCount int64  `json:"disagreed_count"`
		} `json:"human_agreement_summary"`
	}
	decodeJSON(t, res, &aiTel)
	if len(aiTel.HumanAgreementSummary) == 0 || aiTel.HumanAgreementSummary[0].LLMOperation != "pr_relevance_judge" || aiTel.HumanAgreementSummary[0].DisagreedCount != 1 {
		t.Fatalf("expected Layer 3 disagreed feedback for pr_relevance_judge, got %+v", aiTel.HumanAgreementSummary)
	}

	// Also verify Stage 2 drift_judge human agreement: quarantine a spec, trigger drift (NEW_FAILURE_SIGNATURE),
	// resolve via escalate_regression -> agreed_with_llm = true recorded in llm_human_feedback!
	qRes := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", humanKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repo,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "known timeout flake",
		"identity": map[string]any{
			"suite":      "playwright",
			"file_path":  "tests/drift-fb.spec.ts",
			"test_title": "drift feedback test",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "Timeout 30000ms exceeded",
		},
	})
	if qRes.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine for drift feedback expected 201, got %d: %s", qRes.StatusCode, readBody(t, qRes))
	}
	var qDet struct {
		ID uuid.UUID `json:"id"`
	}
	decodeJSON(t, qRes, &qDet)

	// Ingest a distinct failure to trigger Stage 2 DriftClassifyWorker.
	drIngest := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
		"repo_id":    repo,
		"run_type":   "ci",
		"branch":     "pr-399",
		"commit_sha": "sha-399",
		"pr_number":  399,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/drift-fb.spec.ts",
				"test_title":    "drift feedback test",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "NullPointerError",
				"error_message": "NullPointer reading checkout.total",
				"stack_trace":   "at tests/drift-fb.spec.ts:99:3",
			},
		},
	})
	if drIngest.StatusCode != http.StatusCreated {
		t.Fatalf("ingest drift failure expected 201, got %d", drIngest.StatusCode)
	}
	drIngest.Body.Close()

	// Wait deterministically for drift.classify job completion (Finding #12).
	waitForRiverJobsCompleted(t, "drift.classify", org.ID, 1, 10*time.Second)

	incRes := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/drift", qDet.ID), humanKey, nil)
	if incRes.StatusCode != http.StatusOK {
		t.Fatalf("GET drift incidents expected 200, got %d", incRes.StatusCode)
	}
	var incList struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}
	decodeJSON(t, incRes, &incList)
	if len(incList.Items) == 0 {
		t.Fatalf("expected at least 1 drift incident after Stage 2 classification")
	}

	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/drift/%s/resolve", qDet.ID, incList.Items[0].ID), humanKey, map[string]any{
		"action": "escalate_regression",
		"notes":  "confirmed real NullPointer regression",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("resolve drift expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Verify both pr_relevance_judge (disagreed=1) and drift_judge (agreed=1) appear in human_agreement_summary.
	res = doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/ai-telemetry?days=7&repo_id=%s", repo), humanKey, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET ai-telemetry after drift resolve expected 200, got %d", res.StatusCode)
	}
	decodeJSON(t, res, &aiTel)
	sawDriftAgreed := false
	for _, row := range aiTel.HumanAgreementSummary {
		if row.LLMOperation == "drift_judge" && row.AgreedCount == 1 {
			sawDriftAgreed = true
		}
	}
	if !sawDriftAgreed {
		t.Fatalf("expected Layer 3 agreed feedback for drift_judge, got %+v", aiTel.HumanAgreementSummary)
	}

	// Verify llm_human_feedback RLS isolation directly via raw query under WithTenantTx.
	orgOther := seedOrg(t, "feedback-other")
	ctxOther := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgOther.ID,
		ActorID:   "other-user",
		ActorType: tenant.ActorTypeUser,
	})
	var leaked int
	if err := tenant.WithTenantTx(ctxOther, sharedEnv.appPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxOther, `SELECT COUNT(*) FROM llm_human_feedback`).Scan(&leaked)
	}); err != nil {
		t.Fatalf("query llm_human_feedback as other org: %v", err)
	}
	if leaked != 0 {
		t.Fatalf("TENANT LEAK: other org saw %d llm_human_feedback rows", leaked)
	}

	// Suppress unused json import if needed.
	var _ json.RawMessage
}

func TestSlice6B_ReviewFixes_ShadowNativeExit_SkipDrift_PolicyPause_Reconcile_AndExactFeedback(t *testing.T) {
	prStub := &stubPRFilesMap{}
	judge := &spyRelevanceJudge{
		model: "gemini-flash-lite-latest",
		verdict: relevance.RelevanceVerdict{
			Verdict:    relevance.VerdictUnrelated,
			Confidence: 0.94,
			Summary:    "Unrelated docs edit",
			Usage: telemetry.LLMUsage{
				Provider:      "gemini",
				Model:         "gemini-flash-lite-latest",
				PromptVersion: "rel-v1",
				InputTokens:   150,
				OutputTokens:  12,
				TotalTokens:   162,
				HTTPStatus:    200,
			},
		},
	}

	srv, _, cleanup := newAutonomyTestServer(t, prStub, judge, nil, nil)
	defer cleanup()

	org := seedOrg(t, "review-fixes-6b")
	repo := seedRepo(t, org.ID, "acme/review-fixes")
	_, humanKey := seedAPIKey(t, org.ID, nil, "human", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})

	// -------------------------------------------------------------------------
	// 1. Major #8: PUT /orgs/current/policy and PUT /repos/{id}/policy omitting
	//    autonomy_paused MUST preserve stored autonomy_paused=true.
	// -------------------------------------------------------------------------
	res := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/orgs/current/autonomy/pause", humanKey, map[string]any{
		"paused": true,
		"reason": "incident freeze",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pause org expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPut, "/api/v1/orgs/current/policy", humanKey, map[string]any{
		"recovery_pass_threshold": 5,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT org policy omitting autonomy_paused expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var orgPolResp struct {
		ResolvedPolicy struct {
			Effective struct {
				AutonomyPaused bool `json:"autonomy_paused"`
			} `json:"effective"`
		} `json:"resolved_policy"`
	}
	decodeJSON(t, res, &orgPolResp)
	if !orgPolResp.ResolvedPolicy.Effective.AutonomyPaused {
		t.Fatalf("Major #8 regression: PUT /orgs/current/policy omitting autonomy_paused cleared org pause")
	}

	// Unpause org so we can verify repo-level pause preservation independently.
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/orgs/current/autonomy/pause", humanKey, map[string]any{"paused": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unpause org expected 200, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repo), humanKey, map[string]any{
		"paused": true,
		"reason": "repo freeze",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pause repo expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repo), humanKey, map[string]any{
		"shadow_mode":     true,
		"drift_blocks_ci": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT repo policy omitting autonomy_paused expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var repoPolResp struct {
		Effective struct {
			AutonomyPaused bool `json:"autonomy_paused"`
			ShadowMode     bool `json:"shadow_mode"`
			DriftBlocksCI  bool `json:"drift_blocks_ci"`
		} `json:"effective"`
	}
	decodeJSON(t, res, &repoPolResp)
	if !repoPolResp.Effective.AutonomyPaused || !repoPolResp.Effective.ShadowMode || !repoPolResp.Effective.DriftBlocksCI {
		t.Fatalf("Major #8 regression: PUT /repos/{id}/policy omitting autonomy_paused cleared repo pause: %+v", repoPolResp.Effective)
	}

	// -------------------------------------------------------------------------
	// 2. Seed one soft_fail quarantine and one skip quarantine for Shadow Mode checks.
	// -------------------------------------------------------------------------
	for _, spec := range []struct {
		file, title, mode string
	}{
		{"tests/rv-soft.spec.ts", "rv soft flake", "soft_fail"},
		{"tests/rv-skip.spec.ts", "rv skip flake", "skip"},
	} {
		qr := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", humanKey, map[string]any{
			"action":           "quarantine",
			"repo_id":          repo,
			"enforcement_mode": spec.mode,
			"reason_summary":   "known flake",
			"identity": map[string]any{
				"suite":      "playwright",
				"file_path":  spec.file,
				"test_title": spec.title,
				"variant":    "chromium",
			},
			"failure": map[string]any{
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
		})
		if qr.StatusCode != http.StatusCreated {
			t.Fatalf("seed quarantine %s expected 201, got %d: %s", spec.file, qr.StatusCode, readBody(t, qr))
		}
		qr.Body.Close()
	}

	// -------------------------------------------------------------------------
	// 3. Major #11: Shadow Mode run with passing observations + native_exit_code=1
	//    MUST return ci_verdict="fail" and shadow_verdict="pass" (and NOT inflate
	//    shadow_runs_would_unblock since zero quarantined specs were masked/skipped).
	// -------------------------------------------------------------------------
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
		"repo_id":          repo,
		"run_type":         "ci",
		"branch":           "pr-601",
		"commit_sha":       "sha-601",
		"pr_number":        601,
		"native_exit_code": 1,
		"observations": []map[string]any{
			{
				"suite":       "playwright",
				"file_path":   "tests/healthy-pass.spec.ts",
				"test_title":  "passes fine",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow native_exit_code ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var nativeExitResp struct {
		CIVerdict     string  `json:"ci_verdict"`
		ShadowMode    bool    `json:"shadow_mode"`
		ShadowVerdict *string `json:"shadow_verdict"`
	}
	decodeJSON(t, res, &nativeExitResp)
	if !nativeExitResp.ShadowMode || nativeExitResp.CIVerdict != "fail" || nativeExitResp.ShadowVerdict == nil || *nativeExitResp.ShadowVerdict != "pass" {
		t.Fatalf("Major #11 regression: expected shadow_mode=true ci_verdict=fail shadow_verdict=pass, got %+v", nativeExitResp)
	}

	// -------------------------------------------------------------------------
	// 4. Minor #10: skip-mode quarantined spec failing with UNKNOWN signature under
	//    drift_blocks_ci=true in Shadow Mode MUST produce shadow_verdict="pass"
	//    (excluded from counterfactual blocking since manifest would skip it).
	// -------------------------------------------------------------------------
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
		"repo_id":          repo,
		"run_type":         "ci",
		"branch":           "pr-602",
		"commit_sha":       "sha-602",
		"pr_number":        602,
		"native_exit_code": 1,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/rv-skip.spec.ts",
				"test_title":    "rv skip flake",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "BrandNewSkipError",
				"error_message": "unknown signature on skip-mode spec",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow skip-mode drift ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	var skipDriftResp struct {
		CIVerdict     string  `json:"ci_verdict"`
		ShadowMode    bool    `json:"shadow_mode"`
		ShadowVerdict *string `json:"shadow_verdict"`
	}
	decodeJSON(t, res, &skipDriftResp)
	if !skipDriftResp.ShadowMode || skipDriftResp.CIVerdict != "fail" || skipDriftResp.ShadowVerdict == nil || *skipDriftResp.ShadowVerdict != "pass" {
		t.Fatalf("Minor #10 regression: skip-mode unknown signature in shadow mode should have shadow_verdict=pass, got %+v", skipDriftResp)
	}

	// -------------------------------------------------------------------------
	// 5. Arch Minor #2 + Minor #1/#2: soft_fail known failure + soft_fail unknown
	//    signature in Shadow Mode; verify live Shadow ROI AND full parity after
	//    deleting analytics_daily_repo_metrics and running reconcile_analytics_daily_repo_metrics().
	// -------------------------------------------------------------------------
	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
		"repo_id":          repo,
		"run_type":         "ci",
		"branch":           "pr-603",
		"commit_sha":       "sha-603",
		"pr_number":        603,
		"native_exit_code": 1,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/rv-soft.spec.ts",
				"test_title":    "rv soft flake",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
			{
				"suite":         "playwright",
				"file_path":     "tests/rv-skip.spec.ts",
				"test_title":    "rv skip flake",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow soft+skip known ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	res = doAuthedJSON(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanKey, map[string]any{
		"repo_id":          repo,
		"run_type":         "ci",
		"branch":           "pr-604",
		"commit_sha":       "sha-604",
		"pr_number":        604,
		"native_exit_code": 1,
		"observations": []map[string]any{
			{
				"suite":         "playwright",
				"file_path":     "tests/rv-soft.spec.ts",
				"test_title":    "rv soft flake",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "SoftFailUnknownError",
				"error_message": "unevaluated stage 2 drift in shadow mode",
			},
		},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("shadow soft_fail unknown ingest expected 201, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	type shadowROIPayload struct {
		Summary struct {
			ShadowRunsTotal             int64  `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock      int64  `json:"shadow_runs_would_unblock"`
			ShadowMaskedKnownFailures   int64  `json:"shadow_masked_known_failures"`
			ShadowSkippedWouldCount     int64  `json:"shadow_skipped_would_count"`
			ShadowTotalNoiseSaved       int64  `json:"shadow_total_noise_saved"`
			ShadowDriftUnevaluatedCount int64  `json:"shadow_drift_unevaluated_count"`
			Stage2DriftEvaluated        bool   `json:"stage2_drift_evaluated"`
			Stage2DriftNote             string `json:"stage2_drift_note"`
		} `json:"summary"`
	}

	assertShadowROI := func(phase string) {
		t.Helper()
		r := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/analytics/shadow-roi?days=7&repo_id=%s", repo), humanKey, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s GET shadow-roi expected 200, got %d: %s", phase, r.StatusCode, readBody(t, r))
		}
		var p shadowROIPayload
		decodeJSON(t, r, &p)
		// 4 shadow runs total:
		//  - pr-601: native_exit=1, passing obs, 0 quarantined -> NOT would_unblock
		//  - pr-602: skip-mode unknown sig -> shadow_verdict=pass, shadow_would_skip=1 -> would_unblock (+1)
		//  - pr-603: soft_fail known (+1 masked) + skip-mode known (+1 skip) -> would_unblock (+1)
		//  - pr-604: soft_fail unknown sig -> drift_blocks_ci=true -> shadow_verdict=fail, shadow_drift_unevaluated=1
		if p.Summary.ShadowRunsTotal != 4 ||
			p.Summary.ShadowRunsWouldUnblock != 2 ||
			p.Summary.ShadowMaskedKnownFailures != 1 ||
			p.Summary.ShadowSkippedWouldCount != 2 ||
			p.Summary.ShadowTotalNoiseSaved != 3 ||
			p.Summary.ShadowDriftUnevaluatedCount != 1 ||
			p.Summary.Stage2DriftEvaluated ||
			strings.TrimSpace(p.Summary.Stage2DriftNote) == "" {
			t.Fatalf("%s unexpected shadow ROI summary: %+v", phase, p.Summary)
		}
	}

	assertShadowROI("live")

	// Wipe analytics_daily_repo_metrics for this repo and reconstruct via reconcile_analytics_daily_repo_metrics().
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `DELETE FROM analytics_daily_repo_metrics WHERE org_id = $1 AND repo_id = $2`, org.ID, repo); err != nil {
		t.Fatalf("delete analytics_daily_repo_metrics: %v", err)
	}
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `SELECT reconcile_analytics_daily_repo_metrics(NULL, NULL)`); err != nil {
		t.Fatalf("reconcile_analytics_daily_repo_metrics: %v", err)
	}
	assertShadowROI("post-reconcile")

	// -------------------------------------------------------------------------
	// 6. Minor #5: Manual proposal (no llm_usage_event_id) MUST NOT misattribute
	//    human feedback to an unrelated prior llm_usage_events row on the same spec.
	// -------------------------------------------------------------------------
	// Disable shadow_mode & unpause repo, then create a manual proposal.
	res = doAuthedJSON(t, srv, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repo), humanKey, map[string]any{
		"shadow_mode":     false,
		"autonomy_paused": false,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("disable shadow_mode expected 200, got %d: %s", res.StatusCode, readBody(t, res))
	}
	res.Body.Close()

	// Create a manual proposal (llm_usage_event_id = NULL).
	propRes := doAuthedJSON(t, srv, http.MethodPost, "/api/v1/quarantines", humanKey, map[string]any{
		"action":         "propose",
		"repo_id":        repo,
		"reason_summary": "Manual human proposal (not LLM-generated)",
		"identity": map[string]any{
			"suite":      "playwright",
			"file_path":  "tests/manual-prop.spec.ts",
			"test_title": "manual proposal test",
			"variant":    "chromium",
		},
	})
	if propRes.StatusCode != http.StatusCreated {
		t.Fatalf("manual propose expected 201, got %d: %s", propRes.StatusCode, readBody(t, propRes))
	}
	var manualProp struct {
		ID         uuid.UUID `json:"id"`
		TestSpecID uuid.UUID `json:"test_spec_id"`
	}
	decodeJSON(t, propRes, &manualProp)

	// Insert an unrelated pr_relevance_judge llm_usage_events row on the same test_spec_id
	// (simulating an earlier evaluation that did NOT produce this manual proposal).
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `
		INSERT INTO llm_usage_events (
			org_id, repo_id, test_spec_id, operation, provider, model, prompt_version,
			input_tokens, output_tokens, total_tokens, estimated_cost_usd_micros, latency_ms, http_status, outcome_verdict
		) VALUES ($1, $2, $3, 'pr_relevance_judge', 'gemini', 'gemini-flash-lite-latest', 'rel-v1',
			100, 10, 110, 100, 50, 200, 'LIKELY_RELATED')
	`, org.ID, repo, manualProp.TestSpecID); err != nil {
		t.Fatalf("insert unrelated llm_usage_event: %v", err)
	}

	// Fetch and reject the manual proposal.
	apRes := doAuthedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/approvals?repo_id=%s&decision=PENDING", repo), humanKey, nil)
	if apRes.StatusCode != http.StatusOK {
		t.Fatalf("GET approvals expected 200, got %d", apRes.StatusCode)
	}
	var apList struct {
		Items []struct {
			ID                 uuid.UUID `json:"id"`
			QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
		} `json:"items"`
	}
	decodeJSON(t, apRes, &apList)
	var manualApprovalID uuid.UUID
	for _, it := range apList.Items {
		if it.QuarantineRecordID == manualProp.ID {
			manualApprovalID = it.ID
			break
		}
	}
	if manualApprovalID == uuid.Nil {
		t.Fatalf("expected pending approval for manual proposal %s", manualProp.ID)
	}

	rejRes := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", manualProp.ID, manualApprovalID), humanKey, map[string]any{
		"decision": "reject",
		"notes":    "manual proposal rejected",
		"surface":  "api",
	})
	if rejRes.StatusCode != http.StatusOK {
		t.Fatalf("reject manual proposal expected 200, got %d: %s", rejRes.StatusCode, readBody(t, rejRes))
	}
	rejRes.Body.Close()

	var misattributedCount int
	if err := sharedEnv.adminPool.QueryRow(context.Background(), `SELECT COUNT(*) FROM llm_human_feedback WHERE org_id = $1`, org.ID).Scan(&misattributedCount); err != nil {
		t.Fatalf("query llm_human_feedback: %v", err)
	}
	if misattributedCount != 0 {
		t.Fatalf("Minor #5 regression: manual proposal misattributed %d human feedback row(s) to unrelated llm_usage_event", misattributedCount)
	}
}

func TestSlice7B_YAMLSyncPreservesRepoPause_AndPolicyRevisionConcurrency(t *testing.T) {
	srv, _, cleanup := newAutonomyTestServer(t, nil, nil, nil, nil)
	defer cleanup()

	org := seedOrg(t, "yaml-pause-rev")
	repo := seedRepo(t, org.ID, "acme/yaml-pause-repo")
	_, humanKey := seedAPIKey(t, org.ID, nil, "human", "user", []string{"org:read", "repos:read", "repos:write", "quarantine:read", "quarantine:approve"})

	// 1. Pause repository autonomy via kill-switch.
	pauseRes := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/autonomy/pause", repo), humanKey, map[string]any{
		"paused": true,
		"reason": "incident freeze",
	})
	if pauseRes.StatusCode != http.StatusOK {
		t.Fatalf("pause repo expected 200, got %d: %s", pauseRes.StatusCode, readBody(t, pauseRes))
	}
	var pausedSnap struct {
		Effective struct {
			AutonomyPaused bool `json:"autonomy_paused"`
		} `json:"effective"`
		PolicyRevision string `json:"policy_revision"`
	}
	decodeJSON(t, pauseRes, &pausedSnap)
	if !pausedSnap.Effective.AutonomyPaused {
		t.Fatalf("expected autonomy_paused=true after pause")
	}
	if !strings.HasPrefix(pausedSnap.PolicyRevision, "polv1:") {
		t.Fatalf("expected policy_revision on pause response, got %q", pausedSnap.PolicyRevision)
	}

	// 2. Sync quarantine.yaml omitting autonomy_paused -> MUST preserve autonomy_paused=true!
	syncRes := doAuthedJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/policy/sync-yaml", repo), humanKey, map[string]any{
		"yaml":       "burn_in_runs: 5\nsla_days: 10\n",
		"commit_sha": "abc1234",
	})
	if syncRes.StatusCode != http.StatusOK {
		t.Fatalf("sync-yaml expected 200, got %d: %s", syncRes.StatusCode, readBody(t, syncRes))
	}
	var syncedSnap struct {
		Effective struct {
			AutonomyPaused bool `json:"autonomy_paused"`
			BurnInRuns     int  `json:"burn_in_runs"`
		} `json:"effective"`
		PolicyRevision string `json:"policy_revision"`
	}
	decodeJSON(t, syncRes, &syncedSnap)
	if !syncedSnap.Effective.AutonomyPaused {
		t.Fatalf("expected sync-yaml without autonomy_paused to preserve stored autonomy_paused=true")
	}
	if syncedSnap.Effective.BurnInRuns != 5 {
		t.Fatalf("expected burn_in_runs=5 from synced YAML, got %d", syncedSnap.Effective.BurnInRuns)
	}
	if syncedSnap.PolicyRevision == "" || syncedSnap.PolicyRevision == pausedSnap.PolicyRevision {
		t.Fatalf("expected policy_revision to advance after sync-yaml (old=%q, new=%q)", pausedSnap.PolicyRevision, syncedSnap.PolicyRevision)
	}

	// 3. Verify GET /orgs/current and GET /repos return policy_revision and enforce stale If-Match 409.
	orgRes := doAuthedJSON(t, srv, http.MethodGet, "/api/v1/orgs/current", humanKey, nil)
	if orgRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /orgs/current expected 200, got %d", orgRes.StatusCode)
	}
	var orgDTO struct {
		PolicyRevision string `json:"policy_revision"`
	}
	decodeJSON(t, orgRes, &orgDTO)
	if !strings.HasPrefix(orgDTO.PolicyRevision, "polv1:") {
		t.Fatalf("expected org policy_revision, got %q", orgDTO.PolicyRevision)
	}

	staleReqBody, _ := json.Marshal(map[string]any{"burn_in_runs": 7})
	staleReq, _ := http.NewRequest(http.MethodPut, srv.URL+fmt.Sprintf("/api/v1/repos/%s/policy", repo), bytes.NewReader(staleReqBody))
	staleReq.Header.Set("Authorization", "Bearer "+humanKey)
	staleReq.Header.Set("Content-Type", "application/json")
	staleReq.Header.Set("If-Match", pausedSnap.PolicyRevision)
	staleResp, err := http.DefaultClient.Do(staleReq)
	if err != nil {
		t.Fatalf("stale If-Match PUT failed: %v", err)
	}
	defer staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 policy_revision_conflict for stale If-Match, got %d", staleResp.StatusCode)
	}
}
