package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type recordedDispatch struct {
	Path   string
	Ref    string
	Inputs map[string]string
}

type stubGitHubServer struct {
	server *httptest.Server

	mu             sync.Mutex
	dispatches     []recordedDispatch
	failFirstCount int32
	attempts       atomic.Int32
}

func newStubGitHubServer(t *testing.T, failFirst int32) *stubGitHubServer {
	t.Helper()
	stub := &stubGitHubServer{failFirstCount: failFirst}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := stub.attempts.Add(1)
		if n <= stub.failFirstCount {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"transient github 500"}`))
			return
		}
		var payload struct {
			Ref    string            `json:"ref"`
			Inputs map[string]string `json:"inputs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		stub.mu.Lock()
		stub.dispatches = append(stub.dispatches, recordedDispatch{
			Path:   r.URL.Path,
			Ref:    payload.Ref,
			Inputs: payload.Inputs,
		})
		stub.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubGitHubServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.dispatches)
}

func (s *stubGitHubServer) list() []recordedDispatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedDispatch, len(s.dispatches))
	copy(out, s.dispatches)
	return out
}

// riverTestHarness boots an isolated HTTP server + real River client backed by the
// shared testcontainers Postgres app_user pool (non-superuser, FORCE RLS).
type riverTestHarness struct {
	riverClient *river.Client[pgx.Tx]
	server      *httptest.Server
	ghStub      *stubGitHubServer
}

func newRiverTestHarness(t *testing.T, startWorkers bool, ghFailFirst int32) *riverTestHarness {
	t.Helper()
	// Isolate River queue state between tests sharing the same testcontainer Postgres instance.
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job before test: %v", err)
	}
	ghStub := newStubGitHubServer(t, ghFailFirst)

	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL: ghStub.server.URL,
		Token:   "ghs_test_installation_token",
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:            db.RiverSchema,
		StartWorkers:      startWorkers,
		TestOnly:          true,
		HeartbeatInterval: 24 * time.Hour,
		FastRetryForTest:  true,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(rc)

	if startWorkers {
		ctx := context.Background()
		if err := rc.Start(ctx); err != nil {
			t.Fatalf("start river client: %v", err)
		}
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = rc.StopAndCancel(stopCtx)
		})
	}

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter: rc,
	}))
	t.Cleanup(srv.Close)

	return &riverTestHarness{
		riverClient: rc,
		server:      srv,
		ghStub:      ghStub,
	}
}

func (h *riverTestHarness) doJSON(t *testing.T, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.server.URL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func countRiverJobsForRerun(t *testing.T, rerunJobID uuid.UUID) int {
	t.Helper()
	var count int
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM river.river_job WHERE kind = 'rerun.dispatch' AND args->>'rerun_job_id' = $1`,
		rerunJobID.String(),
	).Scan(&count)
	if err != nil {
		t.Fatalf("count river jobs: %v", err)
	}
	return count
}

func TestRiverRerun_TransactionalOutboxAtomicity(t *testing.T) {
	// Insert-only client (no worker consuming yet) so we can assert exact river_job persistence.
	h := newRiverTestHarness(t, false, 0)

	orgA := seedOrg(t, "river-outbox")
	repoA := seedRepo(t, orgA.ID, "acme/outbox-web")
	_, humanTokenA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	// 1. Rollback proof (Invariant #9): InsertTx inside a rolled-back WithTenantTx MUST persist 0 river_job rows.
	fakeRerunID := uuid.New()
	ctxA := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgA.ID,
		ActorID:   "outbox-rollback-test",
		ActorType: tenant.ActorTypeUser,
	})
	sentinelErr := errors.New("intentional rollback")
	err := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		if _, err := h.riverClient.InsertTx(ctxA, tx, quarantine.DispatchRerunArgs{
			OrgID:      orgA.ID,
			RerunJobID: fakeRerunID,
		}, nil); err != nil {
			return err
		}
		return sentinelErr
	})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr, got %v", err)
	}
	if got := countRiverJobsForRerun(t, fakeRerunID); got != 0 {
		t.Fatalf("INVARIANT #9 VIOLATION: expected 0 river_job rows after tx rollback, got %d", got)
	}

	// 2. Commit proof: Create a quarantine and trigger a DIAGNOSE rerun -> rerun_jobs + river_job committed atomically.
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "Flaky modal animation",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/modal.spec.ts",
			"test_title": "closes modal on escape",
			"variant":    "chromium",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating quarantine, got %d: %s", resp.StatusCode, string(body))
	}
	var rec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &rec)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "DIAGNOSE",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating DIAGNOSE rerun, got %d: %s", resp.StatusCode, string(body))
	}
	var rerun quarantine.RerunJobDTO
	if err := json.Unmarshal(body, &rerun); err != nil {
		t.Fatalf("unmarshal rerun: %v", err)
	}
	if rerun.Status != quarantine.RerunStatusPending || rerun.Mode != quarantine.RerunModeDiagnose {
		t.Fatalf("expected PENDING DIAGNOSE rerun, got %+v", rerun)
	}
	if got := countRiverJobsForRerun(t, rerun.ID); got != 1 {
		t.Fatalf("expected exactly 1 river_job row after commit, got %d", got)
	}

	// 3. Duplicate in-flight HEARTBEAT MUST fail with 409 Conflict and enqueue no second job.
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "HEARTBEAT",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for first HEARTBEAT, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "HEARTBEAT",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate in-flight HEARTBEAT, got %d: %s", resp.StatusCode, string(body))
	}

	// 4. Triggering rerun on a resolved/RETIRED record MUST fail with 409 Conflict.
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "RETIRED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 retiring record, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict triggering rerun on resolved record, got %d: %s", resp.StatusCode, string(body))
	}
}

func TestRiverRerun_GitHubDispatchAndRetryOn5xx(t *testing.T) {
	// Stub GitHub returns 500 on first attempt, 204 on second attempt -> River retries automatically!
	h := newRiverTestHarness(t, true, 1)

	orgA := seedOrg(t, "river-dispatch")
	repoA := seedRepoWithPolicy(t, orgA.ID, "acme/checkout", `{"burn_in_runs": 4}`)
	_, humanTokenA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "Flaky card payment timeout",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "completes payment",
			"variant":            "chromium",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating quarantine, got %d: %s", resp.StatusCode, string(body))
	}
	var rec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &rec)

	// Trigger BURN_IN rerun -> returns immediately (201, PENDING) and transitions QUARANTINED -> CANDIDATE_RECOVERY.
	start := time.Now()
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 triggering BURN_IN, got %d: %s", resp.StatusCode, string(body))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected fast non-blocking API response, took %s", elapsed)
	}
	var rerun quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &rerun)
	if rerun.TargetIterations != 4 {
		t.Fatalf("expected target_iterations=4 from resolved repo policy burn_in_runs, got %d", rerun.TargetIterations)
	}

	// Verify state machine moved record to CANDIDATE_RECOVERY atomically.
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting quarantine, got %d", resp.StatusCode)
	}
	var updatedRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &updatedRec)
	if updatedRec.Status != quarantine.StateCandidateRecovery || updatedRec.SpecCurrentState != quarantine.StateCandidateRecovery {
		t.Fatalf("expected CANDIDATE_RECOVERY after BURN_IN trigger, got record=%s spec=%s", updatedRec.Status, updatedRec.SpecCurrentState)
	}

	// Wait for River worker to fail attempt #1 (GitHub 500) and succeed on retry attempt #2 (GitHub 204).
	waitForCondition(t, 10*time.Second, "GitHub workflow_dispatch retry to succeed", func() bool {
		return h.ghStub.count() == 1
	})

	if attempts := h.ghStub.attempts.Load(); attempts < 2 {
		t.Fatalf("expected at least 2 GitHub attempts (1 failure + 1 retry), got %d", attempts)
	}
	dispatches := h.ghStub.list()
	d := dispatches[0]
	if d.Path != "/repos/acme/checkout/actions/workflows/quarantine-rerun.yml/dispatches" {
		t.Fatalf("unexpected dispatch path: %s", d.Path)
	}
	if d.Ref != "main" {
		t.Fatalf("expected ref=main, got %q", d.Ref)
	}
	if d.Inputs["mode"] != "BURN_IN" || d.Inputs["rerun_job_id"] != rerun.ID.String() || d.Inputs["repeat_count"] != "4" {
		t.Fatalf("unexpected workflow_dispatch inputs: %+v", d.Inputs)
	}
	if d.Inputs["spec_file"] != "tests/checkout.spec.ts" || d.Inputs["variant"] != "chromium" {
		t.Fatalf("expected spec targeting inputs, got %+v", d.Inputs)
	}

	// Verify rerun_jobs row transitioned to DISPATCHED with dispatched_at populated.
	waitForCondition(t, 5*time.Second, "rerun job status to become DISPATCHED", func() bool {
		rResp, rBody := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", rerun.ID), humanTokenA, nil)
		if rResp.StatusCode != http.StatusOK {
			return false
		}
		var latest quarantine.RerunJobDTO
		_ = json.Unmarshal(rBody, &latest)
		return latest.Status == quarantine.RerunStatusDispatched && latest.DispatchedAt != nil && latest.ErrorMessage == ""
	})
}

func TestRiverRerun_BurnInVerificationGateShardsAndOutcomes(t *testing.T) {
	h := newRiverTestHarness(t, false, 0)

	orgA := seedOrg(t, "river-burnin")
	repoManual := seedRepoWithPolicy(t, orgA.ID, "acme/manual-unq", `{"burn_in_runs": 3}`)
	repoAuto := seedRepoWithPolicy(t, orgA.ID, "acme/auto-unq", `{"burn_in_runs": 2, "auto_unquarantine_after_burnin": true}`)

	_, humanTokenA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	identity := map[string]any{
		"suite":              "web-e2e",
		"file_path":          "tests/login.spec.ts",
		"describe_hierarchy": []string{"Auth"},
		"test_title":         "signs in user",
		"variant":            "chromium",
	}
	knownErr := "TimeoutError: waiting for locator('[data-testid=\"login-btn\"]')"

	// 1. Quarantine spec -> move to CANDIDATE_RECOVERY manually -> verify unverified PROPOSED_UNQUARANTINE is REJECTED (409).
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoManual,
		"identity":       identity,
		"reason_summary": "Flaky login button hydration",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": knownErr,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating quarantine, got %d: %s", resp.StatusCode, string(body))
	}
	var rec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &rec)

	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "CANDIDATE_RECOVERY",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 moving to CANDIDATE_RECOVERY, got %d: %s", resp.StatusCode, string(body))
	}

	// Slice 2A core gate: CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE without verified rerun_jobs MUST fail (409).
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "PROPOSED_UNQUARANTINE",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("SLICE 2A GATE VIOLATION: expected 409 Conflict without verified burn-in rerun, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Trigger BURN_IN rerun (target=3) and ingest across 2 parallel matrix shards (2 passes + 1 pass).
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating BURN_IN rerun, got %d: %s", resp.StatusCode, string(body))
	}
	var burnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &burnIn)

	passObs := map[string]any{
		"suite":              "web-e2e",
		"file_path":          "tests/login.spec.ts",
		"describe_hierarchy": []string{"Auth"},
		"test_title":         "signs in user",
		"variant":            "chromium",
		"raw_outcome":        "passed",
		"duration_ms":        350,
	}

	// Shard 1: 2 passes (still < 3 -> RUNNING, still CANDIDATE_RECOVERY).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":       repoManual,
		"run_type":      "burn_in",
		"rerun_job_id":  burnIn.ID,
		"github_run_id": "gh-run-101",
		"observations":  []map[string]any{passObs, passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting burn-in shard 1, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", burnIn.ID), humanTokenA, nil)
	var midRerun quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &midRerun)
	if midRerun.Status != quarantine.RerunStatusRunning || midRerun.PassedIterations != 2 || midRerun.FailedIterations != 0 {
		t.Fatalf("expected RUNNING with 2/3 passes, got %+v", midRerun)
	}
	// Still < burn_in_runs (3), so manual PROPOSED_UNQUARANTINE MUST STILL BE REJECTED!
	resp, _ = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "PROPOSED_UNQUARANTINE",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when only 2/3 burn-in runs passed, got %d", resp.StatusCode)
	}

	// Shard 2: 1 more pass -> 3/3 passed -> rerun_job PASSED + automatic CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":       repoManual,
		"run_type":      "burn_in",
		"rerun_job_id":  burnIn.ID,
		"github_run_id": "gh-run-101",
		"observations":  []map[string]any{passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting burn-in shard 2, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", burnIn.ID), humanTokenA, nil)
	var doneRerun quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &doneRerun)
	if doneRerun.Status != quarantine.RerunStatusPassed || doneRerun.PassedIterations != 3 || doneRerun.CompletedAt == nil {
		t.Fatalf("expected PASSED burn-in with 3/3 passes, got %+v", doneRerun)
	}

	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, nil)
	var proposedRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &proposedRec)
	if proposedRec.Status != quarantine.StateProposedUnquarantine || proposedRec.SpecCurrentState != quarantine.StateProposedUnquarantine {
		t.Fatalf("expected PROPOSED_UNQUARANTINE after 3/3 burn-in passes, got record=%s spec=%s", proposedRec.Status, proposedRec.SpecCurrentState)
	}

	// Human approves PROPOSED_UNQUARANTINE -> HEALTHY.
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "HEALTHY",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving unquarantine, got %d: %s", resp.StatusCode, string(body))
	}

	// 3. Auto-unquarantine policy: burn_in_runs=2 + auto_unquarantine_after_burnin=true -> transitions all the way to HEALTHY!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoAuto,
		"identity":       identity,
		"reason_summary": "Auto-unquarantine test",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating auto-unquarantine record, got %d: %s", resp.StatusCode, string(body))
	}
	var autoRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &autoRec)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", autoRec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating auto BURN_IN, got %d: %s", resp.StatusCode, string(body))
	}
	var autoBurnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &autoBurnIn)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":      repoAuto,
		"run_type":     "burn_in",
		"rerun_job_id": autoBurnIn.ID,
		"observations": []map[string]any{passObs, passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting auto burn-in, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", autoRec.ID), humanTokenA, nil)
	var autoFinal quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &autoFinal)
	if autoFinal.Status != quarantine.StateHealthy || autoFinal.ResolvedAt == nil {
		t.Fatalf("expected auto-unquarantine to resolve record to HEALTHY, got status=%s resolved_at=%v", autoFinal.Status, autoFinal.ResolvedAt)
	}

	// 4. Burn-In failure with KNOWN signature -> CANDIDATE_RECOVERY -> QUARANTINED;
	//    Burn-In failure with NEW signature -> CANDIDATE_RECOVERY -> DRIFT_DETECTED.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoManual,
		"identity":       identity,
		"reason_summary": "Still flaky",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": knownErr,
		},
	})
	var failRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &failRec)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", failRec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var failBurnIn1 quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &failBurnIn1)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":      repoManual,
		"run_type":     "burn_in",
		"rerun_job_id": failBurnIn1.ID,
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/login.spec.ts",
				"describe_hierarchy": []string{"Auth"},
				"test_title":         "signs in user",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"error_type":         "TimeoutError",
				"error_message":      knownErr,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting known-failure burn-in, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", failRec.ID), humanTokenA, nil)
	var afterKnownFail quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &afterKnownFail)
	if afterKnownFail.Status != quarantine.StateQuarantined {
		t.Fatalf("expected KNOWN failure during burn-in to return to QUARANTINED, got %s", afterKnownFail.Status)
	}

	// Second burn-in fails with a DIFFERENT signature -> DRIFT_DETECTED!
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", failRec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var failBurnIn2 quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &failBurnIn2)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":      repoManual,
		"run_type":     "burn_in",
		"rerun_job_id": failBurnIn2.ID,
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/login.spec.ts",
				"describe_hierarchy": []string{"Auth"},
				"test_title":         "signs in user",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"error_type":         "TypeError",
				"error_message":      "TypeError: Cannot read properties of null (reading 'sessionToken')",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting drift-failure burn-in, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", failRec.ID), humanTokenA, nil)
	var afterDriftFail quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &afterDriftFail)
	if afterDriftFail.Status != quarantine.StateDriftDetected {
		t.Fatalf("expected NEW signature failure during burn-in to transition to DRIFT_DETECTED, got %s", afterDriftFail.Status)
	}
}

func TestRiverRerun_HeartbeatSweepAndPassiveRecoveryDetection(t *testing.T) {
	h := newRiverTestHarness(t, true, 0)

	orgA := seedOrg(t, "river-hb-a")
	orgB := seedOrg(t, "river-hb-b")

	repoA := seedRepoWithPolicy(t, orgA.ID, "acme/skip-suite", `{"burn_in_runs": 2, "recovery_pass_threshold": 2}`)
	repoB := seedRepo(t, orgB.ID, "beta/skip-suite")

	_, humanA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, humanB := seedAPIKey(t, orgB.ID, nil, "human-b", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	// Seed a skip-mode quarantined spec in Org A and one in Org B.
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "skip",
		"reason_summary":   "Slow skip-mode flake A",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/slow-a.spec.ts",
			"test_title": "renders heavy chart",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "TimeoutError: chart never loaded",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed orgA skip quarantine: %d %s", resp.StatusCode, string(body))
	}
	var recA quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recA)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanB, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoB,
		"enforcement_mode": "skip",
		"reason_summary":   "Slow skip-mode flake B",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/slow-b.spec.ts",
			"test_title": "exports csv",
			"variant":    "chromium",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed orgB skip quarantine: %d %s", resp.StatusCode, string(body))
	}
	var recB quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recB)

	// Trigger HeartbeatSweepJob via River -> fans out per org inside WithTenantTx + RLS -> dispatches HEARTBEAT for both orgs!
	if _, err := h.riverClient.Insert(context.Background(), quarantine.HeartbeatSweepArgs{ForceAll: true}, nil); err != nil {
		t.Fatalf("insert heartbeat sweep job: %v", err)
	}

	waitForCondition(t, 10*time.Second, "heartbeat sweep to dispatch reruns for Org A and Org B", func() bool {
		rA, bA := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, nil)
		rB, bB := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recB.ID), humanB, nil)
		if rA.StatusCode != http.StatusOK || rB.StatusCode != http.StatusOK {
			return false
		}
		var listA, listB struct {
			Items []quarantine.RerunJobDTO `json:"items"`
		}
		_ = json.Unmarshal(bA, &listA)
		_ = json.Unmarshal(bB, &listB)
		return len(listA.Items) == 1 && listA.Items[0].Status == quarantine.RerunStatusDispatched &&
			len(listB.Items) == 1 && listB.Items[0].Status == quarantine.RerunStatusDispatched
	})

	// Running the sweep again while HEARTBEAT jobs are in-flight MUST NOT create duplicates.
	if _, err := h.riverClient.Insert(context.Background(), quarantine.HeartbeatSweepArgs{ForceAll: true}, nil); err != nil {
		t.Fatalf("insert second heartbeat sweep job: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	_, bA := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, nil)
	var listA struct {
		Items []quarantine.RerunJobDTO `json:"items"`
	}
	_ = json.Unmarshal(bA, &listA)
	if len(listA.Items) != 1 {
		t.Fatalf("expected heartbeat sweep dedup (1 job), got %d", len(listA.Items))
	}
	hbJobA := listA.Items[0]

	// Ingest HEARTBEAT known-signature failure -> updates last_confirmed_at, marks rerun FAILED, keeps QUARANTINED.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanA, map[string]any{
		"repo_id":      repoA,
		"run_type":     "quarantine_rerun",
		"rerun_job_id": hbJobA.ID,
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/slow-a.spec.ts",
				"test_title":    "renders heavy chart",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "TimeoutError: chart never loaded",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting heartbeat known failure, got %d: %s", resp.StatusCode, string(body))
	}
	_, bRecA := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", recA.ID), humanA, nil)
	var afterHB quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bRecA, &afterHB)
	if afterHB.LastConfirmedAt == nil || afterHB.Status != quarantine.StateQuarantined || afterHB.ConsecutivePasses != 0 {
		t.Fatalf("expected last_confirmed_at set and QUARANTINED after heartbeat known failure, got %+v", afterHB)
	}

	// Passive recovery detection: 2 consecutive passing CI runs (recovery_pass_threshold=2) automatically
	// transition QUARANTINED -> CANDIDATE_RECOVERY and enqueue + dispatch a BURN_IN rerun job via River!
	for i := 0; i < 2; i++ {
		resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanA, map[string]any{
			"repo_id":  repoA,
			"run_type": "ci",
			"observations": []map[string]any{
				{
					"suite":       "web-e2e",
					"file_path":   "tests/slow-a.spec.ts",
					"test_title":  "renders heavy chart",
					"variant":     "chromium",
					"raw_outcome": "passed",
				},
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("pass %d ingest failed: %d %s", i+1, resp.StatusCode, string(body))
		}
	}

	_, bRecA = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", recA.ID), humanA, nil)
	var recoveredA quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bRecA, &recoveredA)
	if recoveredA.Status != quarantine.StateCandidateRecovery {
		t.Fatalf("expected automatic QUARANTINED -> CANDIDATE_RECOVERY after 2 consecutive passes, got %s", recoveredA.Status)
	}

	waitForCondition(t, 10*time.Second, "auto-enqueued BURN_IN rerun to be dispatched", func() bool {
		_, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, nil)
		var l struct {
			Items []quarantine.RerunJobDTO `json:"items"`
		}
		_ = json.Unmarshal(b, &l)
		for _, item := range l.Items {
			if item.Mode == quarantine.RerunModeBurnIn && item.Status == quarantine.RerunStatusDispatched {
				return true
			}
		}
		return false
	})
}

func TestRiverRerun_CrossTenantRLSIsolation(t *testing.T) {
	h := newRiverTestHarness(t, true, 0)

	orgA := seedOrg(t, "river-rls-a")
	orgB := seedOrg(t, "river-rls-b")

	repoA := seedRepo(t, orgA.ID, "acme/rls-primary")
	repoASibling := seedRepo(t, orgA.ID, "acme/rls-sibling")
	repoB := seedRepo(t, orgB.ID, "beta/rls-primary")

	_, humanA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, repoScopedA := seedAPIKey(t, orgA.ID, &repoASibling, "scoped-sibling", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, humanB := seedAPIKey(t, orgB.ID, nil, "human-b", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	// Seed quarantine + rerun in Org A.
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "Tenant A secret flake",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/secret.spec.ts",
			"test_title": "shows org A billing",
			"variant":    "chromium",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed orgA quarantine: %d %s", resp.StatusCode, string(body))
	}
	var recA quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recA)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed orgA rerun: %d %s", resp.StatusCode, string(body))
	}
	var rerunA quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &rerunA)

	waitForCondition(t, 5*time.Second, "Org A rerun dispatched", func() bool {
		return h.ghStub.count() == 1
	})

	// 1. Org B CANNOT trigger, list, or read Org A's rerun jobs.
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanB, map[string]any{
		"mode": "DIAGNOSE",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("CROSS-TENANT LEAK: expected 404 for Org B POST reruns on Org A record, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("CROSS-TENANT LEAK: expected 404 for Org B GET record reruns on Org A record, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", rerunA.ID), humanB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("CROSS-TENANT LEAK: expected 404 for Org B GET rerun by ID, got %d", resp.StatusCode)
	}

	// 2. Org B CANNOT poison Org A's burn-in counts by passing Org A's rerun_job_id in Org B's /ingest/runs!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanB, map[string]any{
		"repo_id":      repoB,
		"run_type":     "burn_in",
		"rerun_job_id": rerunA.ID,
		"observations": []map[string]any{
			{
				"suite":       "web-e2e",
				"file_path":   "tests/secret.spec.ts",
				"test_title":  "shows org A billing",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("CROSS-TENANT VIOLATION: expected 404/400 rejecting cross-tenant rerun_job_id, got %d: %s", resp.StatusCode, string(body))
	}
	_, bAfter := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", rerunA.ID), humanA, nil)
	var checkA quarantine.RerunJobDTO
	_ = json.Unmarshal(bAfter, &checkA)
	if checkA.PassedIterations != 0 {
		t.Fatalf("CROSS-TENANT POISONING: Org A rerun passed_iterations changed to %d", checkA.PassedIterations)
	}

	// 3. Repo-scoped key for repoASibling CANNOT trigger or read reruns belonging to repoA.
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), repoScopedA, map[string]any{
		"mode": "DIAGNOSE",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 repo_scope_mismatch for sibling repo key POST reruns, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", rerunA.ID), repoScopedA, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 repo_scope_mismatch for sibling repo key GET rerun, got %d", resp.StatusCode)
	}

	// 4. River worker RLS defense-in-depth: a DispatchRerunArgs with OrgB's OrgID pointing at OrgA's RerunJobID
	// MUST fail closed under WithTenantTx and dispatch ZERO additional GitHub workflows!
	dispatchesBefore := h.ghStub.count()
	if _, err := h.riverClient.Insert(context.Background(), quarantine.DispatchRerunArgs{
		OrgID:      orgB.ID,
		RerunJobID: rerunA.ID,
	}, nil); err != nil {
		t.Fatalf("insert mismatched org river job: %v", err)
	}
	time.Sleep(400 * time.Millisecond)
	if got := h.ghStub.count(); got != dispatchesBefore {
		t.Fatalf("RIVER RLS VIOLATION: mismatched OrgID worker dispatched Org A workflow (before=%d after=%d)", dispatchesBefore, got)
	}
}
