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

var nextInstallID atomic.Int64

func allocInstallID() int64 {
	return 100000 + nextInstallID.Add(1)
}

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
	onDispatch     func(r *http.Request) // optional hook for concurrency/race tests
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
		hook := stub.onDispatch
		stub.dispatches = append(stub.dispatches, recordedDispatch{
			Path:   r.URL.Path,
			Ref:    payload.Ref,
			Inputs: payload.Inputs,
		})
		stub.mu.Unlock()
		if hook != nil {
			hook(r)
		}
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
		BaseURL:               ghStub.server.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test_installation_token",
		AllowAnyOrgForTest:    true,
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
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func waitForRiverJobState(t *testing.T, jobID int64, wantState string) {
	t.Helper()
	waitForCondition(t, 10*time.Second, fmt.Sprintf("river job %d to reach state=%s", jobID, wantState), func() bool {
		var state string
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT state::text FROM river.river_job WHERE id = $1`,
			jobID,
		).Scan(&state)
		return err == nil && state == wantState
	})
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

func TestRiverRerun_TransactionalOutboxAtomicityAndFailClosedQueue(t *testing.T) {
	// Insert-only client (no worker consuming yet) so we can assert exact river_job persistence.
	h := newRiverTestHarness(t, false, 0)

	orgA := seedOrg(t, "river-outbox")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/outbox-web", "{}")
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

	// 2b. Fail-closed when JobInserter is absent (NewRouter without River): MUST return 503 and persist 0 rerun_jobs!
	noQueueSrv := httptest.NewServer(httpapi.NewRouter(sharedEnv.appPool))
	defer noQueueSrv.Close()
	reqNoQ, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/v1/quarantines/%s/reruns", noQueueSrv.URL, rec.ID), bytes.NewBufferString(`{"mode":"DIAGNOSE"}`))
	reqNoQ.Header.Set("Content-Type", "application/json")
	reqNoQ.Header.Set("Authorization", "Bearer "+humanTokenA)
	respNoQ, err := noQueueSrv.Client().Do(reqNoQ)
	if err != nil {
		t.Fatalf("request no-queue server: %v", err)
	}
	respNoQ.Body.Close()
	if respNoQ.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 job_queue_unavailable when JobInserter is nil, got %d", respNoQ.StatusCode)
	}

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

func TestRiverRerun_GitHubDispatchRetryAndPreserveIngestionProgress(t *testing.T) {
	// Stub GitHub returns 500 on first attempt, 204 on second attempt -> River retries automatically!
	h := newRiverTestHarness(t, true, 1)

	orgA := seedOrg(t, "river-dispatch")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/checkout", `{"burn_in_runs": 4}`)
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

	// Wait for River worker to fail attempt #1 (GitHub 500) and succeed on retry attempt #2 (GitHub 204).
	waitForCondition(t, 10*time.Second, "GitHub workflow_dispatch retry to succeed", func() bool {
		return h.ghStub.count() == 1
	})

	if attempts := h.ghStub.attempts.Load(); attempts < 2 {
		t.Fatalf("expected at least 2 GitHub attempts (1 failure + 1 retry), got %d", attempts)
	}
	d := h.ghStub.list()[0]
	if d.Path != "/repos/acme/checkout/actions/workflows/quarantine-rerun.yml/dispatches" {
		t.Fatalf("unexpected dispatch path: %s", d.Path)
	}
	if d.Ref != "main" {
		t.Fatalf("expected ref=main, got %q", d.Ref)
	}
	if d.Inputs["mode"] != "BURN_IN" || d.Inputs["rerun_job_id"] != rerun.ID.String() || d.Inputs["repeat_count"] != "4" {
		t.Fatalf("unexpected workflow_dispatch inputs: %+v", d.Inputs)
	}

	waitForCondition(t, 5*time.Second, "rerun job status to become DISPATCHED", func() bool {
		rResp, rBody := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", rerun.ID), humanTokenA, nil)
		if rResp.StatusCode != http.StatusOK {
			return false
		}
		var latest quarantine.RerunJobDTO
		_ = json.Unmarshal(rBody, &latest)
		return latest.Status == quarantine.RerunStatusDispatched && latest.DispatchedAt != nil && latest.ErrorMessage == ""
	})

	// Race test (Finding 1.2): If ingestion completes a PENDING job while GitHub dispatch is in-flight,
	// late dispatch bookkeeping MUST NOT overwrite PASSED back to DISPATCHED!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "Race test spec",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/race.spec.ts",
			"test_title": "completes fast",
			"variant":    "chromium",
		},
	})
	var recRace quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recRace)

	raceDone := make(chan struct{})
	hookEntered := make(chan struct{})
	var releaseOnce sync.Once
	releaseRace := func() {
		releaseOnce.Do(func() {
			h.ghStub.mu.Lock()
			h.ghStub.onDispatch = nil
			h.ghStub.mu.Unlock()
			close(raceDone)
		})
	}
	t.Cleanup(releaseRace)

	var enteredOnce sync.Once
	h.ghStub.mu.Lock()
	h.ghStub.onDispatch = func(_ *http.Request) {
		enteredOnce.Do(func() { close(hookEntered) })
		// Wait until test has ingested the completed heartbeat before returning 204 to worker.
		<-raceDone
	}
	h.ghStub.mu.Unlock()

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recRace.ID), humanTokenA, map[string]any{
		"mode": "HEARTBEAT",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create race heartbeat: %d %s", resp.StatusCode, string(body))
	}
	var raceRerun quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &raceRerun)

	// Wait until DispatchRerunWorker has definitely entered the outbound GitHub HTTP call!
	select {
	case <-hookEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for DispatchRerunWorker to enter GitHub dispatch hook")
	}

	// Ingest passing heartbeat while dispatch HTTP call is still blocked in flight -> commits PASSED.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoA,
		"run_type":            "quarantine_rerun",
		"rerun_job_id":        raceRerun.ID,
		"rerun_execution_key": "race-hb-1",
		"observations": []map[string]any{
			{
				"suite":       "web-e2e",
				"file_path":   "tests/race.spec.ts",
				"test_title":  "completes fast",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest race heartbeat: %d %s", resp.StatusCode, string(body))
	}

	// Unblock GitHub 204 response and wait for River job to complete.
	releaseRace()

	waitForCondition(t, 5*time.Second, "race dispatch river job to complete", func() bool {
		var st string
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT state::text FROM river.river_job WHERE kind = 'rerun.dispatch' AND args->>'rerun_job_id' = $1`,
			raceRerun.ID.String(),
		).Scan(&st)
		return err == nil && st == "completed"
	})

	_, rBody := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", raceRerun.ID), humanTokenA, nil)
	var afterRace quarantine.RerunJobDTO
	_ = json.Unmarshal(rBody, &afterRace)
	if afterRace.Status != quarantine.RerunStatusPassed {
		t.Fatalf("RACE REGRESSION: late dispatch bookkeeping overwrote PASSED status to %s", afterRace.Status)
	}
}

func TestRiverRerun_BurnInGateCyclesIdempotencyFlakyRunErrorsAndWildcard(t *testing.T) {
	h := newRiverTestHarness(t, false, 0)

	orgA := seedOrg(t, "river-burnin")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoManual := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/manual-unq", `{"burn_in_runs": 3}`)
	repoAuto := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/auto-unq", `{"burn_in_runs": 2, "auto_unquarantine_after_burnin": true}`)
	repoWild := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/wild-unq", `{"burn_in_runs": 2}`)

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

	// 1. Quarantine spec -> move to CANDIDATE_RECOVERY -> unverified PROPOSED_UNQUARANTINE MUST fail (409).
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

	resp, _ = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "CANDIDATE_RECOVERY",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 moving to CANDIDATE_RECOVERY, got %d", resp.StatusCode)
	}
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "PROPOSED_UNQUARANTINE",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("SLICE 2A GATE VIOLATION: expected 409 without verified burn-in, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Trigger BURN_IN (target=3).
	// Verify ref override is rejected on BURN_IN (must run on default_branch) while permitted on DIAGNOSE.
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
		"ref":  "feature/untrusted-branch",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting non-default ref on BURN_IN, got %d", resp.StatusCode)
	}
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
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

	// Missing rerun_execution_key -> 400 Bad Request.
	resp, _ = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":      repoManual,
		"run_type":     "burn_in",
		"rerun_job_id": burnIn.ID,
		"observations": []map[string]any{passObs},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when rerun_execution_key is omitted, got %d", resp.StatusCode)
	}

	// Shard 1: 2 passes.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoManual,
		"run_type":            "burn_in",
		"rerun_job_id":        burnIn.ID,
		"rerun_execution_key": "gh-run-101:shard-1",
		"github_run_id":       "gh-run-101",
		"observations":        []map[string]any{passObs, passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for shard 1, got %d: %s", resp.StatusCode, string(body))
	}

	// Re-uploading the exact same shard execution key MUST return 409 and NOT double-credit!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoManual,
		"run_type":            "burn_in",
		"rerun_job_id":        burnIn.ID,
		"rerun_execution_key": "gh-run-101:shard-1",
		"github_run_id":       "gh-run-101",
		"observations":        []map[string]any{passObs, passObs},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("IDEMPOTENCY VIOLATION: expected 409 duplicate_rerun_execution, got %d: %s", resp.StatusCode, string(body))
	}
	_, bMid := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", burnIn.ID), humanTokenA, nil)
	var midRerun quarantine.RerunJobDTO
	_ = json.Unmarshal(bMid, &midRerun)
	if midRerun.PassedIterations != 2 || midRerun.Status != quarantine.RerunStatusRunning {
		t.Fatalf("expected still RUNNING with 2/3 passes after duplicate upload, got %+v", midRerun)
	}

	// Shard 2: 1 pass -> 3/3 passed -> PROPOSED_UNQUARANTINE.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoManual,
		"run_type":            "burn_in",
		"rerun_job_id":        burnIn.ID,
		"rerun_execution_key": "gh-run-101:shard-2",
		"github_run_id":       "gh-run-101",
		"observations":        []map[string]any{passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for shard 2, got %d: %s", resp.StatusCode, string(body))
	}

	// 3. Recovery cycle scoping test (Finding 1.3):
	// Human rejects PROPOSED_UNQUARANTINE -> QUARANTINED -> re-enter CANDIDATE_RECOVERY (Cycle 2).
	// The old Cycle 1 PASSED burn-in MUST NOT authorize Cycle 2 PROPOSED_UNQUARANTINE!
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "QUARANTINED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 rejecting proposal back to QUARANTINED, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "CANDIDATE_RECOVERY",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 re-entering CANDIDATE_RECOVERY for cycle 2, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, map[string]any{
		"target_state": "PROPOSED_UNQUARANTINE",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("RECOVERY CYCLE VIOLATION: old cycle 1 burn-in authorized cycle 2! got %d: %s", resp.StatusCode, string(body))
	}

	// 4. Flaky observation MUST NOT verify burn-in (Finding 1.14) — fails burn-in -> QUARANTINED!
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var flakyBurnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &flakyBurnIn)

	flakyObs := map[string]any{
		"suite":              "web-e2e",
		"file_path":          "tests/login.spec.ts",
		"describe_hierarchy": []string{"Auth"},
		"test_title":         "signs in user",
		"variant":            "chromium",
		"raw_outcome":        "flaky",
		"retry_count":        1,
	}
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoManual,
		"run_type":            "burn_in",
		"rerun_job_id":        flakyBurnIn.ID,
		"rerun_execution_key": "flaky-shard-1",
		"observations":        []map[string]any{flakyObs, flakyObs, flakyObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting flaky burn-in, got %d: %s", resp.StatusCode, string(body))
	}
	_, bFlaky := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", flakyBurnIn.ID), humanTokenA, nil)
	var afterFlakyJob quarantine.RerunJobDTO
	_ = json.Unmarshal(bFlaky, &afterFlakyJob)
	if afterFlakyJob.Status != quarantine.RerunStatusFailed || afterFlakyJob.PassedIterations != 0 {
		t.Fatalf("FLAKY BURN-IN VIOLATION: expected FAILED with 0 clean passes, got %+v", afterFlakyJob)
	}
	_, bRecAfterFlaky := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", rec.ID), humanTokenA, nil)
	var recAfterFlaky quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bRecAfterFlaky, &recAfterFlaky)
	if recAfterFlaky.Status != quarantine.StateQuarantined {
		t.Fatalf("expected flaky burn-in to return record to QUARANTINED, got %s", recAfterFlaky.Status)
	}

	// 5. RunErrors alongside passing observations MUST fail burn-in (Finding 1.15)!
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", rec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var runErrBurnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &runErrBurnIn)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoManual,
		"run_type":            "burn_in",
		"rerun_job_id":        runErrBurnIn.ID,
		"rerun_execution_key": "run-error-shard-1",
		"observations":        []map[string]any{passObs, passObs, passObs},
		"run_errors":          []map[string]any{{"message": "globalSetup failed to seed database"}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting run-error burn-in, got %d: %s", resp.StatusCode, string(body))
	}
	_, bRunErr := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", runErrBurnIn.ID), humanTokenA, nil)
	var afterRunErrJob quarantine.RerunJobDTO
	_ = json.Unmarshal(bRunErr, &afterRunErrJob)
	if afterRunErrJob.Status != quarantine.RerunStatusFailed || afterRunErrJob.ErrorMessage == "" {
		t.Fatalf("RUN ERROR VIOLATION: expected FAILED rerun on RunErrors, got %+v", afterRunErrJob)
	}

	// 6. Auto-unquarantine policy: burn_in_runs=2 + auto_unquarantine_after_burnin=true -> transitions to HEALTHY!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoAuto,
		"identity":       identity,
		"reason_summary": "Auto-unquarantine test",
	})
	var autoRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &autoRec)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", autoRec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var autoBurnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &autoBurnIn)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoAuto,
		"run_type":            "burn_in",
		"rerun_job_id":        autoBurnIn.ID,
		"rerun_execution_key": "auto-shard-1",
		"observations":        []map[string]any{passObs, passObs},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting auto burn-in, got %d: %s", resp.StatusCode, string(body))
	}
	_, bAutoFinal := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", autoRec.ID), humanTokenA, nil)
	var autoFinal quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bAutoFinal, &autoFinal)
	if autoFinal.Status != quarantine.StateHealthy || autoFinal.ResolvedAt == nil {
		t.Fatalf("expected auto-unquarantine to resolve record to HEALTHY, got status=%s", autoFinal.Status)
	}

	// 7. Wildcard multi-project burn-in test (Finding 1.10):
	// target_iterations=2 on variant="*". Shard 1 runs 1 repeat across 3 projects (chromium, firefox, webkit) ->
	// MUST credit only 1 iteration (RUNNING), NOT 3! Shard 2 fails on webkit -> MUST fail burn-in -> DRIFT_DETECTED!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoWild,
		"reason_summary": "Wildcard cross-browser flake",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/cart.spec.ts",
			"test_title": "updates quantity",
			"variant":    "*",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": knownErr,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create wildcard quarantine: %d %s", resp.StatusCode, string(body))
	}
	var wildRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &wildRec)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", wildRec.ID), humanTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	var wildBurnIn quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &wildBurnIn)

	// Shard 1: 1 pass per browser project (3 observations total, but only 1 iteration!).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoWild,
		"run_type":            "burn_in",
		"rerun_job_id":        wildBurnIn.ID,
		"rerun_execution_key": "wild-shard-1",
		"observations": []map[string]any{
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "firefox", "raw_outcome": "passed"},
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "webkit", "raw_outcome": "passed"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest wild shard 1: %d %s", resp.StatusCode, string(body))
	}
	_, bWildMid := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", wildBurnIn.ID), humanTokenA, nil)
	var wildMid quarantine.RerunJobDTO
	_ = json.Unmarshal(bWildMid, &wildMid)
	if wildMid.Status != quarantine.RerunStatusRunning || wildMid.PassedIterations != 1 {
		t.Fatalf("WILDCARD OVER-CREDIT BUG: expected RUNNING with 1 iteration (not 3), got %+v", wildMid)
	}

	// Shard 2: chromium & firefox pass, webkit fails with a NEW error -> FAILED + DRIFT_DETECTED!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoWild,
		"run_type":            "burn_in",
		"rerun_job_id":        wildBurnIn.ID,
		"rerun_execution_key": "wild-shard-2",
		"observations": []map[string]any{
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "firefox", "raw_outcome": "passed"},
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "webkit", "raw_outcome": "failed", "error_type": "TypeError", "error_message": "TypeError: undefined is not an object"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest wild shard 2: %d %s", resp.StatusCode, string(body))
	}
	_, bWildFinal := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", wildRec.ID), humanTokenA, nil)
	var wildRecFinal quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bWildFinal, &wildRecFinal)
	if wildRecFinal.Status != quarantine.StateDriftDetected {
		t.Fatalf("expected wildcard shard 2 drift failure to move to DRIFT_DETECTED, got %s", wildRecFinal.Status)
	}

	// 8. REGRESSION_ESCALATED DIAGNOSE rerun failure tally (Finding 1.7):
	// Move wildRec DRIFT_DETECTED -> DIAGNOSING -> REGRESSION_ESCALATED, trigger DIAGNOSE, ingest failure -> rerun FAILED!
	h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", wildRec.ID), humanTokenA, map[string]any{"target_state": "DIAGNOSING"})
	h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", wildRec.ID), humanTokenA, map[string]any{"target_state": "REGRESSION_ESCALATED"})
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", wildRec.ID), humanTokenA, map[string]any{"mode": "DIAGNOSE"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create DIAGNOSE on REGRESSION_ESCALATED: %d %s", resp.StatusCode, string(body))
	}
	var diagJob quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &diagJob)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanTokenA, map[string]any{
		"repo_id":             repoWild,
		"run_type":            "diagnose",
		"rerun_job_id":        diagJob.ID,
		"rerun_execution_key": "diag-esc-1",
		"observations": []map[string]any{
			{"suite": "web-e2e", "file_path": "tests/cart.spec.ts", "test_title": "updates quantity", "variant": "webkit", "raw_outcome": "failed", "error_type": "TypeError", "error_message": "TypeError: undefined"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest escalated diagnose: %d %s", resp.StatusCode, string(body))
	}
	_, bDiagAfter := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", diagJob.ID), humanTokenA, nil)
	var diagAfter quarantine.RerunJobDTO
	_ = json.Unmarshal(bDiagAfter, &diagAfter)
	if diagAfter.Status != quarantine.RerunStatusFailed || diagAfter.FailedIterations != 1 {
		t.Fatalf("expected REGRESSION_ESCALATED DIAGNOSE failure to mark rerun FAILED (failed_iterations=1), got %+v", diagAfter)
	}
}

func TestRiverRerun_HeartbeatSweepAndPassiveRecoveryGuards(t *testing.T) {
	h := newRiverTestHarness(t, true, 0)

	orgA := seedOrg(t, "river-hb-a")
	orgB := seedOrg(t, "river-hb-b")
	instA := allocInstallID()
	instB := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	seedGitHubInstallation(t, orgB.ID, instB, "beta", nil)

	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/skip-suite", `{"burn_in_runs": 2, "recovery_pass_threshold": 2}`)
	repoB := seedBoundRepoWithPolicy(t, orgB.ID, instB, "beta/skip-suite", "{}")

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
	sweep1, err := h.riverClient.Insert(context.Background(), quarantine.HeartbeatSweepArgs{ForceAll: true}, nil)
	if err != nil {
		t.Fatalf("insert heartbeat sweep job: %v", err)
	}
	waitForRiverJobState(t, sweep1.Job.ID, "completed")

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

	// Running the sweep again while HEARTBEAT jobs are in-flight MUST complete cleanly and create 0 duplicates (Finding 1.17: wait for completed state!).
	sweep2, err := h.riverClient.Insert(context.Background(), quarantine.HeartbeatSweepArgs{ForceAll: true}, nil)
	if err != nil {
		t.Fatalf("insert second heartbeat sweep job: %v", err)
	}
	waitForRiverJobState(t, sweep2.Job.ID, "completed")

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
		"repo_id":             repoA,
		"run_type":            "quarantine_rerun",
		"rerun_job_id":        hbJobA.ID,
		"rerun_execution_key": "hb-a-1",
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

	// Finding 1.16 guard: A CI run containing BOTH a pass and a drift failure for the same spec
	// MUST keep consecutive_passes = 0 (never increment after reset!).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanA, map[string]any{
		"repo_id":  repoA,
		"run_type": "ci",
		"observations": []map[string]any{
			{"suite": "web-e2e", "file_path": "tests/slow-a.spec.ts", "test_title": "renders heavy chart", "variant": "chromium", "raw_outcome": "passed"},
			{"suite": "web-e2e", "file_path": "tests/slow-a.spec.ts", "test_title": "renders heavy chart", "variant": "chromium", "raw_outcome": "failed", "error_type": "TypeError", "error_message": "TypeError: chart null"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mixed pass+drift CI run failed: %d %s", resp.StatusCode, string(body))
	}
	_, bRecMixed := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", recA.ID), humanA, nil)
	var afterMixed quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bRecMixed, &afterMixed)
	if afterMixed.ConsecutivePasses != 0 {
		t.Fatalf("expected consecutive_passes=0 when same run had a drift failure, got %d", afterMixed.ConsecutivePasses)
	}

	// Slice 2B integration: the drift failure above legitimately enqueues Stage 2 drift.classify
	// (UnconfiguredDriftJudge -> UNCERTAIN -> DRIFT_DETECTED). Wait for it deterministically and
	// resolve it back to QUARANTINED before exercising passive consecutive-pass recovery.
	waitForDriftJobsCompleted(t, recA.ID, 1)
	_, bMixedDrift := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/drift", recA.ID), humanA, nil)
	var mixedDriftList struct {
		Items []quarantine.DriftIncidentSummaryDTO `json:"items"`
	}
	_ = json.Unmarshal(bMixedDrift, &mixedDriftList)
	if len(mixedDriftList.Items) != 1 {
		t.Fatalf("expected 1 Stage 2 drift incident from mixed drift failure, got %d", len(mixedDriftList.Items))
	}
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/drift/%s/resolve", recA.ID, mixedDriftList.Items[0].ID), humanA, map[string]any{
		"action": "append_signature",
		"notes":  "Acknowledge secondary error before testing passive recovery",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve mixed drift incident before passive recovery: %d %s", resp.StatusCode, string(body))
	}

	// Passive recovery detection: 2 consecutive clean passing CI runs (recovery_pass_threshold=2) automatically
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

	var cycle1BurnInID uuid.UUID
	waitForCondition(t, 10*time.Second, "auto-enqueued BURN_IN rerun to be dispatched", func() bool {
		_, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, nil)
		var l struct {
			Items []quarantine.RerunJobDTO `json:"items"`
		}
		_ = json.Unmarshal(b, &l)
		for _, item := range l.Items {
			if item.Mode == quarantine.RerunModeBurnIn && item.Status == quarantine.RerunStatusDispatched {
				cycle1BurnInID = item.ID
				return true
			}
		}
		return false
	})

	// Finding #2 regression test: Human returns in-flight CANDIDATE_RECOVERY back to QUARANTINED ->
	// Cycle 1's active BURN_IN MUST be CANCELLED so subsequent passive passes in Cycle 2 cleanly create
	// and dispatch a fresh Cycle 2 BURN_IN job instead of colliding on the active-mode index!
	resp, body = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", recA.ID), humanA, map[string]any{
		"target_state": "QUARANTINED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("return CANDIDATE_RECOVERY to QUARANTINED: %d %s", resp.StatusCode, string(body))
	}
	_, bCycle1 := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", cycle1BurnInID), humanA, nil)
	var cycle1After quarantine.RerunJobDTO
	_ = json.Unmarshal(bCycle1, &cycle1After)
	if cycle1After.Status != quarantine.RerunStatusCancelled {
		t.Fatalf("expected abandoned cycle 1 BURN_IN cancelled, got %s", cycle1After.Status)
	}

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
			t.Fatalf("cycle 2 pass %d ingest failed: %d %s", i+1, resp.StatusCode, string(body))
		}
	}
	waitForCondition(t, 10*time.Second, "cycle 2 BURN_IN rerun to be created and dispatched", func() bool {
		_, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, nil)
		var l struct {
			Items []quarantine.RerunJobDTO `json:"items"`
		}
		_ = json.Unmarshal(b, &l)
		for _, item := range l.Items {
			if item.Mode == quarantine.RerunModeBurnIn && item.ID != cycle1BurnInID && item.RecoveryCycle > cycle1After.RecoveryCycle && item.Status == quarantine.RerunStatusDispatched {
				return true
			}
		}
		return false
	})
}

func TestRiverRerun_CrossTenantRLSIsolationAndGitHubInstallationAuth(t *testing.T) {
	h := newRiverTestHarness(t, true, 0)

	orgA := seedOrg(t, "river-rls-a")
	orgB := seedOrg(t, "river-rls-b")

	instA := allocInstallID()
	instB := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	seedGitHubInstallation(t, orgB.ID, instB, "beta", nil)

	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/rls-primary", "{}")
	repoASibling := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/rls-sibling", "{}")
	repoB := seedBoundRepoWithPolicy(t, orgB.ID, instB, "beta/rls-primary", "{}")

	_, humanA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		"repos:write",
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
		"repos:write",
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

	// 1. CWE-862 Cross-Tenant GitHub Hijack Protection (Finding 1.1):
	// 1a. Org B CANNOT register Org A's repo using Org A's installation ID -> 403!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/repos", humanB, map[string]any{
		"github_full_name":       "acme/rls-primary",
		"github_installation_id": instA,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CWE-862 VIOLATION: Org B registered repo with Org A's installation ID: %d %s", resp.StatusCode, string(body))
	}
	// 1b. Org B CANNOT register Org A's repo under Org B's own installation ("beta") -> 403!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/repos", humanB, map[string]any{
		"github_full_name":       "acme/rls-primary",
		"github_installation_id": instB,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CWE-862 VIOLATION: Org B registered acme repo under beta installation: %d %s", resp.StatusCode, string(body))
	}
	// 1c. Even if Org B registers acme/rls-primary WITHOUT an installation ID (e.g. CI-only ingest repo),
	// DispatchRerunWorker MUST refuse dispatch, mark rerun FAILED, cancel River job, and send 0 GitHub requests!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/repos", humanB, map[string]any{
		"github_full_name": "acme/rls-primary",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating unbound CI-only repo in Org B, got %d: %s", resp.StatusCode, string(body))
	}
	var unboundRepoB struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(body, &unboundRepoB)

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanB, map[string]any{
		"action":         "quarantine",
		"repo_id":        unboundRepoB.ID,
		"reason_summary": "Attempt hijack dispatch",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/secret.spec.ts",
			"test_title": "shows org A billing",
			"variant":    "chromium",
		},
	})
	var hijackRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &hijackRec)

	dispatchesBeforeHijack := h.ghStub.count()
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", hijackRec.ID), humanB, map[string]any{
		"mode": "DIAGNOSE",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create hijack rerun: %d %s", resp.StatusCode, string(body))
	}
	var hijackRerun quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &hijackRerun)

	// Wait for the River dispatch job to be cancelled and verify 0 outbound GitHub requests!
	waitForCondition(t, 5*time.Second, "unauthorized hijack dispatch job to be cancelled", func() bool {
		var st string
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT state::text FROM river.river_job WHERE kind = 'rerun.dispatch' AND args->>'rerun_job_id' = $1`,
			hijackRerun.ID.String(),
		).Scan(&st)
		return err == nil && st == "cancelled"
	})
	if got := h.ghStub.count(); got != dispatchesBeforeHijack {
		t.Fatalf("CWE-862 VIOLATION: unbound Org B repo dispatched workflow to Org A repo (before=%d after=%d)", dispatchesBeforeHijack, got)
	}
	_, bHijackAfter := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/reruns/%s", hijackRerun.ID), humanB, nil)
	var hijackAfter quarantine.RerunJobDTO
	_ = json.Unmarshal(bHijackAfter, &hijackAfter)
	if hijackAfter.Status != quarantine.RerunStatusFailed {
		t.Fatalf("expected unauthorized rerun marked FAILED, got %+v", hijackAfter)
	}

	// 2. Org B CANNOT trigger, list, or read Org A's rerun jobs.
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

	// 3. Org B CANNOT poison Org A's burn-in counts by passing Org A's rerun_job_id in Org B's /ingest/runs!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", humanB, map[string]any{
		"repo_id":             repoB,
		"run_type":            "burn_in",
		"rerun_job_id":        rerunA.ID,
		"rerun_execution_key": "poison-1",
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

	// 4. Repo-scoped key for repoASibling CANNOT trigger or read reruns belonging to repoA.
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

	// 5. River worker RLS defense-in-depth (Finding 1.17: wait for cancelled job state before asserting!):
	// A DispatchRerunArgs with OrgB's OrgID pointing at OrgA's RerunJobID MUST fail closed under WithTenantTx!
	dispatchesBefore := h.ghStub.count()
	forgedJob, err := h.riverClient.Insert(context.Background(), quarantine.DispatchRerunArgs{
		OrgID:      orgB.ID,
		RerunJobID: rerunA.ID,
	}, nil)
	if err != nil {
		t.Fatalf("insert mismatched org river job: %v", err)
	}
	waitForRiverJobState(t, forgedJob.Job.ID, "cancelled")

	if got := h.ghStub.count(); got != dispatchesBefore {
		t.Fatalf("RIVER RLS VIOLATION: mismatched OrgID worker dispatched Org A workflow (before=%d after=%d)", dispatchesBefore, got)
	}

	// 6. Production GitHub installation binding API (POST/GET /api/v1/integrations/github/installations):
	// Org A can bind a new installation; Org B attempting to claim the same installation ID fails with 409!
	instNew := allocInstallID()
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/integrations/github/installations", humanA, map[string]any{
		"github_installation_id": instNew,
		"github_account_login":   "acme-labs",
		"allowed_repositories":   []string{"acme-labs/portal"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 binding github installation via API, got %d: %s", resp.StatusCode, string(body))
	}
	resp, _ = h.doJSON(t, http.MethodPost, "/api/v1/integrations/github/installations", humanB, map[string]any{
		"github_installation_id": instNew,
		"github_account_login":   "acme-labs",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when Org B attempts to claim Org A's github_installation_id, got %d", resp.StatusCode)
	}
}

func TestRiverRerun_SingleOrgStaticTokenDispatchesWithoutInstallationRow(t *testing.T) {
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river_job: %v", err)
	}
	ghStub := newStubGitHubServer(t, 0)

	orgA := seedOrg(t, "static-tok-a")
	orgB := seedOrg(t, "static-tok-b")
	// Intentionally NO org_github_installations rows — single-org static PAT mode (Invariant #23)!
	repoA := seedRepo(t, orgA.ID, "singleorg/web-e2e")
	repoB := seedRepo(t, orgB.ID, "otherorg/web-e2e")

	_, humanA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
	})
	_, humanB := seedAPIKey(t, orgB.ID, nil, "human-b", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
	})

	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.server.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghp_single_org_static_pat",
		AllowedOrgID:          orgA.ID,
	})
	qSvc := quarantine.NewService(sharedEnv.appPool)
	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:            db.RiverSchema,
		StartWorkers:      true,
		TestOnly:          true,
		HeartbeatInterval: 24 * time.Hour,
		FastRetryForTest:  true,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(rc)
	if err := rc.Start(context.Background()); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rc.StopAndCancel(stopCtx)
	})

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{JobInserter: rc}))
	t.Cleanup(srv.Close)
	h := &riverTestHarness{riverClient: rc, server: srv, ghStub: ghStub}

	// Org A (the pinned AllowedOrgID) dispatches cleanly without needing an org_github_installations row.
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "Static token test A",
		"identity":       map[string]any{"suite": "web", "file_path": "a.spec.ts", "test_title": "runs", "variant": "chromium"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create orgA quarantine: %d %s", resp.StatusCode, string(body))
	}
	var recA quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recA)

	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recA.ID), humanA, map[string]any{"mode": "DIAGNOSE"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create orgA diagnose rerun: %d %s", resp.StatusCode, string(body))
	}
	var rerunA quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &rerunA)

	waitForCondition(t, 5*time.Second, "orgA static-token dispatch to succeed", func() bool {
		return ghStub.count() == 1
	})

	// Org B MUST STILL be rejected by StaticScopedTokenProvider (CWE-862) with 0 dispatches!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanB, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoB,
		"reason_summary": "Static token test B",
		"identity":       map[string]any{"suite": "web", "file_path": "b.spec.ts", "test_title": "runs", "variant": "chromium"},
	})
	var recB quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recB)
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", recB.ID), humanB, map[string]any{"mode": "DIAGNOSE"})
	var rerunB quarantine.RerunJobDTO
	_ = json.Unmarshal(body, &rerunB)

	waitForCondition(t, 5*time.Second, "orgB static-token dispatch job to be cancelled", func() bool {
		var st string
		err := sharedEnv.adminPool.QueryRow(
			context.Background(),
			`SELECT state::text FROM river.river_job WHERE kind = 'rerun.dispatch' AND args->>'rerun_job_id' = $1`,
			rerunB.ID.String(),
		).Scan(&st)
		return err == nil && st == "cancelled"
	})
	if ghStub.count() != 1 {
		t.Fatalf("CWE-862 VIOLATION: Org B dispatched using Org A's static token (dispatches=%d)", ghStub.count())
	}
}
