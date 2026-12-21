package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/packages/qctl/runner"
)

// fakePlaywrightReport returns a realistic Playwright JSON report containing the specified specs.
func fakePlaywrightReport(specsJSON string) string {
	return fmt.Sprintf(`{"suites":[%s],"errors":[]}`, specsJSON)
}

func writeHelperScript(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "run-tests.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatalf("write helper script: %v", err)
	}
	return scriptPath
}

func TestQCTL_SoftFailMaskingAndGitHubCheckRun(t *testing.T) {
	org := seedOrg(t, "qctl-softfail")
	repoID := seedRepo(t, org.ID, "acme/web-softfail")
	_, userKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{"quarantine:read", "quarantine:write", "quarantine:approve"})
	_, ciKey := seedAPIKey(t, org.ID, &repoID, "ci-runner", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

	// Quarantine "Checkout > flaky modal" in soft_fail mode with its Stage 1 failure signature.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", userKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Modal animation race in CI",
		"owner_handle":     "@checkout-team",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "flaky modal",
			"variant":            "chromium",
		},
		"failure": map[string]any{
			"error_type":     "TimeoutError",
			"error_message":  "TimeoutError: locator('.promo-modal') exceeded 30000ms at 2026-12-20T10:00:00Z",
			"stack_trace":    "TimeoutError: locator('.promo-modal')\n    at tests/checkout.spec.ts:28:11",
			"failed_locator": "locator('.promo-modal')",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine status=%d body=%s", resp.StatusCode, string(body))
	}

	// Stub GitHub Checks REST API to capture the Check Run posted by qctl.
	var mu sync.Mutex
	var capturedCheck runner.CheckRunPayload
	var capturedPath string
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		capturedPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&capturedCheck)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 4242})
	}))
	defer ghStub.Close()

	reportPath := filepath.Join(t.TempDir(), "results.json")
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/checkout.spec.ts",
		"file": "tests/checkout.spec.ts",
		"suites": [{
			"title": "Checkout",
			"file": "tests/checkout.spec.ts",
			"specs": [
				{
					"title": "loads cart",
					"file": "tests/checkout.spec.ts",
					"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 120}]}]
				},
				{
					"title": "flaky modal",
					"file": "tests/checkout.spec.ts",
					"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "unexpected", "results": [{"status": "timedOut", "duration": 30000, "error": {"message": "TimeoutError: locator('.promo-modal') exceeded 30000ms at 2026-12-20T12:34:56Z", "stack": "TimeoutError: locator('.promo-modal')\n    at tests/checkout.spec.ts:28:11"}}]}]
				}
			]
		}]
	}`)

	// Simulated Playwright runner writes report and exits 1 (native failure).
	script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
echo "Running 2 tests..."
exit 1`, pwJSON))

	var stdout, stderr bytes.Buffer
	stepSummaryPath := filepath.Join(t.TempDir(), "step-summary.md")
	ghOutputPath := filepath.Join(t.TempDir(), "github-output.txt")

	outcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:           sharedEnv.server.URL,
		APIKey:           ciKey,
		RepoID:           repoID,
		ReportFormat:     "playwright-json",
		ReportPath:       reportPath,
		Suite:            "web-e2e",
		Branch:           "feat/demo",
		CommitSHA:        "1111222233334444",
		SkipManifest:     true,
		APITimeout:       3 * time.Second,
		Command:          []string{script},
		Stdout:           &stdout,
		Stderr:           &stderr,
		StepSummaryPath:  stepSummaryPath,
		GitHubOutputPath: ghOutputPath,
		GitHubChecks: runner.GitHubChecksConfig{
			Enabled:    true,
			APIURL:     ghStub.URL,
			Token:      "ghs_stub_token",
			Repository: "acme/web-softfail",
			HeadSHA:    "1111222233334444",
			CheckName:  "Quarantine Guard",
		},
	})
	if err != nil {
		t.Fatalf("runner.Execute error: %v (stderr=%s)", err, stderr.String())
	}

	// Native runner exited 1, but server returned authoritative ci_verdict = pass!
	if outcome.NativeExitCode != 1 {
		t.Fatalf("native exit code = %d, want 1", outcome.NativeExitCode)
	}
	if outcome.ExitCode != 0 {
		t.Fatalf("qctl exit code = %d, want 0 (masked soft_fail); stdout=%s stderr=%s", outcome.ExitCode, stdout.String(), stderr.String())
	}
	if outcome.FailOpen {
		t.Fatalf("expected FailOpen=false, got true (%s)", outcome.FailOpenReason)
	}
	if outcome.IngestResponse == nil || outcome.IngestResponse.CIVerdict != "pass" {
		t.Fatalf("unexpected ingest response: %#v", outcome.IngestResponse)
	}
	if outcome.IngestResponse.Summary.QuarantinedKnown != 1 || outcome.IngestResponse.Summary.UnquarantinedFailures != 0 {
		t.Fatalf("unexpected summary: %#v", outcome.IngestResponse.Summary)
	}

	// Verify GitHub Check Run was posted with success + collapsed masked flakes + zero failure annotations.
	if !outcome.CheckRunPublished || outcome.CheckRunID != 4242 {
		t.Fatalf("expected check run published with id 4242, got published=%v id=%d", outcome.CheckRunPublished, outcome.CheckRunID)
	}
	mu.Lock()
	defer mu.Unlock()
	if capturedPath != "/repos/acme/web-softfail/check-runs" {
		t.Fatalf("github checks path = %q", capturedPath)
	}
	if capturedCheck.Conclusion != "success" {
		t.Fatalf("check conclusion = %q, want success", capturedCheck.Conclusion)
	}
	if len(capturedCheck.Output.Annotations) != 0 {
		t.Fatalf("expected 0 failure annotations for masked known flake, got %#v", capturedCheck.Output.Annotations)
	}
	if !strings.Contains(capturedCheck.Output.Text, "<details>") || !strings.Contains(capturedCheck.Output.Text, "Checkout > flaky modal") {
		t.Fatalf("expected collapsed masked flake in check run text, got:\n%s", capturedCheck.Output.Text)
	}

	// Verify GitHub Step Summary & Outputs written.
	sumBytes, err := os.ReadFile(stepSummaryPath)
	if err != nil || !strings.Contains(string(sumBytes), "Checkout > flaky modal") {
		t.Fatalf("step summary missing masked flake: err=%v content=%s", err, string(sumBytes))
	}
	outBytes, err := os.ReadFile(ghOutputPath)
	if err != nil || !strings.Contains(string(outBytes), "ci_verdict=pass") {
		t.Fatalf("github output missing ci_verdict=pass: err=%v content=%s", err, string(outBytes))
	}
}

func TestQCTL_UnquarantinedFailureBlocksCI(t *testing.T) {
	org := seedOrg(t, "qctl-blocking")
	repoID := seedRepo(t, org.ID, "acme/web-blocking")
	_, ciKey := seedAPIKey(t, org.ID, &repoID, "ci-runner", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

	var capturedCheck runner.CheckRunPayload
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedCheck)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 5151})
	}))
	defer ghStub.Close()

	reportPath := filepath.Join(t.TempDir(), "results.json")
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/billing.spec.ts",
		"file": "tests/billing.spec.ts",
		"suites": [{
			"title": "Billing",
			"file": "tests/billing.spec.ts",
			"specs": [{
				"title": "charges card",
				"file": "tests/billing.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "unexpected", "results": [{"status": "failed", "duration": 210, "error": {"message": "ExpectError: expected 200 got 500", "stack": "ExpectError: expected 200 got 500\n    at tests/billing.spec.ts:57:9"}}]}]
			}]
		}]
	}`)

	script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 1`, pwJSON))

	var stdout, stderr bytes.Buffer
	outcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:       sharedEnv.server.URL,
		APIKey:       ciKey,
		RepoID:       repoID,
		ReportFormat: "playwright-json",
		ReportPath:   reportPath,
		Suite:        "web-e2e",
		CommitSHA:    "aaaa1111bbbb2222",
		SkipManifest: false,
		APITimeout:   3 * time.Second,
		Command:      []string{script},
		Stdout:       &stdout,
		Stderr:       &stderr,
		GitHubChecks: runner.GitHubChecksConfig{
			Enabled:    true,
			APIURL:     ghStub.URL,
			Token:      "ghs_stub",
			Repository: "acme/web-blocking",
			HeadSHA:    "aaaa1111bbbb2222",
		},
	})
	if err != nil {
		t.Fatalf("runner.Execute error: %v", err)
	}
	if outcome.ExitCode == 0 {
		t.Fatalf("expected non-zero exit code for blocking unquarantined failure, got 0")
	}
	if outcome.IngestResponse == nil || outcome.IngestResponse.CIVerdict != "fail" {
		t.Fatalf("expected ci_verdict=fail, got %#v", outcome.IngestResponse)
	}
	if capturedCheck.Conclusion != "failure" {
		t.Fatalf("check conclusion = %q, want failure", capturedCheck.Conclusion)
	}
	if len(capturedCheck.Output.Annotations) != 1 || capturedCheck.Output.Annotations[0].Path != "tests/billing.spec.ts" || capturedCheck.Output.Annotations[0].StartLine != 57 {
		t.Fatalf("expected blocking failure annotation on tests/billing.spec.ts:57, got %#v", capturedCheck.Output.Annotations)
	}
}

func TestQCTL_DiscoveryTimeSkipExclusionAndManifestVersion(t *testing.T) {
	org := seedOrg(t, "qctl-skip")
	repoID := seedRepo(t, org.ID, "acme/web-skip")
	_, userKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{"quarantine:read", "quarantine:write", "quarantine:approve"})
	_, ciKey := seedAPIKey(t, org.ID, &repoID, "ci-runner", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

	// Quarantine "Export > slow pdf generation" AND top-level "A > B" (literal delimiter in title!) in skip mode.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", userKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoID,
		"enforcement_mode": "skip",
		"reason_summary":   "Slow 120s PDF generator timeout",
		"owner_handle":     "@export-team",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/export.spec.ts",
			"describe_hierarchy": []string{"Export"},
			"test_title":         "slow pdf generation",
			"variant":            "*",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create skip quarantine status=%d body=%s", resp.StatusCode, string(body))
	}
	resp2, body2 := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", userKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoID,
		"enforcement_mode": "skip",
		"reason_summary":   "Title with literal delimiter",
		"owner_handle":     "@export-team",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/export.spec.ts",
			"describe_hierarchy": []string{},
			"test_title":         "A > B",
			"variant":            "*",
		},
	})
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("create delimiter-title skip quarantine status=%d body=%s", resp2.StatusCode, string(body2))
	}

	argsCapturePath := filepath.Join(t.TempDir(), "captured-args.txt")
	reportPath := filepath.Join(t.TempDir(), "results.json")

	// Because discovery-time exclusion omits the skipped spec completely, Playwright's
	// native report has ONLY the passing spec — zero cluttered "skipped" rows!
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/export.spec.ts",
		"file": "tests/export.spec.ts",
		"suites": [{
			"title": "Export",
			"file": "tests/export.spec.ts",
			"specs": [{
				"title": "fast csv export",
				"file": "tests/export.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 95}]}]
			}]
		}]
	}`)

	script := writeHelperScript(t, fmt.Sprintf(`printf '%%s\n' "$@" > %q
cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, argsCapturePath, pwJSON))

	var stdout, stderr bytes.Buffer
	outcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:       sharedEnv.server.URL,
		APIKey:       ciKey,
		RepoID:       repoID,
		ReportFormat: "playwright-json",
		ReportPath:   reportPath,
		Suite:        "web-e2e",
		SkipManifest: true,
		APITimeout:   3 * time.Second,
		Command:      []string{script, "playwright", "test", "--reporter=json"},
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	if err != nil {
		t.Fatalf("runner.Execute error: %v (stderr=%s)", err, stderr.String())
	}
	if outcome.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0 (stdout=%s stderr=%s)", outcome.ExitCode, stdout.String(), stderr.String())
	}
	if outcome.ManifestVersion == "" {
		t.Fatalf("expected non-empty ManifestVersion")
	}
	if outcome.SkippedByManifestCount != 2 {
		t.Fatalf("SkippedByManifestCount = %d, want 2", outcome.SkippedByManifestCount)
	}
	if outcome.IngestResponse == nil || outcome.IngestResponse.Summary.SkippedByManifest != 2 || outcome.IngestResponse.Summary.Skipped != 0 {
		t.Fatalf("expected 2 skipped_by_manifest and 0 native skipped rows, got %#v", outcome.IngestResponse)
	}
	if outcome.IngestResponse.ManifestVersion == nil || *outcome.IngestResponse.ManifestVersion != outcome.ManifestVersion {
		t.Fatalf("expected server response to echo manifest_version %q, got %#v", outcome.ManifestVersion, outcome.IngestResponse.ManifestVersion)
	}

	// Verify --grep-invert was actually injected into the runner arguments for both specs!
	capturedArgsBytes, err := os.ReadFile(argsCapturePath)
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	capturedArgs := string(capturedArgsBytes)
	if !strings.Contains(capturedArgs, "--grep-invert") || !strings.Contains(capturedArgs, "slow pdf generation") || !strings.Contains(capturedArgs, "A > B") {
		t.Fatalf("expected --grep-invert with both skipped specs in runner args, got:\n%s", capturedArgs)
	}

	// Also verify run_type=burn_in NEVER applies skip manifest exclusion automatically!
	burnInArgsPath := filepath.Join(t.TempDir(), "burnin-args.txt")
	burnInScript := writeHelperScript(t, fmt.Sprintf(`printf '%%s\n' "$@" > %q
cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, burnInArgsPath, pwJSON))
	var bOut, bErr bytes.Buffer
	burnInOutcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:       sharedEnv.server.URL,
		APIKey:       ciKey,
		RepoID:       repoID,
		ReportFormat: "playwright-json",
		ReportPath:   filepath.Join(t.TempDir(), "burnin.json"),
		Suite:        "web-e2e",
		RunType:      "burn_in",
		SkipManifest: true,
		APITimeout:   3 * time.Second,
		Command:      []string{burnInScript, "playwright", "test", "--reporter=json"},
		Stdout:       &bOut,
		Stderr:       &bErr,
	})
	if err != nil || burnInOutcome.SkippedByManifestCount != 0 {
		t.Fatalf("burn_in run should not apply skip manifest: err=%v outcome=%#v", err, burnInOutcome)
	}
	burnInArgs, _ := os.ReadFile(burnInArgsPath)
	if strings.Contains(string(burnInArgs), "--grep-invert") {
		t.Fatalf("burn_in run should not receive --grep-invert: %s", string(burnInArgs))
	}
}

func TestQCTL_LogsActivePolicyOverridesAndRespectsDriftBlocksCI(t *testing.T) {
	org := seedOrg(t, "qctl-policy")
	_, userKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{"repos:write", "quarantine:read", "quarantine:write", "quarantine:approve"})

	// Create strict repo through the real tenant-scoped HTTP API (app_user + WithTenantTx).
	repoResp, repoBody := doJSONRequest(t, http.MethodPost, "/api/v1/repos", userKey, map[string]any{
		"github_full_name": "acme/web-strict",
		"policy_config": map[string]any{
			"drift_blocks_ci": true,
			"burn_in_runs":    5,
		},
	})
	if repoResp.StatusCode != http.StatusCreated {
		t.Fatalf("create strict repo status=%d body=%s", repoResp.StatusCode, string(repoBody))
	}
	var createdRepo struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(repoBody, &createdRepo); err != nil {
		t.Fatalf("decode strict repo: %v", err)
	}
	repoID := createdRepo.ID
	_, ciKey := seedAPIKey(t, org.ID, &repoID, "ci-runner", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

	// Quarantine with TimeoutError signature.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", userKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Known timeout flake",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/search.spec.ts",
			"describe_hierarchy": []string{"Search"},
			"test_title":         "filters items",
			"variant":            "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "TimeoutError: waiting for results",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine status=%d body=%s", resp.StatusCode, string(body))
	}

	// Run fails with a COMPLETELY DIFFERENT error (TypeError) -> QUARANTINED_DRIFT -> drift_blocks_ci=true -> ci_verdict=fail!
	reportPath := filepath.Join(t.TempDir(), "results.json")
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/search.spec.ts",
		"file": "tests/search.spec.ts",
		"suites": [{
			"title": "Search",
			"file": "tests/search.spec.ts",
			"specs": [{
				"title": "filters items",
				"file": "tests/search.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "unexpected", "results": [{"status": "failed", "duration": 150, "error": {"message": "TypeError: Cannot read properties of undefined (reading 'items')", "stack": "TypeError: Cannot read properties of undefined\n    at tests/search.spec.ts:19:5"}}]}]
			}]
		}]
	}`)
	script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 1`, pwJSON))

	var stdout, stderr bytes.Buffer
	outcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:       sharedEnv.server.URL,
		APIKey:       ciKey,
		RepoID:       repoID,
		ReportFormat: "playwright-json",
		ReportPath:   reportPath,
		Suite:        "web-e2e",
		SkipManifest: false,
		APITimeout:   3 * time.Second,
		Command:      []string{script},
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	if err != nil {
		t.Fatalf("runner.Execute error: %v", err)
	}
	if outcome.ExitCode == 0 {
		t.Fatalf("expected non-zero exit code when drift_blocks_ci=true, got 0")
	}
	if outcome.IngestResponse == nil || outcome.IngestResponse.Summary.QuarantinedDrift != 1 {
		t.Fatalf("expected quarantined_drift=1, got %#v", outcome.IngestResponse)
	}
	combined := stdout.String() + stderr.String()
	if !strings.Contains(combined, "drift_blocks_ci") || !strings.Contains(combined, "burn_in_runs") {
		t.Fatalf("expected active policy overrides logged, got:\n%s", combined)
	}
}

func TestQCTL_FailOpenGuarantees(t *testing.T) {
	repoID := uuid.New()
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/a.spec.ts",
		"file": "tests/a.spec.ts",
		"suites": [{
			"title": "A",
			"file": "tests/a.spec.ts",
			"specs": [{
				"title": "fails",
				"file": "tests/a.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "unexpected", "results": [{"status": "failed", "duration": 50, "error": {"message": "ExpectError: boom"}}]}]
			}]
		}]
	}`)

	t.Run("API timeout fails open preserving native exit code", func(t *testing.T) {
		slowAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(1500 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		defer slowAPI.Close()

		reportPath := filepath.Join(t.TempDir(), "results.json")
		script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 2`, pwJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       slowAPI.URL,
			APIKey:       "qtk_live_dummy",
			RepoID:       repoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: true,
			APITimeout:   200 * time.Millisecond,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil {
			t.Fatalf("fail-open should not return fatal error, got: %v", err)
		}
		if !outcome.FailOpen {
			t.Fatalf("expected FailOpen=true on API timeout")
		}
		if outcome.ExitCode != 2 {
			t.Fatalf("expected preserved native exit code 2, got %d", outcome.ExitCode)
		}
	})

	t.Run("API 503 fails open preserving native exit code 0", func(t *testing.T) {
		downAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"maintenance"}`))
		}))
		defer downAPI.Close()

		reportPath := filepath.Join(t.TempDir(), "results.json")
		script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, pwJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       downAPI.URL,
			APIKey:       "qtk_live_dummy",
			RepoID:       repoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: true,
			APITimeout:   2 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil {
			t.Fatalf("fail-open should not return fatal error, got: %v", err)
		}
		if !outcome.FailOpen || outcome.ExitCode != 0 {
			t.Fatalf("expected FailOpen=true and ExitCode=0, got %#v", outcome)
		}
	})

	t.Run("Runner crash before producing report preserves native exit code and ignores stale passing file", func(t *testing.T) {
		org := seedOrg(t, "qctl-stale")
		realRepoID := seedRepo(t, org.ID, "acme/stale-repo")
		_, ciKey := seedAPIKey(t, org.ID, &realRepoID, "ci", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

		reportPath := filepath.Join(t.TempDir(), "results.json")
		// Pre-write a valid PASSING report from a previous run with a valid CI key:
		// if stale-file removal were skipped, qctl would ingest this stale report and return exit 0!
		stalePassJSON := fakePlaywrightReport(`{
			"title": "tests/ok.spec.ts",
			"file": "tests/ok.spec.ts",
			"suites": [{
				"title": "OK",
				"file": "tests/ok.spec.ts",
				"specs": [{
					"title": "passes",
					"file": "tests/ok.spec.ts",
					"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 20}]}]
				}]
			}]
		}`)
		if err := os.WriteFile(reportPath, []byte(stalePassJSON), 0o644); err != nil {
			t.Fatalf("write stale report: %v", err)
		}

		script := writeHelperScript(t, `echo "SyntaxError: broken playwright.config.ts" >&2; exit 1`)

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       sharedEnv.server.URL,
			APIKey:       ciKey,
			RepoID:       realRepoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: false,
			APITimeout:   2 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil {
			t.Fatalf("crash fail-open should not return fatal error, got: %v", err)
		}
		if !outcome.FailOpen || outcome.ExitCode != 1 || outcome.IngestResponse != nil {
			t.Fatalf("expected FailOpen=true, ExitCode=1, and no stale ingestion, got %#v", outcome)
		}
	})

	t.Run("Unremovable stale report skips ingestion and preserves native exit code", func(t *testing.T) {
		org := seedOrg(t, "qctl-unremovable")
		realRepoID := seedRepo(t, org.ID, "acme/unremovable-repo")
		_, ciKey := seedAPIKey(t, org.ID, &realRepoID, "ci", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

		roDir := filepath.Join(t.TempDir(), "readonly")
		if err := os.MkdirAll(roDir, 0o755); err != nil {
			t.Fatalf("mkdir readonly: %v", err)
		}
		reportPath := filepath.Join(roDir, "results.json")
		stalePassJSON := fakePlaywrightReport(`{
			"title": "tests/ok.spec.ts",
			"file": "tests/ok.spec.ts",
			"suites": [{
				"title": "OK",
				"file": "tests/ok.spec.ts",
				"specs": [{
					"title": "passes",
					"file": "tests/ok.spec.ts",
					"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 20}]}]
				}]
			}]
		}`)
		if err := os.WriteFile(reportPath, []byte(stalePassJSON), 0o644); err != nil {
			t.Fatalf("write stale report: %v", err)
		}
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatalf("chmod readonly dir: %v", err)
		}
		defer os.Chmod(roDir, 0o755)

		script := writeHelperScript(t, `exit 1`)
		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       sharedEnv.server.URL,
			APIKey:       ciKey,
			RepoID:       realRepoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: false,
			APITimeout:   2 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !outcome.FailOpen || outcome.ExitCode != 1 || outcome.IngestResponse != nil {
			t.Fatalf("expected FailOpen=true, ExitCode=1, and no stale ingestion when os.Remove fails, got %#v", outcome)
		}
	})

	t.Run("GitHub Checks 500 does not override authoritative server verdict", func(t *testing.T) {
		org := seedOrg(t, "qctl-gh-failopen")
		realRepoID := seedRepo(t, org.ID, "acme/gh-failopen")
		_, ciKey := seedAPIKey(t, org.ID, &realRepoID, "ci", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})

		ghBroken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"github down"}`))
		}))
		defer ghBroken.Close()

		reportPath := filepath.Join(t.TempDir(), "results.json")
		passJSON := fakePlaywrightReport(`{
			"title": "tests/ok.spec.ts",
			"file": "tests/ok.spec.ts",
			"suites": [{
				"title": "OK",
				"file": "tests/ok.spec.ts",
				"specs": [{
					"title": "passes",
					"file": "tests/ok.spec.ts",
					"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 25}]}]
				}]
			}]
		}`)
		script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, passJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       sharedEnv.server.URL,
			APIKey:       ciKey,
			RepoID:       realRepoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: false,
			APITimeout:   3 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
			GitHubChecks: runner.GitHubChecksConfig{
				Enabled:    true,
				APIURL:     ghBroken.URL,
				Token:      "ghs_stub",
				Repository: "acme/gh-failopen",
				HeadSHA:    "cafebabe",
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if outcome.ExitCode != 0 || outcome.FailOpen {
			t.Fatalf("expected authoritative ExitCode=0 and FailOpen=false even if GitHub Checks 500s, got %#v", outcome)
		}
		if outcome.CheckRunPublished {
			t.Fatalf("expected CheckRunPublished=false when GitHub API 500s")
		}
	})
}

func TestQCTL_CrossTenantRLSIsolation(t *testing.T) {
	// Invariant #21: Org A's qctl MUST NEVER read Org B's skip manifest or ingest runs into Org B.
	orgA := seedOrg(t, "qctl-org-a")
	orgB := seedOrg(t, "qctl-org-b")
	repoB := seedRepo(t, orgB.ID, "orgb/secret-repo")

	_, orgAKey := seedAPIKey(t, orgA.ID, nil, "orgA-ci", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})
	_, orgBAdmin := seedAPIKey(t, orgB.ID, nil, "orgB-admin", "user", []string{"quarantine:read", "quarantine:write", "quarantine:approve"})

	// Create a skip-mode quarantine in Org B.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", orgBAdmin, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoB,
		"enforcement_mode": "skip",
		"reason_summary":   "Org B private flake",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/secret.spec.ts",
			"describe_hierarchy": []string{"Secret"},
			"test_title":         "private test",
			"variant":            "*",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed org B quarantine: status=%d body=%s", resp.StatusCode, string(body))
	}

	argsCapturePath := filepath.Join(t.TempDir(), "captured-args.txt")
	reportPath := filepath.Join(t.TempDir(), "results.json")
	pwJSON := fakePlaywrightReport(`{
		"title": "tests/secret.spec.ts",
		"file": "tests/secret.spec.ts",
		"suites": [{
			"title": "Secret",
			"file": "tests/secret.spec.ts",
			"specs": [{
				"title": "private test",
				"file": "tests/secret.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "unexpected", "results": [{"status": "failed", "duration": 50, "error": {"message": "ExpectError: fail"}}]}]
			}]
		}]
	}`)
	script := writeHelperScript(t, fmt.Sprintf(`printf '%%s\n' "$@" > %q
cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 1`, argsCapturePath, pwJSON))

	var stdout, stderr bytes.Buffer
	outcome, err := runner.Execute(context.Background(), runner.Config{
		APIURL:       sharedEnv.server.URL,
		APIKey:       orgAKey,
		RepoID:       repoB, // Cross-tenant target!
		ReportFormat: "playwright-json",
		ReportPath:   reportPath,
		Suite:        "web-e2e",
		SkipManifest: true,
		APITimeout:   3 * time.Second,
		Command:      []string{script, "playwright", "test"},
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	// Org A MUST NOT receive Org B's manifest or ingest into Org B!
	if outcome.ManifestVersion != "" {
		t.Fatalf("Org A leaked Org B manifest_version: %q", outcome.ManifestVersion)
	}
	if outcome.IngestResponse != nil {
		t.Fatalf("Org A unexpectedly ingested run into Org B: %#v", outcome.IngestResponse)
	}
	if !outcome.FailOpen || outcome.ExitCode != 1 {
		t.Fatalf("expected FailOpen=true preserving native exit 1 on 404/403 cross-tenant rejection, got %#v", outcome)
	}

	// Verify Org B's secret spec name NEVER leaked into runner CLI arguments.
	capturedArgs, _ := os.ReadFile(argsCapturePath)
	if strings.Contains(string(capturedArgs), "private test") {
		t.Fatalf("Org B spec name leaked into Org A runner args: %s", string(capturedArgs))
	}

	// Verify zero test_runs were written for Org B by Org A using app_user + WithTenantTx (Invariants #2/#3).
	orgBCtx := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgB.ID,
		ActorID:   "verifier",
		ActorType: tenant.ActorTypeUser,
	})
	var runCount int
	if err := tenant.WithTenantTx(orgBCtx, sharedEnv.appPool, func(tx pgx.Tx) error {
		return tx.QueryRow(orgBCtx, `SELECT count(*) FROM test_runs WHERE repo_id = $1`, repoB).Scan(&runCount)
	}); err != nil {
		t.Fatalf("count org B runs via WithTenantTx: %v", err)
	}
	if runCount != 0 {
		t.Fatalf("expected 0 test_runs in Org B, got %d", runCount)
	}

	// Sanity reference to quarantine package to keep FilePath DTO contract verified.
	_ = quarantine.IngestResultItem{FilePath: "tests/secret.spec.ts"}
}

func TestQCTL_SecurityIsolationRepoBindingAndStrictClientError(t *testing.T) {
	org := seedOrg(t, "qctl-sec")
	repoID := seedRepo(t, org.ID, "acme/real-repo")
	_, ciKey := seedAPIKey(t, org.ID, &repoID, "ci-runner", "ci", []string{"quarantine:read", quarantine.ScopeRunsIngest})
	_, readOnlyKey := seedAPIKey(t, org.ID, &repoID, "readonly", "ci", []string{"quarantine:read"})

	passJSON := fakePlaywrightReport(`{
		"title": "tests/ok.spec.ts",
		"file": "tests/ok.spec.ts",
		"suites": [{
			"title": "OK",
			"file": "tests/ok.spec.ts",
			"specs": [{
				"title": "passes",
				"file": "tests/ok.spec.ts",
				"tests": [{"projectName": "chromium", "expectedStatus": "passed", "status": "expected", "results": [{"status": "passed", "duration": 25}]}]
			}]
		}]
	}`)

	t.Run("Child process does not inherit QUARANTINE_API_KEY or QUARANTINE_GITHUB_TOKEN", func(t *testing.T) {
		t.Setenv("QUARANTINE_API_KEY", "qtk_live_child_must_not_see")
		t.Setenv("QUARANTINE_GITHUB_TOKEN", "ghs_child_must_not_see")

		envDumpPath := filepath.Join(t.TempDir(), "child-env.txt")
		reportPath := filepath.Join(t.TempDir(), "results.json")
		script := writeHelperScript(t, fmt.Sprintf(`env > %q
cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, envDumpPath, passJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       sharedEnv.server.URL,
			APIKey:       ciKey,
			RepoID:       repoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			SkipManifest: false,
			APITimeout:   3 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil || outcome.ExitCode != 0 {
			t.Fatalf("unexpected failure: err=%v outcome=%#v", err, outcome)
		}
		childEnvBytes, err := os.ReadFile(envDumpPath)
		if err != nil {
			t.Fatalf("read child env: %v", err)
		}
		childEnv := string(childEnvBytes)
		if strings.Contains(childEnv, "QUARANTINE_API_KEY=") || strings.Contains(childEnv, "QUARANTINE_GITHUB_TOKEN=") {
			t.Fatalf("qctl secrets leaked into child process environment:\n%s", childEnv)
		}
	})

	t.Run("Mismatched GitHub repository blocks Check Run publication", func(t *testing.T) {
		ghCalled := false
		ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ghCalled = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 999})
		}))
		defer ghStub.Close()

		reportPath := filepath.Join(t.TempDir(), "results.json")
		script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, passJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:       sharedEnv.server.URL,
			APIKey:       ciKey,
			RepoID:       repoID,
			ReportFormat: "playwright-json",
			ReportPath:   reportPath,
			Suite:        "web-e2e",
			CommitSHA:    "deadbeef",
			SkipManifest: false,
			APITimeout:   3 * time.Second,
			Command:      []string{script},
			Stdout:       &stdout,
			Stderr:       &stderr,
			GitHubChecks: runner.GitHubChecksConfig{
				Enabled:    true,
				APIURL:     ghStub.URL,
				Token:      "ghs_stub",
				Repository: "acme/wrong-repo", // Mismatches platform's acme/real-repo!
				HeadSHA:    "deadbeef",
			},
		})
		if err != nil || outcome.ExitCode != 0 {
			t.Fatalf("unexpected failure: err=%v outcome=%#v", err, outcome)
		}
		if ghCalled || outcome.CheckRunPublished {
			t.Fatalf("Check Run MUST NOT be published when GitHub repo mismatches platform repo")
		}
	})

	t.Run("FailOnClientError fails closed on HTTP 403 refusal", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "results.json")
		script := writeHelperScript(t, fmt.Sprintf(`cat <<'EOF' > "$PLAYWRIGHT_JSON_OUTPUT_NAME"
%s
EOF
exit 0`, passJSON))

		var stdout, stderr bytes.Buffer
		outcome, err := runner.Execute(context.Background(), runner.Config{
			APIURL:            sharedEnv.server.URL,
			APIKey:            readOnlyKey, // Missing runs:ingest -> 403!
			RepoID:            repoID,
			ReportFormat:      "playwright-json",
			ReportPath:        reportPath,
			Suite:             "web-e2e",
			SkipManifest:      false,
			FailOnClientError: true,
			APITimeout:        3 * time.Second,
			Command:           []string{script},
			Stdout:            &stdout,
			Stderr:            &stderr,
		})
		if err != nil {
			t.Fatalf("unexpected fatal error: %v", err)
		}
		if outcome.FailOpen || outcome.ExitCode == 0 {
			t.Fatalf("expected FailOpen=false and non-zero ExitCode on 403 with FailOnClientError=true, got %#v", outcome)
		}
	})
}
