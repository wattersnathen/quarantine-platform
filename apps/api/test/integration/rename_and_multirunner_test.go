package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/packages/qctl/runner"
)

type stubGitHubPRAndDispatchServer struct {
	server *httptest.Server

	mu         sync.Mutex
	prFiles    map[string][]map[string]any // "owner/repo#42" -> GitHub PR files JSON objects
	dispatches []recordedDispatch
}

func newStubGitHubPRAndDispatchServer(t *testing.T) *stubGitHubPRAndDispatchServer {
	t.Helper()
	stub := &stubGitHubPRAndDispatchServer{
		prFiles: make(map[string][]map[string]any),
	}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// POST /repos/{owner}/{repo}/actions/workflows/{workflow}/dispatches
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/actions/workflows/") && strings.HasSuffix(r.URL.Path, "/dispatches") {
			var body struct {
				Ref    string            `json:"ref"`
				Inputs map[string]string `json:"inputs"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stub.mu.Lock()
			stub.dispatches = append(stub.dispatches, recordedDispatch{
				Path:   r.URL.Path,
				Ref:    body.Ref,
				Inputs: body.Inputs,
			})
			stub.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// GET /repos/{owner}/{repo}/pulls/{number}/files
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/") && strings.HasSuffix(r.URL.Path, "/files") {
			trimmed := strings.TrimPrefix(r.URL.Path, "/repos/")
			trimmed = strings.TrimSuffix(trimmed, "/files")
			// trimmed = "{owner}/{repo}/pulls/{number}"
			parts := strings.Split(trimmed, "/")
			if len(parts) == 4 && parts[2] == "pulls" {
				key := parts[0] + "/" + parts[1] + "#" + parts[3]
				stub.mu.Lock()
				files := stub.prFiles[key]
				stub.mu.Unlock()
				if files == nil {
					files = []map[string]any{}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(files)
				return
			}
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubGitHubPRAndDispatchServer) setPRFiles(repoFull string, prNumber int, files []map[string]any) {
	s.mu.Lock()
	s.prFiles[fmt.Sprintf("%s#%d", repoFull, prNumber)] = files
	s.mu.Unlock()
}

func (s *stubGitHubPRAndDispatchServer) listDispatches() []recordedDispatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedDispatch, len(s.dispatches))
	copy(out, s.dispatches)
	return out
}

type slice3BHarness struct {
	riverClient *river.Client[pgx.Tx]
	server      *httptest.Server
	ghStub      *stubGitHubPRAndDispatchServer
	cipher      secrets.Cipher
}

func newSlice3BHarness(t *testing.T, startWorkers bool) *slice3BHarness {
	t.Helper()
	ctx := context.Background()
	if _, err := sharedEnv.adminPool.Exec(ctx, `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	ghStub := newStubGitHubPRAndDispatchServer(t)

	rawKey := bytes.Repeat([]byte{0x3b}, 32)
	cipher, err := secrets.NewAESGCMCipher(rawKey, "v1")
	if err != nil {
		t.Fatalf("create AESGCMCipher: %v", err)
	}

	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.server.URL,
		Token:                 "test-gh-dispatch-token",
		AllowAnyOrgForTest:    true,
		AllowInsecureLoopback: true,
	})
	prClient := github.NewHTTPPullRequestClient(github.PullRequestClientConfig{
		BaseURL:               ghStub.server.URL,
		Token:                 "test-gh-pr-token",
		AllowAnyOrgForTest:    true,
		AllowInsecureLoopback: true,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     startWorkers,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewRiverClient: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	if startWorkers {
		if err := riverClient.Start(ctx); err != nil {
			t.Fatalf("riverClient.Start: %v", err)
		}
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = riverClient.Stop(stopCtx)
		})
	}

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		PullRequestClient:                prClient,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	return &slice3BHarness{
		riverClient: riverClient,
		server:      srv,
		ghStub:      ghStub,
		cipher:      cipher,
	}
}

func (h *slice3BHarness) doJSON(t *testing.T, method, path, bearer string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, respBytes
}

func signGitHubWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestRenameMigrationPreservesQuarantineCollisionSafetyAndCrossTenantRLS(t *testing.T) {
	h := newSlice3BHarness(t, false)

	orgA := seedOrg(t, "rename-a")
	orgB := seedOrg(t, "rename-b")
	repoA := seedRepo(t, orgA.ID, "acme/rename-web")
	repoA2 := seedRepo(t, orgA.ID, "acme/rename-other")
	_ = seedRepo(t, orgB.ID, "beta/rename-web")

	_, userKeyA := seedAPIKey(t, orgA.ID, nil, "user-a", "user", []string{
		"repos:read", "repos:write", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})
	_, ingestOnlyKeyA := seedAPIKey(t, orgA.ID, &repoA, "ci-ingest-only-a", "ci", []string{
		"runs:ingest", "quarantine:read",
	})
	_, repoScopedKeyA2 := seedAPIKey(t, orgA.ID, &repoA2, "ci-a2", "ci", []string{
		"specs:migrate", "runs:ingest", "quarantine:read",
	})
	_, userKeyB := seedAPIKey(t, orgB.ID, nil, "user-b", "user", []string{
		"repos:read", "repos:write", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})

	// 1. Seed active QUARANTINED spec at tests/old/checkout.spec.ts with bound Stage 1 signature.
	resp, raw := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky checkout confirmation timeout",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/old/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "renders receipt",
			"variant":            "chromium",
		},
		"failure": map[string]any{
			"error_type":     "TimeoutError",
			"error_message":  "locator.click: Timeout 30000ms exceeded on [data-testid='pay-btn']",
			"stack_trace":    "TimeoutError: locator.click\n    at CheckoutPage.pay (tests/old/checkout.spec.ts:42:11)",
			"failed_locator": "[data-testid='pay-btn']",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine status=%d body=%s", resp.StatusCode, string(raw))
	}
	var qDetail struct {
		ID         uuid.UUID `json:"id"`
		TestSpecID uuid.UUID `json:"test_spec_id"`
		TestKey    string    `json:"test_key"`
	}
	if err := json.Unmarshal(raw, &qDetail); err != nil {
		t.Fatalf("decode quarantine detail: %v", err)
	}

	// 2. Simulate CI running on a PR branch BEFORE rename migration: creates a HEALTHY row at tests/new/checkout.spec.ts.
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", userKeyA, map[string]any{
		"repo_id": repoA,
		"branch":  "feature/move-checkout-spec",
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/new/checkout.spec.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders receipt",
				"variant":            "chromium",
				"raw_outcome":        "passed",
				"duration_ms":        120,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest colliding healthy spec status=%d body=%s", resp.StatusCode, string(raw))
	}

	// 3. Negative Cross-Tenant RLS, Scope Separation (Arch Major #4), & Repo-Scope checks BEFORE migration.
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), ingestOnlyKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/old/checkout.spec.ts", "new_path": "tests/new/checkout.spec.ts"},
		},
		"source": "git_diff_cli",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected runs:ingest-only CI key to be denied rename migration with 403, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyB, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/old/checkout.spec.ts", "new_path": "tests/new/checkout.spec.ts"},
		},
		"source": "api",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected Org B cross-tenant rename POST to fail with 404, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), repoScopedKeyA2, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/old/checkout.spec.ts", "new_path": "tests/new/checkout.spec.ts"},
		},
		"source": "git_diff_cli",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected wrong-repo scoped CI key to fail with 403, got %d", resp.StatusCode)
	}

	// 4. Migrate rename via POST /api/v1/repos/{repoA}/renames.
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "./tests/old/checkout.spec.ts", "new_path": "tests/new/checkout.spec.ts"},
		},
		"commit_sha": "deadbeef01",
		"pr_number":  17,
		"source":     "git_diff_cli",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("migrate renames status=%d body=%s", resp.StatusCode, string(raw))
	}
	var migResp struct {
		Migrated []struct {
			TestSpecID       uuid.UUID  `json:"test_spec_id"`
			SupersededSpecID *uuid.UUID `json:"superseded_spec_id"`
			OldFilePath      string     `json:"old_file_path"`
			NewFilePath      string     `json:"new_file_path"`
			OldTestKey       string     `json:"old_test_key"`
			NewTestKey       string     `json:"new_test_key"`
			Source           string     `json:"source"`
		} `json:"migrated"`
		Skipped   []any `json:"skipped"`
		Conflicts []any `json:"conflicts"`
	}
	if err := json.Unmarshal(raw, &migResp); err != nil {
		t.Fatalf("decode migrate response: %v", err)
	}
	if len(migResp.Migrated) != 1 || len(migResp.Conflicts) != 0 {
		t.Fatalf("expected 1 migrated, 0 conflicts, got %+v", migResp)
	}
	m := migResp.Migrated[0]
	if m.TestSpecID != qDetail.TestSpecID {
		t.Fatalf("expected preserved test_spec_id %s, got %s", qDetail.TestSpecID, m.TestSpecID)
	}
	if m.SupersededSpecID == nil || *m.SupersededSpecID == uuid.Nil {
		t.Fatalf("expected colliding HEALTHY spec to be superseded (not deleted per Invariant #10)")
	}
	if m.OldTestKey != qDetail.TestKey || m.NewTestKey == qDetail.TestKey {
		t.Fatalf("expected server-recomputed new_test_key != old_test_key, got old=%s new=%s", m.OldTestKey, m.NewTestKey)
	}

	// Verify GET /api/v1/repos/{repoA}/renames returns audit entry for Org A and 404 for Org B.
	resp, raw = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list renames status=%d body=%s", resp.StatusCode, string(raw))
	}
	var listResp struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(raw, &listResp)
	if len(listResp.Items) != 1 {
		t.Fatalf("expected 1 rename audit item, got %d", len(listResp.Items))
	}
	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected Org B GET renames to fail with 404, got %d", resp.StatusCode)
	}

	// 5. Subsequent failing CI run at the NEW path (with stack_trace now pointing to tests/new/checkout.spec.ts!)
	// MUST STILL be masked as QUARANTINED_KNOWN (ci_verdict=pass) via renamed alias signature (Regression Inline #7)!
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", userKeyA, map[string]any{
		"repo_id": repoA,
		"branch":  "main",
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/new/checkout.spec.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders receipt",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"duration_ms":        500,
				"error_type":         "TimeoutError",
				"error_message":      "locator.click: Timeout 30000ms exceeded on [data-testid='pay-btn']",
				"stack_trace":        "TimeoutError: locator.click\n    at CheckoutPage.pay (tests/new/checkout.spec.ts:42:11)",
				"failed_locator":     "[data-testid='pay-btn']",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest post-rename failure status=%d body=%s", resp.StatusCode, string(raw))
	}
	var ingestResp struct {
		CIVerdict string `json:"ci_verdict"`
		Results   []struct {
			EffectiveOutcome string `json:"effective_outcome"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &ingestResp)
	if ingestResp.CIVerdict != "pass" || len(ingestResp.Results) != 1 || ingestResp.Results[0].EffectiveOutcome != "QUARANTINED_KNOWN" {
		t.Fatalf("expected QUARANTINED_KNOWN + pass after rename, got verdict=%s results=%+v", ingestResp.CIVerdict, ingestResp.Results)
	}

	// 6. Active-on-active conflict safety: quarantining a second path and trying to rename onto it reports conflict without data loss.
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Already quarantined at target path",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/conflict/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "renders receipt",
			"variant":            "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "another error",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create second quarantine status=%d body=%s", resp.StatusCode, string(raw))
	}
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/new/checkout.spec.ts", "new_path": "tests/conflict/checkout.spec.ts"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("conflict rename status=%d body=%s", resp.StatusCode, string(raw))
	}
	var conflictResp struct {
		Migrated  []any `json:"migrated"`
		Conflicts []any `json:"conflicts"`
	}
	_ = json.Unmarshal(raw, &conflictResp)
	if len(conflictResp.Migrated) != 0 || len(conflictResp.Conflicts) != 1 {
		t.Fatalf("expected 0 migrated and 1 conflict when both paths have active quarantines, got %+v", conflictResp)
	}

	// 7. Regression H3: Simultaneous chained renames (a->b, b->c) and swaps (b<->c) migrate atomically
	// without double-migrating or violating UNIQUE (org_id, test_key).
	createQ := func(filePath, title string) uuid.UUID {
		r, b := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
			"action":           "quarantine",
			"repo_id":          repoA,
			"enforcement_mode": "soft_fail",
			"reason_summary":   "chain test " + title,
			"identity": map[string]any{
				"suite":      "web-e2e",
				"file_path":  filePath,
				"test_title": title,
				"variant":    "chromium",
			},
			"failure": map[string]any{
				"error_type":    "Error",
				"error_message": "boom " + title,
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("seed quarantine %s status=%d body=%s", filePath, r.StatusCode, string(b))
		}
		var d struct {
			ID uuid.UUID `json:"id"`
		}
		_ = json.Unmarshal(b, &d)
		return d.ID
	}
	// Use identical test_title/suite/variant across chain & swap fixtures (Regression Inline #8)
	// so destination test_keys genuinely collide and exercise two-phase key staging!
	qChainA := createQ("tests/chain/a.spec.ts", "shared chain title")
	qChainB := createQ("tests/chain/b.spec.ts", "shared chain title")

	// Chain: a -> b, b -> c (simultaneous)
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/chain/a.spec.ts", "new_path": "tests/chain/b.spec.ts"},
			{"old_path": "tests/chain/b.spec.ts", "new_path": "tests/chain/c.spec.ts"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chained rename status=%d body=%s", resp.StatusCode, string(raw))
	}
	var chainResp struct {
		Migrated  []any `json:"migrated"`
		Conflicts []any `json:"conflicts"`
	}
	_ = json.Unmarshal(raw, &chainResp)
	if len(chainResp.Migrated) != 2 || len(chainResp.Conflicts) != 0 {
		t.Fatalf("expected 2 migrated and 0 conflicts on chained rename, got %+v body=%s", chainResp, string(raw))
	}
	checkPath := func(qID uuid.UUID, wantPath string) {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qID), userKeyA, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("get quarantine %s status=%d", qID, r.StatusCode)
		}
		var d struct {
			FilePath string `json:"file_path"`
		}
		_ = json.Unmarshal(b, &d)
		if d.FilePath != wantPath {
			t.Fatalf("expected quarantine %s file_path=%q, got %q", qID, wantPath, d.FilePath)
		}
	}
	checkPath(qChainA, "tests/chain/b.spec.ts")
	checkPath(qChainB, "tests/chain/c.spec.ts")

	// Swap: b <-> c (simultaneous, colliding keys)
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/chain/b.spec.ts", "new_path": "tests/chain/c.spec.ts"},
			{"old_path": "tests/chain/c.spec.ts", "new_path": "tests/chain/b.spec.ts"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("swap rename status=%d body=%s", resp.StatusCode, string(raw))
	}
	checkPath(qChainA, "tests/chain/c.spec.ts")
	checkPath(qChainB, "tests/chain/b.spec.ts")

	// Regression Inline #6: Fixed-point pruning on 3-hop blocked chain [b1->b2, b2->b3, b3->b4]
	// where b4 is active and nonmoving MUST prune all 3 without rolling back on UNIQUE violation.
	_ = createQ("tests/blocked/b1.spec.ts", "blocked chain title")
	_ = createQ("tests/blocked/b2.spec.ts", "blocked chain title")
	_ = createQ("tests/blocked/b3.spec.ts", "blocked chain title")
	_ = createQ("tests/blocked/b4.spec.ts", "blocked chain title")
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/blocked/b1.spec.ts", "new_path": "tests/blocked/b2.spec.ts"},
			{"old_path": "tests/blocked/b2.spec.ts", "new_path": "tests/blocked/b3.spec.ts"},
			{"old_path": "tests/blocked/b3.spec.ts", "new_path": "tests/blocked/b4.spec.ts"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("blocked 3-hop chain status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &chainResp)
	if len(chainResp.Migrated) != 0 || len(chainResp.Conflicts) != 3 {
		t.Fatalf("expected 0 migrated and 3 conflicts on blocked 3-hop chain, got %+v body=%s", chainResp, string(raw))
	}

	// Regression Inline #9: path_prefixes strips Playwright testDir prefix ("tests") cleanly.
	qPlaywrightRel := createQ("pw-old.spec.ts", "playwright testDir relative")
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/pw-old.spec.ts", "new_path": "tests/pw-new.spec.ts"},
		},
		"path_prefixes": []string{"tests"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("path_prefixes rename status=%d body=%s", resp.StatusCode, string(raw))
	}
	checkPath(qPlaywrightRel, "pw-new.spec.ts")

	// Regression H3: Renaming an active quarantined spec onto a previously RETIRED target supersedes the RETIRED row cleanly.
	qRet := createQ("tests/retired/target.spec.ts", "same title")
	resp, raw = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", qRet), userKeyA, map[string]any{
		"target_state": "RETIRED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retire target spec status=%d body=%s", resp.StatusCode, string(raw))
	}
	qActiveSrc := createQ("tests/retired/source.spec.ts", "same title")
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/renames", repoA), userKeyA, map[string]any{
		"renames": []map[string]string{
			{"old_path": "tests/retired/source.spec.ts", "new_path": "tests/retired/target.spec.ts"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename onto retired target status=%d body=%s", resp.StatusCode, string(raw))
	}
	checkPath(qActiveSrc, "tests/retired/target.spec.ts")
}

func TestGitHubPRMergeWebhook_RenamesBurnInAndCrossTenantSecurity(t *testing.T) {
	h := newSlice3BHarness(t, true)

	orgA := seedOrg(t, "ghwh-a")
	orgB := seedOrg(t, "ghwh-b")

	installA := allocInstallID()
	installB := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, installA, "acme", []string{"acme/web-e2e"})
	seedGitHubInstallation(t, orgB.ID, installB, "beta", []string{"beta/web-e2e"})

	repoA := seedBoundRepoWithPolicy(t, orgA.ID, installA, "acme/web-e2e", `{"burn_in_runs": 2}`)
	_ = seedBoundRepoWithPolicy(t, orgB.ID, installB, "beta/web-e2e", `{"burn_in_runs": 2}`)

	_, userKeyA := seedAPIKey(t, orgA.ID, nil, "user-a", "user", []string{
		"repos:read", "repos:write", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})
	_, userKeyB := seedAPIKey(t, orgB.ID, nil, "user-b", "user", []string{
		"repos:read", "repos:write", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})

	// Configure per-tenant GitHub webhook integration for Org A and Org B.
	extTenantA := strconv.FormatInt(installA, 10)
	extTenantB := strconv.FormatInt(installB, 10)
	secretA := "gh-webhook-secret-org-a-super-secret"
	secretB := "gh-webhook-secret-org-b-super-secret"

	// Regression H1 (CWE-862 anti-squatting): Org B MUST NOT be able to register Org A's GitHub installation_id.
	resp, raw := h.doJSON(t, http.MethodPut, "/api/v1/integrations/github", userKeyB, map[string]any{
		"external_tenant_id": extTenantA,
		"credentials":        map[string]string{"webhook_secret": "squatter-secret"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Org B squatting Org A installation_id to fail 403, got %d body=%s", resp.StatusCode, string(raw))
	}

	resp, raw = h.doJSON(t, http.MethodPut, "/api/v1/integrations/github", userKeyA, map[string]any{
		"external_tenant_id": extTenantA,
		"credentials":        map[string]string{"webhook_secret": secretA},
		"settings": map[string]any{
			"auto_migrate_renames":          true,
			"auto_burn_in_on_pr_merge":      true,
			"trigger_burn_in_on_spec_touch": true,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure github integration orgA status=%d body=%s", resp.StatusCode, string(raw))
	}
	resp, raw = h.doJSON(t, http.MethodPut, "/api/v1/integrations/github", userKeyB, map[string]any{
		"external_tenant_id": extTenantB,
		"credentials":        map[string]string{"webhook_secret": secretB},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure github integration orgB status=%d body=%s", resp.StatusCode, string(raw))
	}

	// Seed Spec 1 (renamed + linked fix PR #42) and Spec 2 (modified in PR #42) in Org A.
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Cart flake fixed in PR #42",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/legacy/cart.spec.ts",
			"test_title": "adds item to cart",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "cart spinner timeout",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine 1 status=%d body=%s", resp.StatusCode, string(raw))
	}
	var q1 struct {
		ID         uuid.UUID `json:"id"`
		TestSpecID uuid.UUID `json:"test_spec_id"`
	}
	_ = json.Unmarshal(raw, &q1)

	// Link fix_pr_url on Spec 1 via PATCH /api/v1/quarantines/{id} with a trailing slash (Regression H4:
	// verify canonicalization strips trailing slash so PR #42 merge webhook matches cleanly).
	resp, raw = h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", q1.ID), userKeyA, map[string]any{
		"fix_pr_url": "https://github.com/acme/web-e2e/pull/42/",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch fix_pr_url status=%d body=%s", resp.StatusCode, string(raw))
	}
	var patchedQ1 struct {
		FixPRURL string `json:"fix_pr_url"`
	}
	_ = json.Unmarshal(raw, &patchedQ1)
	if patchedQ1.FixPRURL != "https://github.com/acme/web-e2e/pull/42" {
		t.Fatalf("expected canonical fix_pr_url without trailing slash, got %q", patchedQ1.FixPRURL)
	}

	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Invoice flake modified in PR #42",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/payments/invoice.spec.ts",
			"test_title": "downloads pdf",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "Error",
			"error_message": "pdf download timeout",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine 2 status=%d body=%s", resp.StatusCode, string(raw))
	}
	var q2 struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(raw, &q2)

	// Configure stub GitHub PR #42 files (1 rename + 1 modified spec).
	h.ghStub.setPRFiles("acme/web-e2e", 42, []map[string]any{
		{
			"status":            "renamed",
			"previous_filename": "tests/legacy/cart.spec.ts",
			"filename":          "tests/checkout/cart.spec.ts",
		},
		{
			"status":   "modified",
			"filename": "tests/payments/invoice.spec.ts",
		},
	})

	postWebhook := func(path, secret, eventType, deliveryID string, payload map[string]any) (*http.Response, []byte) {
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, h.server.URL+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", eventType)
		req.Header.Set("X-GitHub-Delivery", deliveryID)
		if secret != "" {
			req.Header.Set("X-Hub-Signature-256", signGitHubWebhookBody(secret, body))
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post github webhook: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	mergedPRPayload := map[string]any{
		"action": "closed",
		"number": 42,
		"installation": map[string]any{
			"id": installA,
		},
		"repository": map[string]any{
			"full_name": "acme/web-e2e",
		},
		"pull_request": map[string]any{
			"number":           42,
			"merged":           true,
			"merge_commit_sha": "abc1234567890",
			"html_url":         "https://github.com/acme/web-e2e/pull/42",
			"base": map[string]any{
				"ref": "main",
			},
		},
	}

	// Negative security check #1: invalid HMAC signature MUST fail 401 BEFORE parsing (Invariant #19).
	resp, _ = postWebhook("/api/v1/webhooks/github/"+extTenantA, "wrong-secret", "pull_request", "deliv-bad", mergedPRPayload)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad GitHub HMAC signature, got %d", resp.StatusCode)
	}

	// Negative security check #2: Org B signing a webhook targeting Org A's repo MUST NOT affect Org A (Invariant #21).
	crossTenantPayload := map[string]any{
		"action":       "closed",
		"number":       42,
		"installation": map[string]any{"id": installB},
		"repository":   map[string]any{"full_name": "acme/web-e2e"},
		"pull_request": map[string]any{
			"number":           42,
			"merged":           true,
			"merge_commit_sha": "abc1234567890",
			"html_url":         "https://github.com/acme/web-e2e/pull/42",
			"base":             map[string]any{"ref": "main"},
		},
	}
	resp, raw = postWebhook("/api/v1/webhooks/github/"+extTenantB, secretB, "pull_request", "deliv-cross-tenant", crossTenantPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ignored for cross-tenant repo webhook, got %d body=%s", resp.StatusCode, string(raw))
	}
	var whIgnored struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(raw, &whIgnored)
	if whIgnored.Action != "ignored" {
		t.Fatalf("expected cross-tenant webhook action=ignored, got %q", whIgnored.Action)
	}

	// Negative check #3: non-merged PR (merged: false) is ignored.
	unmergedPayload := map[string]any{
		"action":       "closed",
		"number":       42,
		"installation": map[string]any{"id": installA},
		"repository":   map[string]any{"full_name": "acme/web-e2e"},
		"pull_request": map[string]any{
			"number": 42,
			"merged": false,
			"base":   map[string]any{"ref": "main"},
		},
	}
	resp, raw = postWebhook("/api/v1/webhooks/github/"+extTenantA, secretA, "pull_request", "deliv-unmerged", unmergedPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unmerged PR webhook status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &whIgnored)
	if whIgnored.Action != "ignored" {
		t.Fatalf("expected unmerged PR action=ignored, got %q", whIgnored.Action)
	}

	// Happy path: valid signed merged PR #42 targeting main.
	resp, raw = postWebhook("/api/v1/webhooks/github/"+extTenantA, secretA, "pull_request", "deliv-42", mergedPRPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("merged PR webhook status=%d body=%s", resp.StatusCode, string(raw))
	}
	var whResp struct {
		Action         string `json:"action"`
		MigratedSpecs  int    `json:"migrated_specs"`
		BurnInEnqueued []struct {
			QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
			RerunJobID         uuid.UUID `json:"rerun_job_id"`
			MatchReason        string    `json:"match_reason"`
		} `json:"burn_in_enqueued"`
	}
	if err := json.Unmarshal(raw, &whResp); err != nil {
		t.Fatalf("decode github webhook resp: %v", err)
	}
	if whResp.Action != "processed" || whResp.MigratedSpecs != 1 || len(whResp.BurnInEnqueued) != 2 {
		t.Fatalf("expected processed + 1 migrated + 2 burn-ins, got %+v", whResp)
	}

	// Verify both records transitioned to CANDIDATE_RECOVERY (NEVER directly to HEALTHY!) and Spec 1's path migrated.
	resp, raw = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", q1.ID), userKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get q1 status=%d body=%s", resp.StatusCode, string(raw))
	}
	var q1After struct {
		Status   string `json:"status"`
		FilePath string `json:"file_path"`
	}
	_ = json.Unmarshal(raw, &q1After)
	if q1After.Status != "CANDIDATE_RECOVERY" {
		t.Fatalf("expected q1 in CANDIDATE_RECOVERY (never directly HEALTHY), got %s", q1After.Status)
	}
	if q1After.FilePath != "tests/checkout/cart.spec.ts" {
		t.Fatalf("expected q1 file_path migrated to tests/checkout/cart.spec.ts, got %q", q1After.FilePath)
	}

	// Wait for River DispatchRerunWorker to dispatch both BURN_IN workflow_dispatches to stub GitHub.
	waitForCondition(t, 10*time.Second, "2 GitHub workflow_dispatches for PR-merge burn-in", func() bool {
		return len(h.ghStub.listDispatches()) >= 2
	})
	dispatches := h.ghStub.listDispatches()
	foundMigratedPath := false
	for _, d := range dispatches {
		if d.Inputs["mode"] == "BURN_IN" && d.Inputs["spec_file"] == "tests/checkout/cart.spec.ts" {
			foundMigratedPath = true
		}
	}
	if !foundMigratedPath {
		t.Fatalf("expected BURN_IN dispatch with migrated spec_file tests/checkout/cart.spec.ts, got %+v", dispatches)
	}

	// Idempotency / replay check (Invariant #24): replaying deliv-42 returns duplicate_ignored.
	resp, raw = postWebhook("/api/v1/webhooks/github/"+extTenantA, secretA, "pull_request", "deliv-42", mergedPRPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay webhook status=%d body=%s", resp.StatusCode, string(raw))
	}
	var replayResp struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(raw, &replayResp)
	if replayResp.Action != "duplicate_ignored" {
		t.Fatalf("expected duplicate_ignored on replay, got %q", replayResp.Action)
	}

	// Complete the PR-merge Burn-In loop for Spec 1 (2/2 clean passes -> PROPOSED_UNQUARANTINE).
	var q1RerunID uuid.UUID
	for _, item := range whResp.BurnInEnqueued {
		if item.QuarantineRecordID == q1.ID {
			q1RerunID = item.RerunJobID
		}
	}
	for i := 1; i <= 2; i++ {
		resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", userKeyA, map[string]any{
			"repo_id":             repoA,
			"run_type":            "burn_in",
			"branch":              "main",
			"rerun_job_id":        q1RerunID,
			"rerun_execution_key": fmt.Sprintf("shard-%d", i),
			"observations": []map[string]any{
				{
					"suite":       "web-e2e",
					"file_path":   "tests/checkout/cart.spec.ts",
					"test_title":  "adds item to cart",
					"variant":     "chromium",
					"raw_outcome": "passed",
					"duration_ms": 95,
				},
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("burn-in pass %d status=%d body=%s", i, resp.StatusCode, string(raw))
		}
	}
	resp, raw = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", q1.ID), userKeyA, nil)
	_ = json.Unmarshal(raw, &q1After)
	if q1After.Status != "PROPOSED_UNQUARANTINE" {
		t.Fatalf("expected q1 to reach PROPOSED_UNQUARANTINE after 2/2 burn-in passes, got %s", q1After.Status)
	}

	// Regression Inline #3 (Arch Major #1): Drift link_fix_pr with trigger_burn_in=false MUST persist
	// fix_pr_url on quarantine_records across transitionRecordSystemTx so PR merge triggers Burn-In
	// even when the merged PR does NOT modify the spec file itself.
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Drift fix PR test",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/drift/fixpr.spec.ts",
			"test_title": "handles drift fix PR",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "Error",
			"error_message": "original drift baseline error",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create drift quarantine status=%d body=%s", resp.StatusCode, string(raw))
	}
	var qDrift struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(raw, &qDrift)

	// Ingest a new failure signature to create a Stage 2 drift incident (unconfigured LLM flags UNCERTAIN -> OPEN incident).
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", userKeyA, map[string]any{
		"repo_id": repoA,
		"branch":  "main",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/drift/fixpr.spec.ts",
				"test_title":    "handles drift fix PR",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"duration_ms":   200,
				"error_type":    "TypeError",
				"error_message": "completely different failure signature",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest drift failure status=%d body=%s", resp.StatusCode, string(raw))
	}
	var driftIncID uuid.UUID
	waitForCondition(t, 10*time.Second, "drift incident created for qDrift", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/drift", qDrift.ID), userKeyA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []struct {
				ID uuid.UUID `json:"id"`
			} `json:"items"`
		}
		_ = json.Unmarshal(b, &list)
		if len(list.Items) > 0 {
			driftIncID = list.Items[0].ID
			return true
		}
		return false
	})

	// Resolve drift via link_fix_pr with trigger_burn_in=false (PR #99 touches only app code, not spec file).
	triggerFalse := false
	resp, raw = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/drift/%s/resolve", qDrift.ID, driftIncID), userKeyA, map[string]any{
		"action":          "link_fix_pr",
		"notes":           "Fixed in app handler PR #99",
		"fix_pr_url":      "https://github.com/acme/web-e2e/pull/99",
		"trigger_burn_in": triggerFalse,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve drift link_fix_pr status=%d body=%s", resp.StatusCode, string(raw))
	}

	// Verify quarantine_records.fix_pr_url was NOT overwritten back to "" by transitionRecordSystemTx!
	resp, raw = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qDrift.ID), userKeyA, nil)
	var qDriftAfter struct {
		Status   string `json:"status"`
		FixPRURL string `json:"fix_pr_url"`
	}
	_ = json.Unmarshal(raw, &qDriftAfter)
	if qDriftAfter.Status != "CANDIDATE_RECOVERY" || qDriftAfter.FixPRURL != "https://github.com/acme/web-e2e/pull/99" {
		t.Fatalf("expected CANDIDATE_RECOVERY with preserved fix_pr_url, got %+v", qDriftAfter)
	}

	// Merge PR #99 touching ONLY src/app.ts (not tests/drift/fixpr.spec.ts) -> MUST trigger linked_fix_pr Burn-In!
	h.ghStub.setPRFiles("acme/web-e2e", 99, []map[string]any{
		{"status": "modified", "filename": "src/app.ts"},
	})
	pr99Payload := map[string]any{
		"action":       "closed",
		"number":       99,
		"installation": map[string]any{"id": installA},
		"repository":   map[string]any{"full_name": "acme/web-e2e"},
		"pull_request": map[string]any{
			"number":           99,
			"merged":           true,
			"merge_commit_sha": "def9999",
			"html_url":         "https://github.com/acme/web-e2e/pull/99",
			"base":             map[string]any{"ref": "main"},
		},
	}
	resp, raw = postWebhook("/api/v1/webhooks/github/"+extTenantA, secretA, "pull_request", "deliv-99", pr99Payload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PR #99 webhook status=%d body=%s", resp.StatusCode, string(raw))
	}
	var pr99Resp struct {
		Action         string `json:"action"`
		BurnInEnqueued []struct {
			QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
			MatchReason        string    `json:"match_reason"`
		} `json:"burn_in_enqueued"`
	}
	_ = json.Unmarshal(raw, &pr99Resp)
	if pr99Resp.Action != "processed" || len(pr99Resp.BurnInEnqueued) != 1 || pr99Resp.BurnInEnqueued[0].QuarantineRecordID != qDrift.ID || pr99Resp.BurnInEnqueued[0].MatchReason != "linked_fix_pr" {
		t.Fatalf("expected PR #99 merge to enqueue linked_fix_pr Burn-In for qDrift, got %+v body=%s", pr99Resp, string(raw))
	}
}

func TestMultiRunnerParsersAndQCTLMigrateRenames(t *testing.T) {
	h := newSlice3BHarness(t, false)

	orgA := seedOrg(t, "multi-a")
	repoA := seedRepo(t, orgA.ID, "acme/polyglot-tests")
	_, userKeyA := seedAPIKey(t, orgA.ID, nil, "user-a", "user", []string{
		"repos:read", "repos:write", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})
	_, ciKeyA := seedAPIKey(t, orgA.ID, &repoA, "ci-a", "ci", []string{
		"runs:ingest", "quarantine:read", "specs:migrate",
	})

	// 1. CTRF ingestion + quarantine masking + pass identity stability.
	ctrfFail := `{
		"results": {
			"tool": {"name": "vitest"},
			"summary": {"tests": 2, "passed": 1, "failed": 1, "pending": 0, "skipped": 0, "other": 0},
			"tests": [
				{
					"name": "calculates tax",
					"status": "passed",
					"duration": 15,
					"filePath": "src/billing.test.ts",
					"suite": ["Billing"]
				},
				{
					"name": "handles retry timeout",
					"status": "failed",
					"duration": 310,
					"filePath": "src/billing.test.ts",
					"suite": ["Billing"],
					"browser": "node",
					"retries": 1,
					"message": "AssertionError: expected 200 to equal 503",
					"trace": "AssertionError: expected 200 to equal 503\n    at src/billing.test.ts:88:12"
				}
			]
		}
	}`
	resp, raw := h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "unit",
		"report_format": "ctrf",
		"raw_report":    ctrfFail,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest ctrf fail status=%d body=%s", resp.StatusCode, string(raw))
	}
	var ctrfResp struct {
		CIVerdict string `json:"ci_verdict"`
		Results   []struct {
			TestSpecID       uuid.UUID `json:"test_spec_id"`
			EffectiveOutcome string    `json:"effective_outcome"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &ctrfResp)
	if ctrfResp.CIVerdict != "fail" || len(ctrfResp.Results) != 2 {
		t.Fatalf("expected ctrf fail with 2 results, got %+v", ctrfResp)
	}
	var failingCTRFSpec uuid.UUID
	for _, r := range ctrfResp.Results {
		if r.EffectiveOutcome == "UNQUARANTINED_FAILURE" {
			failingCTRFSpec = r.TestSpecID
		}
	}
	if failingCTRFSpec == uuid.Nil {
		t.Fatalf("expected one UNQUARANTINED_FAILURE in ctrf results")
	}

	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"test_spec_id":     failingCTRFSpec,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "CTRF flaky billing retry",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "AssertionError: expected 200 to equal 503",
			"stack_trace":   "AssertionError: expected 200 to equal 503\n    at src/billing.test.ts:88:12",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine ctrf spec status=%d body=%s", resp.StatusCode, string(raw))
	}

	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "unit",
		"report_format": "ctrf",
		"raw_report":    ctrfFail,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("re-ingest ctrf status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &ctrfResp)
	if ctrfResp.CIVerdict != "pass" {
		t.Fatalf("expected quarantined ctrf failure to produce ci_verdict=pass, got %s", ctrfResp.CIVerdict)
	}

	// 2. go-test-json ingestion: subtest failure masks cleanly without parent rollup blocking CI,
	// and pass/fail produce identical test_key so consecutive_passes increments.
	goTestFail := strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/app/billing","Test":"TestCheckout"}`,
		`{"Action":"run","Package":"github.com/acme/app/billing","Test":"TestCheckout/renders_receipt"}`,
		`{"Action":"output","Package":"github.com/acme/app/billing","Test":"TestCheckout/renders_receipt","Output":"    checkout_test.go:42: expected 200, got 500\n"}`,
		`{"Action":"fail","Package":"github.com/acme/app/billing","Test":"TestCheckout/renders_receipt","Elapsed":0.15}`,
		`{"Action":"output","Package":"github.com/acme/app/billing","Test":"TestCheckout","Output":"--- FAIL: TestCheckout (0.15s)\n"}`,
		`{"Action":"fail","Package":"github.com/acme/app/billing","Test":"TestCheckout","Elapsed":0.15}`,
		`{"Action":"fail","Package":"github.com/acme/app/billing","Elapsed":0.20}`,
	}, "\n")
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "go-unit",
		"report_format": "go-test-json",
		"raw_report":    goTestFail,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest go-test-json fail status=%d body=%s", resp.StatusCode, string(raw))
	}
	var goResp struct {
		CIVerdict string `json:"ci_verdict"`
		Results   []struct {
			TestSpecID       uuid.UUID `json:"test_spec_id"`
			TestKey          string    `json:"test_key"`
			EffectiveOutcome string    `json:"effective_outcome"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &goResp)
	if goResp.CIVerdict != "fail" || len(goResp.Results) != 1 {
		t.Fatalf("expected 1 leaf subtest result (parent rollup omitted) with fail verdict, got %+v", goResp)
	}
	goSubSpecID := goResp.Results[0].TestSpecID
	goSubKey := goResp.Results[0].TestKey

	// Quarantine the failing subtest and verify re-ingesting the same go-test-json stream passes!
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", userKeyA, map[string]any{
		"action":           "quarantine",
		"test_spec_id":     goSubSpecID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky Go subtest",
		"failure": map[string]any{
			"error_type":    "GoTestFailure",
			"error_message": "checkout_test.go:42: expected 200, got 500",
			"stack_trace":   "checkout_test.go:42: expected 200, got 500",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine go subtest status=%d body=%s", resp.StatusCode, string(raw))
	}
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "go-unit",
		"report_format": "go-test-json",
		"raw_report":    goTestFail,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("re-ingest go-test-json status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &goResp)
	if goResp.CIVerdict != "pass" {
		t.Fatalf("expected quarantined go subtest to produce ci_verdict=pass, got %s", goResp.CIVerdict)
	}

	// Passing go-test-json run MUST produce the exact same test_key (stable across pass & fail).
	goTestPass := strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/app/billing","Test":"TestCheckout"}`,
		`{"Action":"run","Package":"github.com/acme/app/billing","Test":"TestCheckout/renders_receipt"}`,
		`{"Action":"pass","Package":"github.com/acme/app/billing","Test":"TestCheckout/renders_receipt","Elapsed":0.05}`,
		`{"Action":"pass","Package":"github.com/acme/app/billing","Test":"TestCheckout","Elapsed":0.05}`,
		`{"Action":"pass","Package":"github.com/acme/app/billing","Elapsed":0.06}`,
	}, "\n")
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "go-unit",
		"report_format": "go-test-json",
		"raw_report":    goTestPass,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest go-test-json pass status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &goResp)
	if len(goResp.Results) != 1 || goResp.Results[0].TestKey != goSubKey {
		t.Fatalf("expected identical go test_key across fail & pass: want %s, got %+v", goSubKey, goResp.Results)
	}

	// 3. xcresult ingestion (Xcode 16+ testNodes JSON) + pass/fail test_key stability.
	xcFail := `{
		"testNodes": [{
			"nodeType": "Test Plan",
			"name": "iOSAppTests",
			"children": [{
				"nodeType": "Unit test bundle",
				"name": "CheckoutUnitTests",
				"children": [{
					"nodeType": "Test Suite",
					"name": "ReceiptTests",
					"children": [{
						"nodeType": "Test Case",
						"name": "testReceiptTotal()",
						"result": "Failed",
						"durationInSeconds": 0.42,
						"nodeIdentifier": "ReceiptTests/testReceiptTotal()",
						"children": [{
							"nodeType": "Failure Message",
							"name": "ReceiptTests.swift:42: XCTAssertEqual failed: (\"200\") is not equal to (\"500\")"
						}]
					}]
				}]
			}]
		}]
	}`
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "ios-unit",
		"report_format": "xcresult",
		"raw_report":    xcFail,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest xcresult fail status=%d body=%s", resp.StatusCode, string(raw))
	}
	var xcResp struct {
		CIVerdict string `json:"ci_verdict"`
		Results   []struct {
			TestSpecID uuid.UUID `json:"test_spec_id"`
			TestKey    string    `json:"test_key"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &xcResp)
	if xcResp.CIVerdict != "fail" || len(xcResp.Results) != 1 {
		t.Fatalf("expected xcresult fail with 1 result, got %+v", xcResp)
	}
	xcKey := xcResp.Results[0].TestKey

	xcPass := `{
		"testNodes": [{
			"nodeType": "Test Plan",
			"name": "iOSAppTests",
			"children": [{
				"nodeType": "Unit test bundle",
				"name": "CheckoutUnitTests",
				"children": [{
					"nodeType": "Test Suite",
					"name": "ReceiptTests",
					"children": [{
						"nodeType": "Test Case",
						"name": "testReceiptTotal()",
						"result": "Passed",
						"durationInSeconds": 0.11,
						"nodeIdentifier": "ReceiptTests/testReceiptTotal()"
					}]
				}]
			}]
		}]
	}`
	resp, raw = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", ciKeyA, map[string]any{
		"repo_id":       repoA,
		"suite":         "ios-unit",
		"report_format": "xcresult",
		"raw_report":    xcPass,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest xcresult pass status=%d body=%s", resp.StatusCode, string(raw))
	}
	_ = json.Unmarshal(raw, &xcResp)
	if xcResp.CIVerdict != "pass" || len(xcResp.Results) != 1 || xcResp.Results[0].TestKey != xcKey {
		t.Fatalf("expected identical xcresult test_key across fail & pass: want %s, got %+v", xcKey, xcResp.Results)
	}

	// 4. End-to-end qctl git diff --find-renames detection + POST /api/v1/repos/{id}/renames.
	tmpRepo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		fullArgs := append([]string{"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
		cmd := exec.Command("git", fullArgs...)
		cmd.Dir = tmpRepo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	if err := os.MkdirAll(filepath.Join(tmpRepo, "src"), 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpRepo, "src", "billing.test.ts"), []byte("describe('Billing', () => {\n  it('handles retry timeout', () => expect(200).toBe(200));\n});\n"), 0o644); err != nil {
		t.Fatalf("write old test file: %v", err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	if err := os.MkdirAll(filepath.Join(tmpRepo, "src", "payments"), 0o755); err != nil {
		t.Fatalf("mkdir payments: %v", err)
	}
	runGit("mv", "src/billing.test.ts", "src/payments/billing.test.ts")
	runGit("commit", "-m", "move billing test")

	migRes, err := runner.MigrateRenames(context.Background(), runner.MigrateRenamesConfig{
		APIURL:  h.server.URL,
		APIKey:  ciKeyA,
		RepoID:  repoA,
		WorkDir: tmpRepo,
		BaseRef: "HEAD~1",
		HeadRef: "HEAD",
	})
	if err != nil {
		t.Fatalf("runner.MigrateRenames: %v", err)
	}
	if len(migRes.DetectedRenames) != 1 || migRes.DetectedRenames[0].OldPath != "src/billing.test.ts" || migRes.DetectedRenames[0].NewPath != "src/payments/billing.test.ts" {
		t.Fatalf("unexpected detected git renames: %+v", migRes.DetectedRenames)
	}
	if migRes.Response == nil || len(migRes.Response.Migrated) < 1 {
		t.Fatalf("expected server to migrate billing.test.ts specs, got %+v", migRes.Response)
	}
}
