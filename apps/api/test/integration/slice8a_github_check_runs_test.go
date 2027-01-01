package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
)

type capturedCheckRunCall struct {
	Method  string
	Path    string
	Auth    string
	Payload map[string]any
}

func seedBoundRepo(t *testing.T, orgID uuid.UUID, fullName string, installID int64) uuid.UUID {
	t.Helper()
	repoID := seedRepo(t, orgID, fullName)
	if _, err := sharedEnv.adminPool.Exec(context.Background(),
		`UPDATE repositories SET github_installation_id = $1 WHERE org_id = $2 AND id = $3`,
		installID, orgID, repoID,
	); err != nil {
		t.Fatalf("bind repo %s to installation %d: %v", fullName, installID, err)
	}
	return repoID
}

func postSignedGitHubWebhook(
	t *testing.T,
	baseURL string,
	path string,
	secret string,
	eventType string,
	deliveryID string,
	payload any,
) (*http.Response, []byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal github webhook payload: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("build github webhook request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", eventType)
	req.Header.Set("X-GitHub-Delivery", deliveryID)
	req.Header.Set("X-Hub-Signature-256", signGitHubWebhookBody(secret, raw))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("send github webhook request: %v", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func doCheckRunJSONRequest(t *testing.T, baseURL, method, path, token string, payload any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader *bytes.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal json payload: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestSlice8A_GitHubCheckRun_AsyncPublishAndInteractiveApproveReject(t *testing.T) {
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	orgA := seedOrg(t, "slice8a-org-a")
	orgB := seedOrg(t, "slice8a-org-b")

	_, adminKeyA := seedAPIKey(t, orgA.ID, nil, "admin-a", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, agentKeyA := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{
		"repos:read", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose,
	})
	_, adminKeyB := seedAPIKey(t, orgB.ID, nil, "admin-b", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})

	installOrgA := allocInstallID()
	installOrgB := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, installOrgA, "acme", []string{"acme/web-e2e"})
	seedGitHubInstallation(t, orgB.ID, installOrgB, "globex", []string{"globex/web-e2e"})

	repoA := seedBoundRepo(t, orgA.ID, "acme/web-e2e", installOrgA)
	_ = seedBoundRepo(t, orgB.ID, "globex/web-e2e", installOrgB)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var (
		mu             sync.Mutex
		nextGHCheckID  int64 = 70001
		tokenPerms     []map[string]string
		tokenRepos     []string
		checkRunCalls  []capturedCheckRunCall
		ingestComplete bool
		syncCallsInIng int
	)

	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == fmt.Sprintf("/app/installations/%d/access_tokens", installOrgA):
			var req struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			if !ingestComplete {
				syncCallsInIng++
			}
			tokenPerms = append(tokenPerms, req.Permissions)
			if len(req.Repositories) == 1 {
				tokenRepos = append(tokenRepos, req.Repositories[0])
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_slice8a_checks_token"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/web-e2e/check-runs":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			if !ingestComplete {
				syncCallsInIng++
			}
			id := nextGHCheckID
			nextGHCheckID++
			checkRunCalls = append(checkRunCalls, capturedCheckRunCall{
				Method:  r.Method,
				Path:    r.URL.Path,
				Auth:    r.Header.Get("Authorization"),
				Payload: body,
			})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       id,
				"html_url": fmt.Sprintf("https://github.com/acme/web-e2e/runs/%d", id),
			})

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/web-e2e/check-runs/"):
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			checkRunCalls = append(checkRunCalls, capturedCheckRunCall{
				Method:  r.Method,
				Path:    r.URL.Path,
				Auth:    r.Header.Get("Authorization"),
				Payload: body,
			})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       70001,
				"html_url": "https://github.com/acme/web-e2e/runs/70001",
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ghStub.Close)

	encCipher, err := secrets.NewAESGCMCipherFromString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	appTP := &github.AppInstallationTokenProvider{
		AppID:                 "881234",
		PrivateKey:            privKey,
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
	}
	checkRunClient := github.NewHTTPCheckRunClient(github.CheckRunClientConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})
	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(encCipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)
	qSvc.SetCheckRunClient(checkRunClient)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		CheckRunClient:                   checkRunClient,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	globalWebhookSecret := "whsec_slice8a_global_app_secret"
	orgBWebhookSecret := "whsec_slice8a_org_b_secret"

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		GitHubGlobalWebhookSecret:        globalWebhookSecret,
		CheckRunClient:                   checkRunClient,
	}))
	t.Cleanup(srv.Close)

	// Configure GitHub integration for Org A (with publish_check_runs + allowed_approver_github_logins) and Org B.
	resp, body := doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKeyA, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installOrgA),
		"credentials": map[string]string{
			"webhook_secret": globalWebhookSecret,
		},
		"settings": map[string]any{
			"publish_check_runs":             true,
			"check_run_name":                 "Quarantine Gate",
			"app_base_url":                   "https://app.quarantine.example",
			"allowed_approver_github_logins": []string{"alice-approver"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org A github integration expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKeyB, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installOrgB),
		"credentials": map[string]string{
			"webhook_secret": orgBWebhookSecret,
		},
		"settings": map[string]any{
			"publish_check_runs":             true,
			"allowed_approver_github_logins": []string{"mallory-org-b"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org B github integration expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// 1. Seed S1 in PROPOSED_QUARANTINE (via agent key) and S2 in QUARANTINED (soft_fail).
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", agentKeyA, map[string]any{
		"repo_id": repoA,
		"action":  "propose",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/checkout.spec.ts",
			"test_title": "completes checkout payment",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Cross-PR flake on payment gateway spinner",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "Timeout 30000ms exceeded waiting for locator('#pay-btn')",
			"stack_trace":   "at tests/checkout.spec.ts:42:11",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("propose S1 expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var proposedQ struct {
		ID         uuid.UUID `json:"id"`
		TestSpecID uuid.UUID `json:"test_spec_id"`
	}
	if err := json.Unmarshal(body, &proposedQ); err != nil {
		t.Fatalf("decode proposed quarantine: %v", err)
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", adminKeyA, map[string]any{
		"repo_id": repoA,
		"action":  "quarantine",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/search.spec.ts",
			"test_title": "renders autocomplete results",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Known search debounce flake",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "Expected 5 results, received 0",
			"stack_trace":   "at tests/search.spec.ts:19:5",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine S2 expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Ingest CI run BEFORE starting River workers to prove zero sync GitHub API calls in IngestRun (Invariant #12).
	headSHA := "1111111111111111111111111111111111111111"
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKeyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "feat/checkout-ui",
		"commit_sha": headSHA,
		"pr_number":  42,
		"observations": []map[string]any{
			{
				"suite":         "e2e",
				"file_path":     "tests/checkout.spec.ts",
				"test_title":    "completes checkout payment",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "Timeout 30000ms exceeded Authorization: Bearer super_secret_token_12345 ghp_1234567890abcdefghij\n[evil](https://evil.example)",
				"stack_trace":   "at tests/checkout.spec.ts:42:11",
				"duration_ms":   30100,
			},
			{
				"suite":         "e2e",
				"file_path":     "tests/search.spec.ts",
				"test_title":    "renders autocomplete results",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "AssertionError",
				"error_message": "Expected 5 results, received 0",
				"stack_trace":   "at tests/search.spec.ts:19:5",
				"duration_ms":   4200,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest run expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	mu.Lock()
	ingestComplete = true
	syncCount := syncCallsInIng
	mu.Unlock()
	if syncCount != 0 {
		t.Fatalf("Invariant #12 violated: expected 0 synchronous GitHub calls during IngestRun, got %d", syncCount)
	}

	// Start River workers now and wait for async Check Run publish.
	if err := riverClient.Start(context.Background()); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() { _ = riverClient.Stop(context.Background()) })

	waitForCondition(t, 10*time.Second, "async GitHub App Check Run POST", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(checkRunCalls) >= 1
	})

	mu.Lock()
	firstCall := checkRunCalls[0]
	permsSnap := append([]map[string]string(nil), tokenPerms...)
	reposSnap := append([]string(nil), tokenRepos...)
	mu.Unlock()

	if len(permsSnap) == 0 || permsSnap[0]["checks"] != "write" || len(permsSnap[0]) != 1 {
		t.Fatalf("expected least-privilege checks:write token mint, got %+v", permsSnap)
	}
	if len(reposSnap) == 0 || reposSnap[0] != "web-e2e" {
		t.Fatalf("expected single-repo scoped token for web-e2e, got %+v", reposSnap)
	}
	if firstCall.Method != http.MethodPost || firstCall.Auth != "Bearer ghs_slice8a_checks_token" {
		t.Fatalf("unexpected first check-run call: %+v", firstCall)
	}
	if firstCall.Payload["name"] != "Quarantine Gate" || firstCall.Payload["head_sha"] != headSHA || firstCall.Payload["conclusion"] != "failure" {
		t.Fatalf("unexpected check-run top-level fields: %+v", firstCall.Payload)
	}
	// Verify pre-egress secret redaction & single-line Markdown flattening (Invariant #23 / CWE-201).
	rawFirstPayload, _ := json.Marshal(firstCall.Payload)
	if strings.Contains(string(rawFirstPayload), "super_secret_token_12345") || strings.Contains(string(rawFirstPayload), "ghp_1234567890abcdefghij") {
		t.Fatalf("Invariant #23 violated: raw secrets leaked into outbound GitHub Check Run payload: %s", string(rawFirstPayload))
	}
	outMap, ok := firstCall.Payload["output"].(map[string]any)
	if !ok {
		t.Fatalf("expected output object on Check Run payload")
	}
	textStr, _ := outMap["text"].(string)
	if !strings.Contains(textStr, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in output.text, got: %s", textStr)
	}
	if strings.Contains(textStr, "\n[evil](") {
		t.Fatalf("expected newline-flattened Markdown bullet in output.text, got: %s", textStr)
	}
	if anns, ok := outMap["annotations"].([]any); !ok || len(anns) == 0 || !strings.Contains(anns[0].(map[string]any)["message"].(string), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in blocking annotation message, got: %+v", outMap["annotations"])
	}
	externalID, _ := firstCall.Payload["external_id"].(string)
	if _, err := uuid.Parse(externalID); err != nil {
		t.Fatalf("expected valid UUID external_id on Check Run, got %q", externalID)
	}

	// Verify interactive actions obey GitHub's strict limits (<=3 buttons, label<=20, description<=40, identifier<=20).
	actionsRaw, ok := firstCall.Payload["actions"].([]any)
	if !ok || len(actionsRaw) < 2 || len(actionsRaw) > 3 {
		t.Fatalf("expected 2..3 interactive check run actions, got %+v", firstCall.Payload["actions"])
	}
	seenIDs := map[string]bool{}
	for _, a := range actionsRaw {
		act := a.(map[string]any)
		label, _ := act["label"].(string)
		desc, _ := act["description"].(string)
		ident, _ := act["identifier"].(string)
		if len(label) == 0 || len(label) > 20 {
			t.Fatalf("invalid github action label %q (len=%d)", label, len(label))
		}
		if len(desc) == 0 || len(desc) > 40 {
			t.Fatalf("invalid github action description %q (len=%d)", desc, len(desc))
		}
		if len(ident) == 0 || len(ident) > 20 {
			t.Fatalf("invalid github action identifier %q (len=%d)", ident, len(ident))
		}
		seenIDs[ident] = true
	}
	if !seenIDs["approve_q"] || !seenIDs["reject_q"] {
		t.Fatalf("expected approve_q and reject_q interactive actions, got %+v", seenIDs)
	}

	// Verify GET /api/v1/repos/{id}/check-runs returns SYNCED row for Org A and 404 for Org B (Invariant #21).
	waitForCondition(t, 5*time.Second, "github_check_runs row SYNCED", func() bool {
		r, b := doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/check-runs", repoA), adminKeyA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []struct {
				ID               uuid.UUID `json:"id"`
				SyncStatus       string    `json:"sync_status"`
				GithubCheckRunID int64     `json:"github_check_run_id"`
			} `json:"items"`
		}
		return json.Unmarshal(b, &list) == nil && len(list.Items) == 1 && list.Items[0].SyncStatus == "SYNCED" && list.Items[0].GithubCheckRunID == 70001
	})

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/check-runs", repoA), adminKeyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant GET /check-runs expected 404, got %d: %s", resp.StatusCode, string(body))
	}

	buildCheckRunActionPayload := func(instID int64, repoFullName, senderLogin, senderType, ident string) map[string]any {
		return map[string]any{
			"action": "requested_action",
			"installation": map[string]any{
				"id": instID,
			},
			"repository": map[string]any{
				"full_name": repoFullName,
			},
			"sender": map[string]any{
				"login": senderLogin,
				"type":  senderType,
			},
			"check_run": map[string]any{
				"id":          70001,
				"external_id": externalID,
				"head_sha":    headSHA,
			},
			"requested_action": map[string]any{
				"identifier": ident,
			},
		}
	}

	// 3. Negative security tests on check_run.requested_action:
	// 3a. Invalid HMAC signature -> 401 (Invariant #19).
	resp, _ = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", "wrong-secret", "check_run", "deliv-bad-sig",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "alice-approver", "User", "approve_q"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad HMAC expected 401, got %d", resp.StatusCode)
	}

	// 3b. Bot sender (even with matching login!) -> 403 (Invariant #15).
	resp, _ = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", globalWebhookSecret, "check_run", "deliv-bot",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "alice-approver", "Bot", "approve_q"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Bot sender expected 403, got %d", resp.StatusCode)
	}

	// 3c. Unlisted GitHub user (not in allowed_approver_github_logins) -> 403 fail-closed (Invariant #15).
	resp, _ = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", globalWebhookSecret, "check_run", "deliv-unlisted",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "bob-outsider", "User", "approve_q"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unlisted user expected 403, got %d", resp.StatusCode)
	}

	// 3d. Cross-tenant forged webhook: Org B's route/secret referencing Org A's repo & check_run external_id -> ignored, zero mutation (Invariant #21).
	resp, body = postSignedGitHubWebhook(t, srv.URL, fmt.Sprintf("/api/v1/webhooks/github/%d", installOrgB), orgBWebhookSecret, "check_run", "deliv-cross-org",
		buildCheckRunActionPayload(installOrgB, "acme/web-e2e", "mallory-org-b", "User", "approve_q"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cross-tenant forged webhook expected 200 ignored, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"ignored"`) {
		t.Fatalf("cross-tenant forged webhook must be ignored, got: %s", string(body))
	}

	// 3e. Installation ID mismatch on per-tenant route -> 401 (CWE-862).
	resp, _ = postSignedGitHubWebhook(t, srv.URL, fmt.Sprintf("/api/v1/webhooks/github/%d", installOrgA), globalWebhookSecret, "check_run", "deliv-wrong-inst",
		buildCheckRunActionPayload(installOrgB, "acme/web-e2e", "alice-approver", "User", "approve_q"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("installation mismatch expected 401, got %d", resp.StatusCode)
	}

	// 4. Positive click: Authorized human approver (case-insensitive login match) approves quarantine via button!
	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", globalWebhookSecret, "check_run", "deliv-approve-1",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "Alice-Approver", "User", "approve_q"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorized approve_q expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var whRes struct {
		Action             string     `json:"action"`
		RequestedAction    string     `json:"requested_action"`
		QuarantineRecordID *uuid.UUID `json:"quarantine_record_id"`
		ApprovalRequestID  *uuid.UUID `json:"approval_request_id"`
	}
	if err := json.Unmarshal(body, &whRes); err != nil {
		t.Fatalf("decode webhook result: %v", err)
	}
	if whRes.Action != "processed" || whRes.RequestedAction != "approve_q" || whRes.QuarantineRecordID == nil || *whRes.QuarantineRecordID != proposedQ.ID || whRes.ApprovalRequestID == nil {
		t.Fatalf("unexpected approve_q webhook result: %+v", whRes)
	}

	// Verify quarantine transitioned PROPOSED_QUARANTINE -> QUARANTINED (soft_fail) and approval recorded github_check_run surface.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposedQ.ID), adminKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get quarantine expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var qDetail struct {
		Status          string  `json:"status"`
		EnforcementMode string  `json:"enforcement_mode"`
		ApprovedByUser  *string `json:"approved_by_user"`
	}
	if err := json.Unmarshal(body, &qDetail); err != nil {
		t.Fatalf("decode quarantine detail: %v", err)
	}
	if qDetail.Status != "QUARANTINED" || qDetail.EnforcementMode != "soft_fail" || qDetail.ApprovedByUser == nil || *qDetail.ApprovedByUser != "github:alice-approver" {
		t.Fatalf("unexpected quarantine state after approve_q: %+v", qDetail)
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/approvals", proposedQ.ID), adminKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get approvals expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var approvalsResp struct {
		Items []struct {
			Decision        string  `json:"decision"`
			DecisionSurface string  `json:"decision_surface"`
			DecidedByUser   *string `json:"decided_by_user"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &approvalsResp); err != nil {
		t.Fatalf("decode approvals: %v", err)
	}
	if len(approvalsResp.Items) == 0 || approvalsResp.Items[0].Decision != "APPROVED" || approvalsResp.Items[0].DecisionSurface != "github_check_run" {
		t.Fatalf("expected APPROVED approval with decision_surface=github_check_run, got %+v", approvalsResp.Items)
	}

	// 5. Replay exact same delivery ID -> duplicate_ignored (Invariant #24).
	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", globalWebhookSecret, "check_run", "deliv-approve-1",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "alice-approver", "User", "approve_q"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"duplicate_ignored"`) {
		t.Fatalf("replayed delivery expected duplicate_ignored, got %d: %s", resp.StatusCode, string(body))
	}

	// 6. New delivery clicking already-resolved approve_q -> stale ignored (never errors out or mutates).
	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", globalWebhookSecret, "check_run", "deliv-approve-stale",
		buildCheckRunActionPayload(installOrgA, "acme/web-e2e", "alice-approver", "User", "approve_q"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ignored"`) {
		t.Fatalf("stale second click expected ignored, got %d: %s", resp.StatusCode, string(body))
	}

	// 7. Verify River refreshed the existing Check Run in place via PATCH (not a second POST),
	// removing approve_q/reject_q and recording the actor action summary!
	waitForCondition(t, 10*time.Second, "async GitHub Check Run PATCH refresh", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range checkRunCalls {
			if c.Method == http.MethodPatch && c.Path == "/repos/acme/web-e2e/check-runs/70001" {
				return true
			}
		}
		return false
	})

	mu.Lock()
	var patchCall *capturedCheckRunCall
	postCount := 0
	for i := range checkRunCalls {
		if checkRunCalls[i].Method == http.MethodPost {
			postCount++
		}
		if checkRunCalls[i].Method == http.MethodPatch {
			c := checkRunCalls[i]
			patchCall = &c
		}
	}
	mu.Unlock()

	if postCount != 1 {
		t.Fatalf("expected exactly 1 POST check-run creation (updates must PATCH in place), got %d", postCount)
	}
	if patchCall == nil {
		t.Fatalf("expected PATCH check-run refresh call")
	}
	if out, ok := patchCall.Payload["output"].(map[string]any); ok {
		summaryStr, _ := out["summary"].(string)
		if !strings.Contains(summaryStr, "alice-approver") {
			t.Fatalf("expected refreshed check run summary to mention actor alice-approver, got: %s", summaryStr)
		}
	}
	if acts, ok := patchCall.Payload["actions"].([]any); ok {
		for _, a := range acts {
			ident, _ := a.(map[string]any)["identifier"].(string)
			if ident == "approve_q" || ident == "reject_q" {
				t.Fatalf("stale proposal button %q must be removed after approval refresh", ident)
			}
		}
	}
}

func TestSlice8A_GitHubCheckRun_BurnInHeartbeatUnquarantineCycleAndUndo(t *testing.T) {
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	org := seedOrg(t, "slice8a-actions-cycle")
	_, adminKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	installID := allocInstallID()
	seedGitHubInstallation(t, org.ID, installID, "acme", []string{"acme/cycle-repo"})
	repoID := seedBoundRepo(t, org.ID, "acme/cycle-repo", installID)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var (
		mu             sync.Mutex
		nextCheckID    int64 = 80001
		checkRunCalls  []capturedCheckRunCall
		workflowEvents int
	)
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == fmt.Sprintf("/app/installations/%d/access_tokens", installID):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_slice8a_cycle_token"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/cycle-repo/check-runs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			id := nextCheckID
			nextCheckID++
			checkRunCalls = append(checkRunCalls, capturedCheckRunCall{Method: r.Method, Path: r.URL.Path, Payload: body})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "html_url": fmt.Sprintf("https://github.com/acme/cycle-repo/runs/%d", id)})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/cycle-repo/check-runs/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			checkRunCalls = append(checkRunCalls, capturedCheckRunCall{Method: r.Method, Path: r.URL.Path, Payload: body})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 80001, "html_url": "https://github.com/acme/cycle-repo/runs/80001"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dispatches"):
			mu.Lock()
			workflowEvents++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ghStub.Close)

	encCipher, err := secrets.NewAESGCMCipherFromString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	appTP := &github.AppInstallationTokenProvider{
		AppID:                 "881235",
		PrivateKey:            privKey,
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
	}
	checkRunClient := github.NewHTTPCheckRunClient(github.CheckRunClientConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})
	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(encCipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)
	qSvc.SetCheckRunClient(checkRunClient)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		CheckRunClient:                   checkRunClient,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)
	if err := riverClient.Start(context.Background()); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() { _ = riverClient.Stop(context.Background()) })

	whSecret := "whsec_slice8a_cycle_secret"
	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		GitHubGlobalWebhookSecret:        whSecret,
		CheckRunClient:                   checkRunClient,
	}))
	t.Cleanup(srv.Close)

	resp, body := doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKey, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installID),
		"credentials":        map[string]string{"webhook_secret": whSecret},
		"settings": map[string]any{
			"publish_check_runs":             true,
			"allowed_approver_github_logins": []string{"ops-lead"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure github integration expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Set burn_in_runs=1 on repo so a single clean Burn-In pass advances to PROPOSED_UNQUARANTINE.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoID), adminKey, map[string]any{
		"burn_in_runs": 1,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set burn_in_runs=1 expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Create a QUARANTINED spec, ingest a run with known-masked failure -> Check Run exposes trigger_burnin + trigger_heartbeat.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", adminKey, map[string]any{
		"repo_id": repoID,
		"action":  "quarantine",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/cart.spec.ts",
			"test_title": "updates cart badge",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Cart flake under investigation",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "Timeout waiting for cart badge",
			"stack_trace":   "at tests/cart.spec.ts:12:3",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var qRec struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(body, &qRec)

	sha1 := "2222222222222222222222222222222222222222"
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    repoID,
		"run_type":   "ci",
		"branch":     "feat/cart",
		"commit_sha": sha1,
		"pr_number":  7,
		"observations": []map[string]any{{
			"suite":         "e2e",
			"file_path":     "tests/cart.spec.ts",
			"test_title":    "updates cart badge",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "Timeout waiting for cart badge",
			"stack_trace":   "at tests/cart.spec.ts:12:3",
			"duration_ms":   5000,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	waitForCondition(t, 10*time.Second, "check run published for quarantined spec", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(checkRunCalls) >= 1
	})
	mu.Lock()
	extID1, _ := checkRunCalls[0].Payload["external_id"].(string)
	mu.Unlock()

	// Click trigger_burnin -> transitions QUARANTINED -> CANDIDATE_RECOVERY + enqueues BURN_IN (NEVER directly HEALTHY, Invariant #14!).
	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", whSecret, "check_run", "deliv-burnin-1", map[string]any{
		"action":           "requested_action",
		"installation":     map[string]any{"id": installID},
		"repository":       map[string]any{"full_name": "acme/cycle-repo"},
		"sender":           map[string]any{"login": "ops-lead", "type": "User"},
		"check_run":        map[string]any{"id": 80001, "external_id": extID1, "head_sha": sha1},
		"requested_action": map[string]any{"identifier": "trigger_burnin"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trigger_burnin expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var burnRes struct {
		Action     string     `json:"action"`
		RerunJobID *uuid.UUID `json:"rerun_job_id"`
	}
	_ = json.Unmarshal(body, &burnRes)
	if burnRes.Action != "processed" || burnRes.RerunJobID == nil {
		t.Fatalf("expected processed burn-in with rerun_job_id, got: %s", string(body))
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qRec.ID), adminKey, nil)
	if !strings.Contains(string(body), `"CANDIDATE_RECOVERY"`) {
		t.Fatalf("Invariant #14: trigger_burnin must move spec to CANDIDATE_RECOVERY (never HEALTHY), got: %s", string(body))
	}

	// Verify River dispatched the BURN_IN workflow to GitHub Actions.
	waitForCondition(t, 10*time.Second, "BURN_IN workflow_dispatch executed", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return workflowEvents >= 1
	})

	// Complete the 1-iteration Burn-In cleanly -> transitions CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":             repoID,
		"run_type":            "burn_in",
		"branch":              "main",
		"commit_sha":          "2222222222222222222222222222222222222223",
		"rerun_job_id":        burnRes.RerunJobID,
		"rerun_execution_key": "burnin-shard-1",
		"observations": []map[string]any{{
			"suite":       "e2e",
			"file_path":   "tests/cart.spec.ts",
			"test_title":  "updates cart badge",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 900,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest burn_in pass expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	// Ingest a CI run on a new SHA for the PROPOSED_UNQUARANTINE spec -> Check Run exposes approve_unq + reject_unq.
	shaUnq := "2222222222222222222222222222222222222224"
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    repoID,
		"run_type":   "ci",
		"branch":     "feat/cart-clean",
		"commit_sha": shaUnq,
		"pr_number":  9,
		"observations": []map[string]any{{
			"suite":       "e2e",
			"file_path":   "tests/cart.spec.ts",
			"test_title":  "updates cart badge",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 800,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest unquarantine check run expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	var extIDUnq string
	waitForCondition(t, 10*time.Second, "check run published with approve_unq button", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range checkRunCalls {
			if c.Method == http.MethodPost && c.Payload["head_sha"] == shaUnq {
				extIDUnq, _ = c.Payload["external_id"].(string)
				return extIDUnq != ""
			}
		}
		return false
	})

	// Click approve_unq -> transitions PROPOSED_UNQUARANTINE -> HEALTHY with decision_surface=github_check_run.
	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", whSecret, "check_run", "deliv-unq-1", map[string]any{
		"action":           "requested_action",
		"installation":     map[string]any{"id": installID},
		"repository":       map[string]any{"full_name": "acme/cycle-repo"},
		"sender":           map[string]any{"login": "ops-lead", "type": "User"},
		"check_run":        map[string]any{"id": 80002, "external_id": extIDUnq, "head_sha": shaUnq},
		"requested_action": map[string]any{"identifier": "approve_unq"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"processed"`) {
		t.Fatalf("approve_unq expected 200 processed, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qRec.ID), adminKey, nil)
	if !strings.Contains(string(body), `"HEALTHY"`) {
		t.Fatalf("expected HEALTHY after approve_unq, got: %s", string(body))
	}

	// Now simulate 1-click Undo on a policy_engine automated quarantine via Check Run button (undo_auto_q).
	// Set autonomy_origin='policy_engine' on a fresh active quarantine via admin DB update so we test Undo end-to-end.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", adminKey, map[string]any{
		"repo_id": repoID,
		"action":  "quarantine",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/auto.spec.ts",
			"test_title": "auto quarantined flake",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Auto soft_fail by policy engine",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "Timeout waiting for modal",
			"stack_trace":   "at tests/auto.spec.ts:9:2",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed auto quarantine expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var autoQ struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(body, &autoQ)
	if _, err := sharedEnv.adminPool.Exec(context.Background(),
		`UPDATE quarantine_records SET autonomy_origin = 'policy_engine' WHERE org_id = $1 AND id = $2`,
		org.ID, autoQ.ID,
	); err != nil {
		t.Fatalf("mark policy_engine origin: %v", err)
	}

	sha2 := "3333333333333333333333333333333333333333"
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    repoID,
		"run_type":   "ci",
		"branch":     "feat/auto-undo",
		"commit_sha": sha2,
		"pr_number":  8,
		"observations": []map[string]any{{
			"suite":         "e2e",
			"file_path":     "tests/auto.spec.ts",
			"test_title":    "auto quarantined flake",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "Timeout waiting for modal",
			"stack_trace":   "at tests/auto.spec.ts:9:2",
			"duration_ms":   4000,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest auto run expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	var extID2 string
	waitForCondition(t, 10*time.Second, "check run published with undo_auto_q button", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range checkRunCalls {
			if c.Method == http.MethodPost && c.Payload["head_sha"] == sha2 {
				extID2, _ = c.Payload["external_id"].(string)
				return extID2 != ""
			}
		}
		return false
	})

	resp, body = postSignedGitHubWebhook(t, srv.URL, "/api/v1/webhooks/github", whSecret, "check_run", "deliv-undo-1", map[string]any{
		"action":           "requested_action",
		"installation":     map[string]any{"id": installID},
		"repository":       map[string]any{"full_name": "acme/cycle-repo"},
		"sender":           map[string]any{"login": "ops-lead", "type": "User"},
		"check_run":        map[string]any{"id": 80003, "external_id": extID2, "head_sha": sha2},
		"requested_action": map[string]any{"identifier": "undo_auto_q"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"processed"`) {
		t.Fatalf("undo_auto_q expected 200 processed, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", autoQ.ID), adminKey, nil)
	if !strings.Contains(string(body), `"HEALTHY"`) || !strings.Contains(string(body), `"github:ops-lead"`) {
		t.Fatalf("expected reverted HEALTHY record attributed to github:ops-lead, got: %s", string(body))
	}
}

func TestSlice8A_GitHubCheckRun_ShadowModeNoButtonsAndUnboundFailClosed(t *testing.T) {
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	org := seedOrg(t, "slice8a-shadow-unbound")
	_, adminKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove, quarantine.ScopeRunsIngest,
	})
	installID := allocInstallID()
	seedGitHubInstallation(t, org.ID, installID, "acme", []string{"acme/shadow-repo"})
	shadowRepo := seedBoundRepo(t, org.ID, "acme/shadow-repo", installID)
	unboundRepo := seedRepo(t, org.ID, "acme/unbound-repo")

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var (
		mu            sync.Mutex
		checkRunCalls []capturedCheckRunCall
	)
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == fmt.Sprintf("/app/installations/%d/access_tokens", installID):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_slice8a_shadow_token"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check-runs"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			checkRunCalls = append(checkRunCalls, capturedCheckRunCall{Method: r.Method, Path: r.URL.Path, Payload: body})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 90001, "html_url": "https://github.com/acme/shadow-repo/runs/90001"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ghStub.Close)

	encCipher, err := secrets.NewAESGCMCipherFromString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	appTP := &github.AppInstallationTokenProvider{
		AppID:                 "881236",
		PrivateKey:            privKey,
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
	}
	checkRunClient := github.NewHTTPCheckRunClient(github.CheckRunClientConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})
	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(encCipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)
	qSvc.SetCheckRunClient(checkRunClient)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		CheckRunClient:                   checkRunClient,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)
	if err := riverClient.Start(context.Background()); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() { _ = riverClient.Stop(context.Background()) })

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		IntegrationCipher:                encCipher,
		AllowInsecureIntegrationLoopback: true,
		CheckRunClient:                   checkRunClient,
	}))
	t.Cleanup(srv.Close)

	resp, body := doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKey, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installID),
		"credentials":        map[string]string{"webhook_secret": "whsec_shadow_test"},
		"settings": map[string]any{
			"publish_check_runs":             true,
			"allowed_approver_github_logins": []string{"ops-lead"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure github integration expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Enable Shadow Mode on shadowRepo (Invariant #27).
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", shadowRepo), adminKey, map[string]any{
		"shadow_mode": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable shadow_mode expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Quarantine a spec on shadowRepo, then ingest a failing run -> Shadow Mode keeps ci_verdict=fail and emits 0 interactive buttons.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", adminKey, map[string]any{
		"repo_id": shadowRepo,
		"action":  "quarantine",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/shadow.spec.ts",
			"test_title": "shadow test",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Shadow trial flake",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "Timeout in shadow",
			"stack_trace":   "at tests/shadow.spec.ts:5:1",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine shadow spec expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    shadowRepo,
		"run_type":   "ci",
		"branch":     "feat/shadow",
		"commit_sha": "4444444444444444444444444444444444444444",
		"pr_number":  11,
		"observations": []map[string]any{{
			"suite":         "e2e",
			"file_path":     "tests/shadow.spec.ts",
			"test_title":    "shadow test",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "Timeout in shadow",
			"stack_trace":   "at tests/shadow.spec.ts:5:1",
			"duration_ms":   2000,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest shadow run expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	waitForCondition(t, 10*time.Second, "shadow check run published", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(checkRunCalls) >= 1
	})

	mu.Lock()
	shadowCall := checkRunCalls[0]
	mu.Unlock()
	if shadowCall.Payload["conclusion"] != "failure" {
		t.Fatalf("Invariant #27: Shadow Mode Check Run must mirror native failure verdict, got %v", shadowCall.Payload["conclusion"])
	}
	if acts, exists := shadowCall.Payload["actions"]; exists && acts != nil {
		if arr, ok := acts.([]any); ok && len(arr) > 0 {
			t.Fatalf("Invariant #27: Shadow Mode Check Run must expose 0 interactive mutating buttons, got %+v", arr)
		}
	}

	// Unbound repo (github_installation_id IS NULL) MUST NOT enqueue or call GitHub API (CWE-862).
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    unboundRepo,
		"run_type":   "ci",
		"branch":     "feat/unbound",
		"commit_sha": "5555555555555555555555555555555555555555",
		"pr_number":  12,
		"observations": []map[string]any{{
			"suite":       "e2e",
			"file_path":   "tests/unbound.spec.ts",
			"test_title":  "unbound test",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 100,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest unbound run expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	// Deterministic assertion (zero time.Sleep): verify 0 github_check_runs rows exist for unboundRepo.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/check-runs", unboundRepo), adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list unbound check-runs expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var unboundList struct {
		Items []any `json:"items"`
	}
	if err := json.Unmarshal(body, &unboundList); err != nil || len(unboundList.Items) != 0 {
		t.Fatalf("expected 0 check runs created for unbound repo, got %s", string(body))
	}
	mu.Lock()
	for _, c := range checkRunCalls {
		if strings.Contains(c.Path, "unbound-repo") {
			mu.Unlock()
			t.Fatalf("CWE-862 violated: unbound repo must never call GitHub Check Runs API, got %+v", c)
		}
	}
	mu.Unlock()

	// Defense-in-depth CWE-862 worker + inbound webhook check:
	// 1. Unbind shadowRepo -> inbound check_run webhook MUST fail closed (401).
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPatch, fmt.Sprintf("/api/v1/repos/%s/github-installation", shadowRepo), adminKey, map[string]any{
		"github_installation_id": nil,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unbind shadowRepo expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	resp, _ = postSignedGitHubWebhook(t, srv.URL, fmt.Sprintf("/api/v1/webhooks/github/%d", installID), "whsec_shadow_test", "check_run", "deliv-unbound-after-publish", map[string]any{
		"action":           "requested_action",
		"installation":     map[string]any{"id": installID},
		"repository":       map[string]any{"full_name": "acme/shadow-repo"},
		"sender":           map[string]any{"login": "ops-lead", "type": "User"},
		"check_run":        map[string]any{"id": 90001, "external_id": shadowCall.Payload["external_id"], "head_sha": "4444444444444444444444444444444444444444"},
		"requested_action": map[string]any{"identifier": "trigger_burnin"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CWE-862: inbound check_run on unbound repo under Mode B expected 401, got %d", resp.StatusCode)
	}

	// 2. Disable publish_check_runs=false -> inbound check_run webhook MUST return ignored (check_runs_disabled).
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKey, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installID),
		"settings": map[string]any{
			"publish_check_runs":             false,
			"allowed_approver_github_logins": []string{"ops-lead"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable publish_check_runs expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = postSignedGitHubWebhook(t, srv.URL, fmt.Sprintf("/api/v1/webhooks/github/%d", installID), "whsec_shadow_test", "check_run", "deliv-disabled-check-runs", map[string]any{
		"action":           "requested_action",
		"installation":     map[string]any{"id": installID},
		"repository":       map[string]any{"full_name": "acme/shadow-repo"},
		"sender":           map[string]any{"login": "ops-lead", "type": "User"},
		"check_run":        map[string]any{"id": 90001, "external_id": shadowCall.Payload["external_id"], "head_sha": "4444444444444444444444444444444444444444"},
		"requested_action": map[string]any{"identifier": "trigger_burnin"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"check_runs_disabled"`) {
		t.Fatalf("expected ignored check_runs_disabled when publish_check_runs=false, got %d: %s", resp.StatusCode, string(body))
	}

	// 3. Worker-level CWE-862 guard: re-enable publish_check_runs, stop River, ingest on a newly bound repo,
	// unbind BEFORE River runs, start River, and deterministically assert river_job.state='cancelled' & sync_status='FAILED'.
	if err := riverClient.Stop(context.Background()); err != nil {
		t.Fatalf("stop river: %v", err)
	}
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", adminKey, map[string]any{
		"external_tenant_id": fmt.Sprintf("%d", installID),
		"settings": map[string]any{
			"publish_check_runs":             true,
			"allowed_approver_github_logins": []string{"ops-lead"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable publish_check_runs expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPatch, fmt.Sprintf("/api/v1/repos/%s/github-installation", shadowRepo), adminKey, map[string]any{
		"github_installation_id": installID,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rebind shadowRepo expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	callsBefore := 0
	mu.Lock()
	callsBefore = len(checkRunCalls)
	mu.Unlock()

	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", adminKey, map[string]any{
		"repo_id":    shadowRepo,
		"run_type":   "ci",
		"branch":     "feat/unbind-race",
		"commit_sha": "6666666666666666666666666666666666666666",
		"pr_number":  13,
		"observations": []map[string]any{{
			"suite":       "e2e",
			"file_path":   "tests/shadow.spec.ts",
			"test_title":  "shadow test",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 120,
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest before unbind expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var ingestBeforeUnbind struct {
		RunID uuid.UUID `json:"run_id"`
	}
	_ = json.Unmarshal(body, &ingestBeforeUnbind)

	// Unbind repo before River worker picks up the queued PublishCheckRunArgs job.
	resp, body = doCheckRunJSONRequest(t, srv.URL, http.MethodPatch, fmt.Sprintf("/api/v1/repos/%s/github-installation", shadowRepo), adminKey, map[string]any{
		"github_installation_id": nil,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unbind before worker run expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	if err := riverClient.Start(context.Background()); err != nil {
		t.Fatalf("restart river: %v", err)
	}
	waitForCondition(t, 10*time.Second, "worker CWE-862 cancels publish job and marks FAILED", func() bool {
		var syncStatus string
		err := sharedEnv.adminPool.QueryRow(context.Background(),
			`SELECT sync_status FROM github_check_runs WHERE org_id = $1 AND test_run_id = $2`,
			org.ID, ingestBeforeUnbind.RunID,
		).Scan(&syncStatus)
		return err == nil && syncStatus == "FAILED"
	})
	mu.Lock()
	callsAfter := len(checkRunCalls)
	mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("CWE-862 violated: worker must make 0 outbound GitHub calls after repo unbind (before=%d after=%d)", callsBefore, callsAfter)
	}
}
