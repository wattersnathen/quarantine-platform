package integration

import (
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
)

func TestModeB_RepoGitHubInstallationBinding_SecurityAndLifecycle(t *testing.T) {
	orgA := seedOrg(t, "modeb-org-a")
	orgB := seedOrg(t, "modeb-org-b")

	_, userKeyA := seedAPIKey(t, orgA.ID, nil, "human-admin-a", "user", []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})
	_, userNoApproveA := seedAPIKey(t, orgA.ID, nil, "human-writer-no-approve", "user", []string{
		"repos:read", "repos:write",
	})
	_, agentKeyA := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose,
	})
	_, ciKeyA := seedAPIKey(t, orgA.ID, nil, "ci-a", "ci", []string{
		"repos:read", "repos:write", quarantine.ScopeRunsIngest,
	})
	_, userKeyB := seedAPIKey(t, orgB.ID, nil, "human-admin-b", "user", []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})

	// Seed an existing Mode A repository (github_installation_id IS NULL) in Org A,
	// plus a second repo in Org A to verify repo-scoped key isolation.
	repoID := seedRepo(t, orgA.ID, "acme/web-e2e")
	otherRepoID := seedRepo(t, orgA.ID, "acme/mobile-e2e")
	_, repoScopedUserKeyA := seedAPIKey(t, orgA.ID, &otherRepoID, "repo-scoped-human-a", "user", []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineApprove,
	})

	installOrgA := allocInstallID()
	installOrgA2 := allocInstallID()
	installOrgARestricted := allocInstallID()
	installOrgB := allocInstallID()

	// Also mint a matching repo-scoped human admin key to verify positive repo-scoped authorization.
	_, matchingRepoUserKeyA := seedAPIKey(t, orgA.ID, &repoID, "repo-scoped-matching-human-a", "user", []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineApprove,
	})

	// Bind installations via the HTTP API.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/integrations/github/installations", userKeyA, map[string]any{
		"github_installation_id": installOrgA,
		"github_account_login":   "acme",
		"allowed_repositories":   []string{"acme/web-e2e"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bind orgA installation expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/integrations/github/installations", userKeyA, map[string]any{
		"github_installation_id": installOrgA2,
		"github_account_login":   "acme",
		"allowed_repositories":   []string{},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bind orgA second installation expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/integrations/github/installations", userKeyA, map[string]any{
		"github_installation_id": installOrgARestricted,
		"github_account_login":   "acme",
		"allowed_repositories":   []string{"acme/other-repo"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bind orgA restricted installation expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/integrations/github/installations", userKeyB, map[string]any{
		"github_installation_id": installOrgB,
		"github_account_login":   "acme",
		"allowed_repositories":   []string{"acme/web-e2e"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bind orgB installation expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	endpoint := fmt.Sprintf("/api/v1/repos/%s/github-installation", repoID)

	// 1. Validation: missing field ({}) must NOT silently unbind; non-positive IDs and unknown fields must fail 400.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{name: "missing_field", body: map[string]any{}},
		{name: "zero_id", body: map[string]any{"github_installation_id": 0}},
		{name: "negative_id", body: map[string]any{"github_installation_id": -7}},
		{name: "unknown_field", body: map[string]any{"github_installation_id": installOrgA, "extra": true}},
	} {
		resp, body = doJSONRequest(t, http.MethodPatch, endpoint, userKeyA, tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("case %s expected 400, got %d: %s", tc.name, resp.StatusCode, string(body))
		}
	}

	// Raw-body JSON edge cases: duplicate keys (exact & case-folded), floats, strings, overflow, trailing JSON, empty body.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{name: "empty_body", raw: ""},
		{name: "duplicate_key_null_last", raw: fmt.Sprintf(`{"github_installation_id":%d,"github_installation_id":null}`, installOrgA)},
		{name: "duplicate_key_case_folded", raw: fmt.Sprintf(`{"github_installation_id":%d,"GITHUB_INSTALLATION_ID":%d}`, installOrgA, installOrgA2)},
		{name: "float_value", raw: `{"github_installation_id":12.5}`},
		{name: "string_value", raw: fmt.Sprintf(`{"github_installation_id":"%d"}`, installOrgA)},
		{name: "int64_overflow", raw: `{"github_installation_id":9223372036854775808}`},
		{name: "trailing_json_object", raw: fmt.Sprintf(`{"github_installation_id":%d}{}`, installOrgA)},
	} {
		req, err := http.NewRequest(http.MethodPatch, sharedEnv.server.URL+endpoint, strings.NewReader(tc.raw))
		if err != nil {
			t.Fatalf("new raw request %s: %v", tc.name, err)
		}
		req.Header.Set("Authorization", "Bearer "+userKeyA)
		req.Header.Set("Content-Type", "application/json")
		rawResp, err := sharedEnv.server.Client().Do(req)
		if err != nil {
			t.Fatalf("do raw request %s: %v", tc.name, err)
		}
		rawResp.Body.Close()
		if rawResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("raw JSON case %s expected 400, got %d", tc.name, rawResp.StatusCode)
		}
	}

	// 2. RBAC & Actor Authority: agent, ci, human lacking quarantine:approve, and mismatched repo-scoped key must fail 403.
	for _, tc := range []struct {
		name  string
		token string
	}{
		{name: "agent_forbidden", token: agentKeyA},
		{name: "ci_forbidden", token: ciKeyA},
		{name: "user_without_approve", token: userNoApproveA},
		{name: "repo_scoped_mismatch", token: repoScopedUserKeyA},
	} {
		resp, body = doJSONRequest(t, http.MethodPatch, endpoint, tc.token, map[string]any{
			"github_installation_id": installOrgA,
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("case %s expected 403, got %d: %s", tc.name, resp.StatusCode, string(body))
		}
	}

	// 3. Cross-tenant RLS negative test (Invariant #21): Org B cannot mutate Org A's repository.
	resp, body = doJSONRequest(t, http.MethodPatch, endpoint, userKeyB, map[string]any{
		"github_installation_id": installOrgB,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant PATCH expected 404, got %d: %s", resp.StatusCode, string(body))
	}

	// 4. CWE-862 anti-squatting checks: Org A cannot bind Org B's installation, an unbound installation,
	// or an Org A installation whose allowed_repositories excludes acme/web-e2e.
	for _, tc := range []struct {
		name      string
		installID int64
	}{
		{name: "org_b_installation", installID: installOrgB},
		{name: "unbound_installation", installID: allocInstallID()},
		{name: "repo_not_in_allowlist", installID: installOrgARestricted},
	} {
		resp, body = doJSONRequest(t, http.MethodPatch, endpoint, userKeyA, map[string]any{
			"github_installation_id": tc.installID,
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CWE-862 case %s expected 403, got %d: %s", tc.name, resp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), "github_installation_unauthorized") {
			t.Fatalf("CWE-862 case %s expected github_installation_unauthorized, got: %s", tc.name, string(body))
		}
	}

	// 5. Happy path: upgrade existing Mode A repo to Mode B installation.
	resp, body = doJSONRequest(t, http.MethodPatch, endpoint, userKeyA, map[string]any{
		"github_installation_id": installOrgA,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("happy-path PATCH expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var updated struct {
		ID                   uuid.UUID `json:"id"`
		GithubFullName       string    `json:"github_full_name"`
		GithubInstallationID *int64    `json:"github_installation_id"`
	}
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("unmarshal PATCH response: %v", err)
	}
	if updated.ID != repoID || updated.GithubInstallationID == nil || *updated.GithubInstallationID != installOrgA {
		t.Fatalf("expected repo %s bound to %d, got %+v", repoID, installOrgA, updated)
	}

	// Verify persistence via GET /api/v1/repos/{id}.
	resp, body = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s", repoID), userKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET repo expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	updated.GithubInstallationID = nil
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("unmarshal GET response: %v", err)
	}
	if updated.GithubInstallationID == nil || *updated.GithubInstallationID != installOrgA {
		t.Fatalf("expected persisted github_installation_id=%d, got %+v", installOrgA, updated.GithubInstallationID)
	}

	// 5b. Same-org rebind via matching repo-scoped human admin key (installOrgA -> installOrgA2).
	resp, body = doJSONRequest(t, http.MethodPatch, endpoint, matchingRepoUserKeyA, map[string]any{
		"github_installation_id": installOrgA2,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-org rebind PATCH expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("unmarshal rebind response: %v", err)
	}
	if updated.GithubInstallationID == nil || *updated.GithubInstallationID != installOrgA2 {
		t.Fatalf("expected github_installation_id=%d after rebind, got %+v", installOrgA2, updated.GithubInstallationID)
	}

	// 6. Unbind path: explicit null clears github_installation_id cleanly.
	resp, body = doJSONRequest(t, http.MethodPatch, endpoint, userKeyA, map[string]any{
		"github_installation_id": nil,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unbind PATCH expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("unmarshal unbind response: %v", err)
	}
	if updated.GithubInstallationID != nil {
		t.Fatalf("expected github_installation_id=nil after unbind, got %d", *updated.GithubInstallationID)
	}

	// Verify atomic domain_events audit trail recorded all 3 binding transitions (bind, rebind, unbind).
	var auditCount int
	if err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM domain_events
		 WHERE org_id = $1 AND aggregate_id = $2 AND event_type = 'repository.github_installation.updated'`,
		orgA.ID, repoID,
	).Scan(&auditCount); err != nil {
		t.Fatalf("query domain_events count: %v", err)
	}
	if auditCount != 3 {
		t.Fatalf("expected 3 repository.github_installation.updated audit events, got %d", auditCount)
	}
}

func TestModeB_UpgradedRepoDispatchesViaGitHubAppTokenProvider(t *testing.T) {
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	org := seedOrg(t, "modeb-dispatch-upgrade")
	_, userKey := seedAPIKey(t, org.ID, nil, "admin", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove, quarantine.ScopeRunsIngest,
	})
	repoID := seedRepo(t, org.ID, "acme/pilot-upgrade")
	installID := allocInstallID()
	seedGitHubInstallation(t, org.ID, installID, "acme", []string{"acme/pilot-upgrade"})

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var (
		mu              sync.Mutex
		tokenMinted     bool
		tokenScopedRepo string
		dispatchedAuth  string
		dispatchedPath  string
	)
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == fmt.Sprintf("/app/installations/%d/access_tokens", installID):
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var req struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(req.Repositories) != 1 || req.Permissions["actions"] != "write" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			tokenMinted = true
			tokenScopedRepo = req.Repositories[0]
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_modeb_upgraded_repo_token"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dispatches"):
			mu.Lock()
			dispatchedAuth = r.Header.Get("Authorization")
			dispatchedPath = r.URL.Path
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ghStub.Close)

	appTP := &github.AppInstallationTokenProvider{
		AppID:                 "6499531",
		PrivateKey:            privKey,
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
	}
	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: true,
		TestOnly:     true,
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
		JobInserter: riverClient,
	}))
	t.Cleanup(srv.Close)

	// Upgrade the existing Mode A repo to Mode B via PATCH /api/v1/repos/{id}/github-installation.
	patchReq, _ := http.NewRequest(
		http.MethodPatch,
		fmt.Sprintf("%s/api/v1/repos/%s/github-installation", srv.URL, repoID),
		strings.NewReader(fmt.Sprintf(`{"github_installation_id":%d}`, installID)),
	)
	patchReq.Header.Set("Authorization", "Bearer "+userKey)
	patchReq.Header.Set("Content-Type", "application/json")
	patchResp, err := srv.Client().Do(patchReq)
	if err != nil {
		t.Fatalf("PATCH github-installation: %v", err)
	}
	patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on PATCH github-installation, got %d", patchResp.StatusCode)
	}

	// Create a quarantine record and trigger a HEARTBEAT rerun via the Mode B GitHub App dispatcher.
	qReq, _ := http.NewRequest(
		http.MethodPost,
		srv.URL+"/api/v1/quarantines",
		strings.NewReader(fmt.Sprintf(`{
			"repo_id": %q,
			"identity": {"suite":"e2e","file_path":"tests/flaky.spec.ts","test_title":"mode b upgrade"},
			"enforcement_mode": "soft_fail",
			"reason_summary": "verify mode b dispatch after upgrade"
		}`, repoID)),
	)
	qReq.Header.Set("Authorization", "Bearer "+userKey)
	qReq.Header.Set("Content-Type", "application/json")
	qResp, err := srv.Client().Do(qReq)
	if err != nil {
		t.Fatalf("POST /api/v1/quarantines: %v", err)
	}
	var createdQ struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.NewDecoder(qResp.Body).Decode(&createdQ); err != nil {
		qResp.Body.Close()
		t.Fatalf("decode quarantine: %v", err)
	}
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on create quarantine, got %d", qResp.StatusCode)
	}

	rReq, _ := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("%s/api/v1/quarantines/%s/reruns", srv.URL, createdQ.ID),
		strings.NewReader(`{"mode":"HEARTBEAT","trigger_reason":"mode_b_upgrade_check"}`),
	)
	rReq.Header.Set("Authorization", "Bearer "+userKey)
	rReq.Header.Set("Content-Type", "application/json")
	rResp, err := srv.Client().Do(rReq)
	if err != nil {
		t.Fatalf("POST /reruns: %v", err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on create rerun, got %d", rResp.StatusCode)
	}

	waitForCondition(t, 10*time.Second, "mode B workflow_dispatch via AppInstallationTokenProvider", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return tokenMinted && dispatchedPath != ""
	})

	mu.Lock()
	defer mu.Unlock()
	if tokenScopedRepo != "pilot-upgrade" {
		t.Fatalf("expected single-repo scoped token for pilot-upgrade, got %q", tokenScopedRepo)
	}
	if dispatchedAuth != "Bearer ghs_modeb_upgraded_repo_token" {
		t.Fatalf("expected Mode B installation token on dispatch, got %q", dispatchedAuth)
	}
	if dispatchedPath != "/repos/acme/pilot-upgrade/actions/workflows/quarantine-rerun.yml/dispatches" {
		t.Fatalf("unexpected dispatch path %q", dispatchedPath)
	}
}
