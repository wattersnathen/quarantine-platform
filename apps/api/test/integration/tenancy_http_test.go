package integration

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestHealthz_NoAuthRequired(t *testing.T) {
	resp, body := doJSONRequest(t, http.MethodGet, "/healthz", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var payload map[string]string
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("unmarshal healthz: %v", err)
	}
	if payload["status"] != "ok" {
		t.Fatalf("expected status=ok, got %q", payload["status"])
	}
}

func TestAuth_FailClosed(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{name: "missing header", token: ""},
		{name: "unknown api key", token: "qtk_live_000000000000000000000000000000000000000000000000"},
		{name: "malformed token", token: "not-a-valid-token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", tc.token, nil)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d: %s", resp.StatusCode, string(body))
			}
		})
	}
}

func TestOrgsCurrent_CrossTenantIsolation(t *testing.T) {
	orgA := seedOrg(t, "http-org-a")
	orgB := seedOrg(t, "http-org-b")
	_, tokenA := seedAPIKey(t, orgA.ID, nil, "a-admin", "user", []string{"org:read"})
	_, tokenB := seedAPIKey(t, orgB.ID, nil, "b-admin", "user", []string{"org:read"})

	respA, bodyA := doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", tokenA, nil)
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("org A expected 200, got %d: %s", respA.StatusCode, string(bodyA))
	}
	var gotA struct {
		ID   uuid.UUID `json:"id"`
		Slug string    `json:"slug"`
	}
	if err := json.Unmarshal(bodyA, &gotA); err != nil {
		t.Fatalf("unmarshal org A: %v", err)
	}
	if gotA.ID != orgA.ID || gotA.Slug != orgA.Slug {
		t.Fatalf("expected org A (%s, %s), got (%s, %s)", orgA.ID, orgA.Slug, gotA.ID, gotA.Slug)
	}

	respB, bodyB := doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", tokenB, nil)
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("org B expected 200, got %d: %s", respB.StatusCode, string(bodyB))
	}
	var gotB struct {
		ID   uuid.UUID `json:"id"`
		Slug string    `json:"slug"`
	}
	if err := json.Unmarshal(bodyB, &gotB); err != nil {
		t.Fatalf("unmarshal org B: %v", err)
	}
	if gotB.ID != orgB.ID || gotB.Slug != orgB.Slug {
		t.Fatalf("expected org B (%s, %s), got (%s, %s)", orgB.ID, orgB.Slug, gotB.ID, gotB.Slug)
	}
}

func TestRepositories_CrossTenantIsolation(t *testing.T) {
	orgA := seedOrg(t, "repos-a")
	orgB := seedOrg(t, "repos-b")
	_, tokenA := seedAPIKey(t, orgA.ID, nil, "a-admin", "user", []string{"repos:read", "repos:write"})
	_, tokenB := seedAPIKey(t, orgB.ID, nil, "b-admin", "user", []string{"repos:read", "repos:write"})

	// Org A creates a repo
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/repos", tokenA, map[string]any{
		"github_full_name": "acme-a/playwright-app",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repo A expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var repoA struct {
		ID             uuid.UUID `json:"id"`
		OrgID          uuid.UUID `json:"org_id"`
		GithubFullName string    `json:"github_full_name"`
	}
	if err := json.Unmarshal(body, &repoA); err != nil {
		t.Fatalf("unmarshal repo A: %v", err)
	}
	if repoA.OrgID != orgA.ID {
		t.Fatalf("expected repoA.OrgID=%s, got %s", orgA.ID, repoA.OrgID)
	}

	// Org B creates a repo
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/repos", tokenB, map[string]any{
		"github_full_name": "beta-b/secret-app",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repo B expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var repoB struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(body, &repoB); err != nil {
		t.Fatalf("unmarshal repo B: %v", err)
	}

	// Org A lists repos -> sees ONLY Org A's repo
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/repos", tokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list repos A expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var listA struct {
		Items []struct {
			ID    uuid.UUID `json:"id"`
			OrgID uuid.UUID `json:"org_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &listA); err != nil {
		t.Fatalf("unmarshal list A: %v", err)
	}
	if len(listA.Items) != 1 || listA.Items[0].ID != repoA.ID {
		t.Fatalf("Org A list repos expected only [%s], got %+v", repoA.ID, listA.Items)
	}

	// Negative cross-tenant GET: Org A tries to fetch Org B's repo by exact UUID -> 404
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/repos/"+repoB.ID.String(), tokenA, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Org A GET Org B repo expected 404, got %d: %s", resp.StatusCode, string(body))
	}

	// Negative cross-tenant GET: Org B tries to fetch Org A's repo by exact UUID -> 404
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/repos/"+repoA.ID.String(), tokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Org B GET Org A repo expected 404, got %d: %s", resp.StatusCode, string(body))
	}
}

func TestAPIKeys_Lifecycle_CrossTenant_And_AgentGuardrail(t *testing.T) {
	orgA := seedOrg(t, "keys-a")
	orgB := seedOrg(t, "keys-b")
	repoB := seedRepo(t, orgB.ID, "beta-b/private")

	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "a-admin", "user", []string{"keys:manage", "org:read"})
	_, adminTokenB := seedAPIKey(t, orgB.ID, nil, "b-admin", "user", []string{"keys:manage", "org:read"})
	_, readOnlyCITokenA := seedAPIKey(t, orgA.ID, nil, "a-ci-ro", "ci", []string{"org:read"})

	// 1. Scope enforcement: CI key without keys:manage cannot mint or list keys -> 403
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/api-keys", readOnlyCITokenA, map[string]any{
		"name":       "unauthorized-key",
		"actor_type": "ci",
		"scopes":     []string{"org:read"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CI key without keys:manage expected 403, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Agent guardrail (Invariant #13): agent key with quarantine:approve MUST be rejected -> 400
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/api-keys", adminTokenA, map[string]any{
		"name":       "evil-agent-approver",
		"actor_type": "agent",
		"scopes":     []string{"quarantine:propose", "quarantine:approve"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("agent key with quarantine:approve expected 400, got %d: %s", resp.StatusCode, string(body))
	}

	// 3. Cross-tenant repo binding: Org A cannot mint a key scoped to Org B's repo -> 400/404
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/api-keys", adminTokenA, map[string]any{
		"name":       "cross-tenant-repo-key",
		"repo_id":    repoB,
		"actor_type": "ci",
		"scopes":     []string{"org:read"},
	})
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("minting Org A key bound to Org B repo expected 400 or 404, got %d: %s", resp.StatusCode, string(body))
	}

	// 4. Happy path: Org A mints a CI key
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/api-keys", adminTokenA, map[string]any{
		"name":       "playwright-ci",
		"actor_type": "ci",
		"scopes":     []string{"org:read", "repos:read"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint CI key expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var created struct {
		APIKey struct {
			ID        uuid.UUID `json:"id"`
			OrgID     uuid.UUID `json:"org_id"`
			KeyPrefix string    `json:"key_prefix"`
		} `json:"api_key"`
		PlaintextKey string `json:"plaintext_key"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created api key: %v", err)
	}
	if !strings.HasPrefix(created.PlaintextKey, "qtk_live_") {
		t.Fatalf("expected plaintext key prefix qtk_live_, got %q", created.PlaintextKey)
	}
	if created.APIKey.OrgID != orgA.ID {
		t.Fatalf("expected api_key.org_id=%s, got %s", orgA.ID, created.APIKey.OrgID)
	}

	// 5. Newly minted key authenticates immediately
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", created.PlaintextKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("newly minted key GET /orgs/current expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// 6. List keys never exposes key_hash and never leaks across orgs
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/api-keys", adminTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list api keys expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "key_hash") {
		t.Fatalf("API key list response must NEVER expose key_hash")
	}

	// 7. Negative cross-tenant DELETE: Org B attempts to revoke Org A's key -> 404
	resp, body = doJSONRequest(t, http.MethodDelete, "/api/v1/api-keys/"+created.APIKey.ID.String(), adminTokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Org B DELETE Org A key expected 404, got %d: %s", resp.StatusCode, string(body))
	}
	// Org A's key must STILL work after Org B's failed delete attempt
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", created.PlaintextKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Org A key should remain active after Org B delete attempt, got %d: %s", resp.StatusCode, string(body))
	}

	// 8. Org A revokes its own key -> 200, and subsequent use fails closed with 401
	resp, body = doJSONRequest(t, http.MethodDelete, "/api/v1/api-keys/"+created.APIKey.ID.String(), adminTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Org A DELETE own key expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/orgs/current", created.PlaintextKey, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked key must fail closed with 401, got %d: %s", resp.StatusCode, string(body))
	}
}
