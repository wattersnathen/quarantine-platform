package integration

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type jwksTestIssuer struct {
	keyID   string
	privKey *rsa.PrivateKey
	issuer  string
	server  *httptest.Server
}

func newJWKSTestIssuer(t *testing.T, issuer string) *jwksTestIssuer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	kid := "test-kid-" + uuid.NewString()[:8]

	jwk := map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
	}
	payload, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)

	return &jwksTestIssuer{
		keyID:   kid,
		privKey: priv,
		issuer:  issuer,
		server:  srv,
	}
}

func (j *jwksTestIssuer) signToken(t *testing.T, header map[string]any, claims map[string]any, signer *rsa.PrivateKey) string {
	t.Helper()
	if header == nil {
		header = map[string]any{"alg": "RS256", "typ": "JWT", "kid": j.keyID}
	}
	if signer == nil {
		signer = j.privKey
	}
	hdrJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal jwt header: %v", err)
	}
	clmJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func doServerJSONRequest(t *testing.T, srv *httptest.Server, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, srv.URL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := srv.Client().Do(req)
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

func TestClerkJWTAuth_MultiTenantIsolationAndRBAC(t *testing.T) {
	issuer := "https://clerk.test.quarantine.local"
	jwks := newJWKSTestIssuer(t, issuer)
	verifier := tenant.NewJWKSJWTVerifier(tenant.JWKSConfig{
		JWKSURL: jwks.server.URL,
		Issuer:  issuer,
	})
	apiSrv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JWTVerifier: verifier,
	}))
	defer apiSrv.Close()

	now := time.Now().UTC()
	extOrgA := "org_clerk_a_" + uuid.NewString()[:8]
	extOrgB := "org_clerk_b_" + uuid.NewString()[:8]

	// Clerk v1 top-level org claims (Org A admin)
	tokenOrgAAdmin := jwks.signToken(t, nil, map[string]any{
		"iss":      issuer,
		"sub":      "user_alice",
		"iat":      now.Add(-time.Minute).Unix(),
		"nbf":      now.Add(-time.Minute).Unix(),
		"exp":      now.Add(15 * time.Minute).Unix(),
		"org_id":   extOrgA,
		"org_slug": "acme-" + uuid.NewString()[:6],
		"org_role": "org:admin",
	}, nil)

	// Clerk v2 compact "o" claim format (Org B admin)
	tokenOrgBAdmin := jwks.signToken(t, nil, map[string]any{
		"iss": issuer,
		"sub": "user_bob",
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"o": map[string]any{
			"id":  extOrgB,
			"slg": "globex-" + uuid.NewString()[:6],
			"rol": "admin",
		},
	}, nil)

	// Org A viewer (read-only) & member (can quarantine, cannot mint keys)
	tokenOrgAViewer := jwks.signToken(t, nil, map[string]any{
		"iss":      issuer,
		"sub":      "user_viewer",
		"exp":      now.Add(15 * time.Minute).Unix(),
		"org_id":   extOrgA,
		"org_role": "org:viewer",
	}, nil)
	tokenOrgAMember := jwks.signToken(t, nil, map[string]any{
		"iss":      issuer,
		"sub":      "user_member",
		"exp":      now.Add(15 * time.Minute).Unix(),
		"org_id":   extOrgA,
		"org_role": "org:member",
	}, nil)

	// 1. Org A admin resolves/provisions tenant org and fetches current org
	resp, body := doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenOrgAAdmin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Org A Clerk JWT, got %d: %s", resp.StatusCode, string(body))
	}
	var orgADTO struct {
		ID                uuid.UUID `json:"id"`
		ExternalAuthOrgID string    `json:"external_auth_org_id"`
	}
	if err := json.Unmarshal(body, &orgADTO); err != nil {
		t.Fatalf("unmarshal org A: %v", err)
	}
	if orgADTO.ID == uuid.Nil || orgADTO.ExternalAuthOrgID != extOrgA {
		t.Fatalf("unexpected org A DTO: %+v", orgADTO)
	}

	// 2. Org B admin using Clerk v2 "o" claims resolves a distinct internal org ID
	resp, body = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Org B Clerk v2 JWT, got %d: %s", resp.StatusCode, string(body))
	}
	var orgBDTO struct {
		ID                uuid.UUID `json:"id"`
		ExternalAuthOrgID string    `json:"external_auth_org_id"`
	}
	if err := json.Unmarshal(body, &orgBDTO); err != nil {
		t.Fatalf("unmarshal org B: %v", err)
	}
	if orgBDTO.ID == uuid.Nil || orgBDTO.ID == orgADTO.ID || orgBDTO.ExternalAuthOrgID != extOrgB {
		t.Fatalf("expected distinct Org B, got %+v vs Org A %+v", orgBDTO, orgADTO)
	}

	// 3. Org A admin creates repo, mints CI API key, and creates quarantine
	resp, body = doServerJSONRequest(t, apiSrv, http.MethodPost, "/api/v1/repos", tokenOrgAAdmin, map[string]any{
		"github_full_name": "acme/web-app",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repo Org A: got %d: %s", resp.StatusCode, string(body))
	}
	var repoA struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(body, &repoA)

	resp, body = doServerJSONRequest(t, apiSrv, http.MethodPost, "/api/v1/api-keys", tokenOrgAAdmin, map[string]any{
		"name":       "Playwright CI",
		"repo_id":    repoA.ID,
		"actor_type": "ci",
		"scopes":     []string{"runs:ingest", "quarantine:read", "repos:read"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create api key Org A: got %d: %s", resp.StatusCode, string(body))
	}
	var keyResp struct {
		APIKey struct {
			ID uuid.UUID `json:"id"`
		} `json:"api_key"`
		PlaintextKey string `json:"plaintext_key"`
	}
	_ = json.Unmarshal(body, &keyResp)

	resp, body = doServerJSONRequest(t, apiSrv, http.MethodPost, "/api/v1/quarantines", tokenOrgAAdmin, map[string]any{
		"repo_id":          repoA.ID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky checkout stripe widget",
		"owner_handle":     "@checkout-team",
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "completes payment",
			"variant":            "chromium",
		},
		"failure": map[string]any{
			"error_type":     "TimeoutError",
			"error_message":  "locator.click: Timeout 30000ms exceeded",
			"failed_locator": "getByRole('button', { name: 'Pay' })",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine Org A: got %d: %s", resp.StatusCode, string(body))
	}
	var qA quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &qA)

	// 4. Negative cross-tenant isolation: Org B JWT cannot read or mutate ANY Org A resource
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/repos/"+repoA.ID.String(), tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant GET repo expected 404, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodDelete, "/api/v1/api-keys/"+keyResp.APIKey.ID.String(), tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE api-key expected 404, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/quarantines/"+qA.ID.String(), tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant GET quarantine expected 404, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/specs/"+qA.TestSpecID.String(), tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant GET spec expected 404, got %d", resp.StatusCode)
	}
	resp, body = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/specs", tokenOrgBAdmin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET /specs expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var orgBSpecs struct {
		Items []json.RawMessage `json:"items"`
	}
	_ = json.Unmarshal(body, &orgBSpecs)
	if len(orgBSpecs.Items) != 0 {
		t.Fatalf("expected 0 specs for Org B, leaked %d", len(orgBSpecs.Items))
	}

	// 5. Negative fail-closed JWT security checks
	// 5a. Personal account JWT (no org_id) -> 403 org_required
	tokenNoOrg := jwks.signToken(t, nil, map[string]any{
		"iss": issuer,
		"sub": "user_personal",
		"exp": now.Add(15 * time.Minute).Unix(),
	}, nil)
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenNoOrg, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("JWT without org_id expected 403, got %d", resp.StatusCode)
	}

	// 5b. Expired JWT -> 401
	tokenExpired := jwks.signToken(t, nil, map[string]any{
		"iss":    issuer,
		"sub":    "user_alice",
		"exp":    now.Add(-5 * time.Minute).Unix(),
		"org_id": extOrgA,
	}, nil)
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenExpired, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired JWT expected 401, got %d", resp.StatusCode)
	}

	// 5c. Wrong signing key -> 401
	wrongKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tokenWrongSig := jwks.signToken(t, nil, map[string]any{
		"iss":    issuer,
		"sub":    "user_alice",
		"exp":    now.Add(15 * time.Minute).Unix(),
		"org_id": extOrgA,
	}, wrongKey)
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenWrongSig, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid signature JWT expected 401, got %d", resp.StatusCode)
	}

	// 5d. Wrong issuer -> 401
	tokenWrongIss := jwks.signToken(t, nil, map[string]any{
		"iss":    "https://evil.example.com",
		"sub":    "user_alice",
		"exp":    now.Add(15 * time.Minute).Unix(),
		"org_id": extOrgA,
	}, nil)
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenWrongIss, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong issuer JWT expected 401, got %d", resp.StatusCode)
	}

	// 5e. Algorithm confusion (HS256 / none) -> 401
	tokenAlgNone := jwks.signToken(t, map[string]any{"alg": "none", "typ": "JWT", "kid": jwks.keyID}, map[string]any{
		"iss":    issuer,
		"sub":    "user_alice",
		"exp":    now.Add(15 * time.Minute).Unix(),
		"org_id": extOrgA,
	}, nil)
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/orgs/current", tokenAlgNone, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("alg=none JWT expected 401, got %d", resp.StatusCode)
	}

	// 6. Role RBAC: viewer can read specs/quarantines but cannot mutate; member can quarantine but cannot mint API keys
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodGet, "/api/v1/specs", tokenOrgAViewer, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /specs expected 200, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodPost, "/api/v1/api-keys", tokenOrgAViewer, map[string]any{
		"name": "blocked", "actor_type": "ci", "scopes": []string{"runs:ingest"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /api-keys expected 403, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodPost, "/api/v1/api-keys", tokenOrgAMember, map[string]any{
		"name": "blocked", "actor_type": "ci", "scopes": []string{"runs:ingest"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member POST /api-keys expected 403, got %d", resp.StatusCode)
	}
	resp, _ = doServerJSONRequest(t, apiSrv, http.MethodPatch, "/api/v1/quarantines/"+qA.ID.String(), tokenOrgAMember, map[string]any{
		"enforcement_mode": "skip",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member PATCH /quarantines expected 200, got %d", resp.StatusCode)
	}
}

func TestSpecsEndpoints_TimelineHistoryAndCrossTenantIsolation(t *testing.T) {
	orgA := seedOrg(t, "specs-a")
	orgB := seedOrg(t, "specs-b")
	repoA := seedRepo(t, orgA.ID, "acme/storefront")
	_, keyA := seedAPIKey(t, orgA.ID, nil, "admin-a", "user", []string{
		"org:read", "repos:read", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "admin-b", "user", []string{
		"org:read", "repos:read", "quarantine:read",
	})

	// 1. Ingest Run 1: failing checkout spec + passing login spec
	prNum := int32(42)
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"branch":     "feat/checkout",
		"commit_sha": "abc1234",
		"pr_number":  prNum,
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/checkout.spec.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders totals",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"duration_ms":        4200,
				"retry_count":        1,
				"error_type":         "TimeoutError",
				"error_message":      "Timeout 5000ms exceeded waiting for button",
				"stack_trace":        "at tests/checkout.spec.ts:18:10",
				"failed_locator":     "getByTestId('pay-btn')",
			},
			{
				"suite":       "web-e2e",
				"file_path":   "tests/login.spec.ts",
				"test_title":  "logs in user",
				"variant":     "chromium",
				"raw_outcome": "passed",
				"duration_ms": 900,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest run 1 failed: %d: %s", resp.StatusCode, string(body))
	}
	var ingest1 quarantine.IngestRunResponse
	_ = json.Unmarshal(body, &ingest1)

	var checkoutSpecID uuid.UUID
	for _, r := range ingest1.Results {
		if r.FilePath == "tests/checkout.spec.ts" {
			checkoutSpecID = r.TestSpecID
		}
	}
	if checkoutSpecID == uuid.Nil {
		t.Fatalf("missing checkout spec id in ingest response")
	}

	// 2. Quarantine checkout spec using exact observed failure fields (from spec detail / ingest)
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     checkoutSpecID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Known stripe iframe flake",
		"owner_handle":     "@payments",
		"failure": map[string]any{
			"error_type":     "TimeoutError",
			"error_message":  "Timeout 5000ms exceeded waiting for button",
			"stack_trace":    "at tests/checkout.spec.ts:18:10",
			"failed_locator": "getByTestId('pay-btn')",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine checkout spec failed: %d: %s", resp.StatusCode, string(body))
	}
	var checkoutQ quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &checkoutQ)

	// 3. Ingest Run 2: checkout spec fails with NEW error -> QUARANTINED_DRIFT
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"branch":     "main",
		"commit_sha": "def5678",
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/checkout.spec.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders totals",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"duration_ms":        1100,
				"error_type":         "AssertionError",
				"error_message":      "expect(received).toBe(500) got 0",
				"stack_trace":        "at tests/checkout.spec.ts:44:5",
				"failed_locator":     "getByTestId('total-amount')",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest run 2 failed: %d: %s", resp.StatusCode, string(body))
	}

	// Transition checkout spec QUARANTINED -> DRIFT_DETECTED through the centralized state machine
	resp, body = doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+checkoutQ.ID.String(), keyA, map[string]any{
		"target_state": "DRIFT_DETECTED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transition to DRIFT_DETECTED failed: %d: %s", resp.StatusCode, string(body))
	}

	// 4. Create a 3rd spec directly via POST /api/v1/quarantines with ZERO test_run_results (verifies NULL handling)
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id":        repoA,
		"reason_summary": "Pre-emptively quarantined spec without runs yet",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/empty-history.spec.ts",
			"test_title": "has no runs yet",
			"variant":    "webkit",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create no-run quarantine failed: %d: %s", resp.StatusCode, string(body))
	}
	var noRunQ quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &noRunQ)

	// 5. GET /api/v1/specs orders DRIFT_DETECTED first, handles nullable latest_run_at,
	// caps huge limits safely without int32 wraparound, and supports pagination + search.
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs?repo_id="+repoA.String()+"&limit=4294967297", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs failed: %d: %s", resp.StatusCode, string(body))
	}
	var listResp quarantine.ListSpecsPage
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal specs list: %v", err)
	}
	if len(listResp.Items) != 3 || listResp.HasMore {
		t.Fatalf("expected 3 specs with has_more=false (no int32 wraparound), got len=%d has_more=%v", len(listResp.Items), listResp.HasMore)
	}
	if listResp.Items[0].ID != checkoutSpecID || listResp.Items[0].CurrentState != "DRIFT_DETECTED" {
		t.Fatalf("expected DRIFT_DETECTED checkout spec pinned first, got %+v", listResp.Items[0])
	}
	if listResp.Items[0].LatestEffectiveOutcome == nil || *listResp.Items[0].LatestEffectiveOutcome != "QUARANTINED_DRIFT" {
		t.Fatalf("expected latest_effective_outcome=QUARANTINED_DRIFT, got %+v", listResp.Items[0].LatestEffectiveOutcome)
	}

	// Pagination: page 1 (limit=2, offset=0) -> has_more=true, next_offset=2; page 2 -> 1 item, has_more=false
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs?repo_id="+repoA.String()+"&limit=2&offset=0", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs page 1 failed: %d: %s", resp.StatusCode, string(body))
	}
	var page1 quarantine.ListSpecsPage
	_ = json.Unmarshal(body, &page1)
	if len(page1.Items) != 2 || !page1.HasMore || page1.NextOffset == nil || *page1.NextOffset != 2 {
		t.Fatalf("unexpected page 1: %+v", page1)
	}
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs?repo_id="+repoA.String()+"&limit=2&offset=2", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs page 2 failed: %d: %s", resp.StatusCode, string(body))
	}
	var page2 quarantine.ListSpecsPage
	_ = json.Unmarshal(body, &page2)
	if len(page2.Items) != 1 || page2.HasMore {
		t.Fatalf("unexpected page 2: %+v", page2)
	}

	// Search query parameter (literal substring — "_" must not act as a wildcard)
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs?repo_id="+repoA.String()+"&q=empty-history", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs search failed: %d: %s", resp.StatusCode, string(body))
	}
	var searchPage quarantine.ListSpecsPage
	_ = json.Unmarshal(body, &searchPage)
	if len(searchPage.Items) != 1 || searchPage.Items[0].ID != noRunQ.TestSpecID {
		t.Fatalf("expected search to match noRunQ spec, got %+v", searchPage.Items)
	}
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs?repo_id="+repoA.String()+"&q=empty_history", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs literal underscore search failed: %d: %s", resp.StatusCode, string(body))
	}
	var underscorePage quarantine.ListSpecsPage
	_ = json.Unmarshal(body, &underscorePage)
	if len(underscorePage.Items) != 0 {
		t.Fatalf("expected literal underscore search not to match empty-history, got %+v", underscorePage.Items)
	}

	// Retire noRunQ and verify resolved quarantine_history still exposes its audit events
	resp, body = doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+noRunQ.ID.String(), keyA, map[string]any{
		"target_state": "RETIRED",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retire noRunQ failed: %d: %s", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs/"+noRunQ.TestSpecID.String(), keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET retired spec detail failed: %d: %s", resp.StatusCode, string(body))
	}
	var retiredDetail quarantine.TestSpecDetail
	_ = json.Unmarshal(body, &retiredDetail)
	if retiredDetail.ActiveQuarantine != nil {
		t.Fatalf("expected nil active_quarantine after RETIRED, got %+v", retiredDetail.ActiveQuarantine)
	}
	if len(retiredDetail.QuarantineHistory) != 1 || len(retiredDetail.QuarantineHistory[0].Events) == 0 {
		t.Fatalf("expected resolved quarantine history to retain audit events, got %+v", retiredDetail.QuarantineHistory)
	}

	// 6. GET /api/v1/specs/{id} returns full detail + active quarantine + signatures + events + reverse-chronological run strip
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs/"+checkoutSpecID.String(), keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs/{id} failed: %d: %s", resp.StatusCode, string(body))
	}
	var detail quarantine.TestSpecDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("unmarshal spec detail: %v", err)
	}
	if detail.Spec.ID != checkoutSpecID || detail.Spec.RepoGithubFullName != "acme/storefront" {
		t.Fatalf("unexpected spec header: %+v", detail.Spec)
	}
	if detail.ActiveQuarantine == nil || len(detail.ActiveQuarantine.Signatures) != 1 || len(detail.ActiveQuarantine.Events) == 0 {
		t.Fatalf("expected active quarantine with primary signature and audit events, got %+v", detail.ActiveQuarantine)
	}
	if len(detail.QuarantineHistory) != 1 {
		t.Fatalf("expected 1 quarantine history record, got %d", len(detail.QuarantineHistory))
	}
	if len(detail.RecentResults) != 2 {
		t.Fatalf("expected 2 recent run results, got %d", len(detail.RecentResults))
	}
	if detail.RecentResults[0].EffectiveOutcome != "QUARANTINED_DRIFT" || detail.RecentResults[0].ErrorType != "AssertionError" {
		t.Fatalf("expected newest run result first (QUARANTINED_DRIFT / AssertionError), got %+v", detail.RecentResults[0])
	}
	if detail.RecentResults[1].EffectiveOutcome != "UNQUARANTINED_FAILURE" || detail.RecentResults[1].ErrorType != "TimeoutError" || detail.RecentResults[1].PRNumber == nil || *detail.RecentResults[1].PRNumber != 42 {
		t.Fatalf("expected older run result second (UNQUARANTINED_FAILURE / TimeoutError / PR 42), got %+v", detail.RecentResults[1])
	}

	// Spec with zero runs returns empty recent_results slice (never null)
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/specs/"+noRunQ.TestSpecID.String(), keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs/{noRun} failed: %d: %s", resp.StatusCode, string(body))
	}
	var noRunDetail quarantine.TestSpecDetail
	if err := json.Unmarshal(body, &noRunDetail); err != nil {
		t.Fatalf("unmarshal no-run spec detail: %v", err)
	}
	if noRunDetail.RecentResults == nil || len(noRunDetail.RecentResults) != 0 {
		t.Fatalf("expected empty non-nil recent_results, got %#v", noRunDetail.RecentResults)
	}

	// 7. Cross-tenant isolation: Org B gets 404 on Org A spec detail
	resp, _ = doJSONRequest(t, http.MethodGet, "/api/v1/specs/"+checkoutSpecID.String(), keyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant spec detail, got %d", resp.StatusCode)
	}
}
