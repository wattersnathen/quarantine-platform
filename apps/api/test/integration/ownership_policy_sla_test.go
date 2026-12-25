package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

// stubGitHubOwnershipServer simulates GitHub Contents (.github/CODEOWNERS) and Commits
// (git blame fallback) APIs strictly over loopback for Slice 3A integration tests.
type stubGitHubOwnershipServer struct {
	server *httptest.Server

	mu         sync.Mutex
	codeowners map[string]string // "owner/repo:.github/CODEOWNERS" -> raw content
	commits    map[string]string // "owner/repo:path/to/file" -> author github login
	calls      atomic.Int32
}

func newStubGitHubOwnershipServer(t *testing.T) *stubGitHubOwnershipServer {
	t.Helper()
	stub := &stubGitHubOwnershipServer{
		codeowners: make(map[string]string),
		commits:    make(map[string]string),
	}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub.calls.Add(1)
		// /repos/{owner}/{repo}/contents/{path...}
		trimmed := strings.TrimPrefix(r.URL.Path, "/repos/")
		parts := strings.SplitN(trimmed, "/", 4)
		if len(parts) < 3 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		repoFull := parts[0] + "/" + parts[1]
		switch parts[2] {
		case "contents":
			if len(parts) < 4 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			filePath := parts[3]
			stub.mu.Lock()
			content, ok := stub.codeowners[repoFull+":"+filePath]
			stub.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":     "file",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
			return
		case "commits":
			filePath := r.URL.Query().Get("path")
			stub.mu.Lock()
			author, ok := stub.commits[repoFull+":"+filePath]
			stub.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if !ok {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"sha": "abc123def456",
					"author": map[string]any{
						"login": author,
					},
					"commit": map[string]any{
						"author": map[string]any{
							"name":  author,
							"email": author + "@example.com",
						},
					},
				},
			})
			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubGitHubOwnershipServer) setCodeowners(repoFull, path, content string) {
	s.mu.Lock()
	s.codeowners[repoFull+":"+path] = content
	s.mu.Unlock()
}

func (s *stubGitHubOwnershipServer) setLastCommitAuthor(repoFull, filePath, login string) {
	s.mu.Lock()
	s.commits[repoFull+":"+filePath] = login
	s.mu.Unlock()
}

type ownershipSLAHarness struct {
	riverClient *river.Client[pgx.Tx]
	server      *httptest.Server
	ghOwnerStub *stubGitHubOwnershipServer
	slackStub   *stubSlackServer
	jiraStub    *stubJiraServer
	cipher      secrets.Cipher
}

func newOwnershipSLAHarness(t *testing.T, startWorkers bool) *ownershipSLAHarness {
	t.Helper()
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = byte(i + 7)
	}
	cipher, err := secrets.NewAESGCMCipher(keyBytes, "v1")
	if err != nil {
		t.Fatalf("new AES-GCM cipher: %v", err)
	}

	ghOwnerStub := newStubGitHubOwnershipServer(t)
	slackStub := newStubSlackServer(t)
	jiraStub := newStubJiraServer(t, 0, "")

	ownerClient := github.NewHTTPOwnershipClient(github.OwnershipClientConfig{
		BaseURL:               ghOwnerStub.server.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test_owner_token",
		AllowAnyOrgForTest:    true,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)
	qSvc.SetOwnershipClient(ownerClient)

	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, nil, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     startWorkers,
		TestOnly:                         true,
		HeartbeatInterval:                24 * time.Hour,
		SLASweepInterval:                 24 * time.Hour,
		RetireSweepInterval:              24 * time.Hour,
		FastRetryForTest:                 true,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		OwnershipClient:                  ownerClient,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(rc)

	if startWorkers {
		if err := rc.Start(context.Background()); err != nil {
			t.Fatalf("start river client: %v", err)
		}
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = rc.Stop(stopCtx)
		})
	}

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      rc,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		OwnershipClient:                  ownerClient,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	return &ownershipSLAHarness{
		riverClient: rc,
		server:      srv,
		ghOwnerStub: ghOwnerStub,
		slackStub:   slackStub,
		jiraStub:    jiraStub,
		cipher:      cipher,
	}
}

func (h *ownershipSLAHarness) doJSON(t *testing.T, method, path, bearer string, body any) (*http.Response, []byte) {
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
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, b
}

// TestLayeredPolicyYAMLAndSpecOverrides verifies:
// 1. Deterministic precedence: platform_default -> org_policy -> repo_config (quarantine.yaml) -> spec_override.
// 2. Hard-limit clamping (org ceilings + non-overridable Invariants #14 and #15) with full per-field provenance.
// 3. Invalid quarantine.yaml (syntax or state-override keys) fails 400, records quarantine_yaml_error, and preserves prior valid policy.
// 4. RBAC (agent/CI rejected 403 on policy mutation) and cross-tenant RLS isolation (Org B cannot read/mutate Org A).
func TestLayeredPolicyYAMLAndSpecOverrides(t *testing.T) {
	h := newOwnershipSLAHarness(t, false)

	orgA := seedOrg(t, "policy-a")
	orgB := seedOrg(t, "policy-b")
	repoA := seedRepo(t, orgA.ID, "acme/web-a")
	repoB := seedRepo(t, orgB.ID, "beta/web-b")

	allHumanScopes := []string{"org:read", "repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest"}
	_, userKeyA := seedAPIKey(t, orgA.ID, nil, "admin-a", "user", allHumanScopes)
	_, repoScopedUserKeyA := seedAPIKey(t, orgA.ID, &repoA, "repo-admin-a", "user", allHumanScopes)
	_, userKeyB := seedAPIKey(t, orgB.ID, nil, "admin-b", "user", allHumanScopes)
	_, agentKeyA := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{"repos:read", "repos:write", "quarantine:read", "quarantine:propose"})

	// 1. Agent AND repo-scoped user keys cannot mutate org-wide policy (CWE-862 / Invariant #15).
	resp, _ := h.doJSON(t, http.MethodPut, "/api/v1/orgs/current/policy", agentKeyA, map[string]any{
		"sla_days": 5,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent updating org policy, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/orgs/current/policy", repoScopedUserKeyA, map[string]any{
		"sla_days": 5,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for repo-scoped user key updating org policy, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), agentKeyA, map[string]any{
		"sla_days": 5,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent updating repo policy, got %d", resp.StatusCode)
	}

	// 1b. Repository registration enforces the exact same policy publication boundary (no agent bypass, no spoofed YAML revision).
	resp, _ = h.doJSON(t, http.MethodPost, "/api/v1/repos", agentKeyA, map[string]any{
		"github_full_name": "acme/agent-policy-bypass",
		"policy_config": map[string]any{
			"spec_overrides": []map[string]any{
				{"file_pattern": "tests/**", "auto_unquarantine_after_burnin": true},
			},
		},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent setting policy_config on POST /repos, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/orgs/current/policy", userKeyA, map[string]any{
		"config_revision": "quarantine.yaml@fake",
		"sla_days":        5,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved quarantine.yaml@ config_revision on PUT /orgs/current/policy, got %d", resp.StatusCode)
	}

	// 2. Human admin sets org_policy with org hard ceilings.
	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/orgs/current/policy", userKeyA, map[string]any{
		"sla_days":                   12,
		"hard_max_sla_days":          10,
		"hard_max_quarantined_specs": 4,
		"hard_max_stale_retire_days": 20,
		"sla_escalation_team_hours":  24,
		"sla_escalation_em_hours":    72,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /orgs/current/policy failed (%d): %s", resp.StatusCode, string(body))
	}

	// 3. Sync valid quarantine.yaml on Repo A with spec_overrides and attempted ceiling breaches.
	validYAML := `
default_enforcement_mode: skip
sla_days: 30
max_quarantined_specs: 15
stale_spec_retire_days: 60
burn_in_runs: 6
drift_blocks_ci: true
agents_cannot_self_approve: false
jira_done_requires_burnin: false
spec_overrides:
  - file_pattern: "tests/checkout/**"
    suite: "web-e2e"
    default_enforcement_mode: soft_fail
    sla_days: 5
    stale_spec_retire_days: 15
`
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/policy/sync-yaml", repoA), userKeyA, map[string]any{
		"yaml":       validYAML,
		"commit_sha": "a1b2c3d4e5f6",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /repos/{id}/policy/sync-yaml failed (%d): %s", resp.StatusCode, string(body))
	}

	var repoPolicyResp struct {
		policy.ResolvedPolicySnapshot
		QuarantineYAMLSHA   string `json:"quarantine_yaml_sha"`
		QuarantineYAMLError string `json:"quarantine_yaml_error"`
		Budget              struct {
			ActiveCount int  `json:"active_count"`
			Limit       int  `json:"limit"`
			Remaining   int  `json:"remaining"`
			Exceeded    bool `json:"exceeded"`
		} `json:"budget"`
	}
	if err := json.Unmarshal(body, &repoPolicyResp); err != nil {
		t.Fatalf("decode sync-yaml response: %v", err)
	}
	if repoPolicyResp.Effective.SLADays != 10 {
		t.Fatalf("expected sla_days clamped to org hard ceiling 10, got %d", repoPolicyResp.Effective.SLADays)
	}
	if repoPolicyResp.Effective.MaxQuarantinedSpecs != 4 {
		t.Fatalf("expected max_quarantined_specs clamped to org hard ceiling 4, got %d", repoPolicyResp.Effective.MaxQuarantinedSpecs)
	}
	if repoPolicyResp.Effective.StaleSpecRetireDays != 20 {
		t.Fatalf("expected stale_spec_retire_days clamped to org hard ceiling 20, got %d", repoPolicyResp.Effective.StaleSpecRetireDays)
	}
	if !repoPolicyResp.Effective.AgentsCannotSelfApprove || !repoPolicyResp.Effective.JiraDoneRequiresBurnIn {
		t.Fatalf("expected hard invariants #14/#15 to remain true despite YAML override attempt")
	}
	if repoPolicyResp.Provenance["burn_in_runs"].Source != policy.SourceRepoConfig ||
		!strings.Contains(repoPolicyResp.Provenance["burn_in_runs"].Ref, "quarantine.yaml@a1b2c3d4e5f6") {
		t.Fatalf("unexpected burn_in_runs provenance: %+v", repoPolicyResp.Provenance["burn_in_runs"])
	}
	if repoPolicyResp.Budget.Limit != 4 || repoPolicyResp.Budget.Remaining != 4 || repoPolicyResp.Budget.Exceeded {
		t.Fatalf("unexpected budget snapshot: %+v", repoPolicyResp.Budget)
	}

	// 4. Spec-aware GET /effective-policy resolves matching spec_override layer with provenance
	// (including dot-segment normalization matching persisted spec paths).
	resp, body = h.doJSON(t, http.MethodGet,
		fmt.Sprintf("/api/v1/repos/%s/effective-policy?file_path=tests/./checkout/pay.spec.ts&suite=web-e2e", repoA),
		userKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /effective-policy with spec filters failed (%d): %s", resp.StatusCode, string(body))
	}
	var specPolicyResp policy.ResolvedPolicySnapshot
	if err := json.Unmarshal(body, &specPolicyResp); err != nil {
		t.Fatalf("decode spec effective policy: %v", err)
	}
	if specPolicyResp.Effective.DefaultEnforcementMode != policy.ModeSoftFail {
		t.Fatalf("expected spec_override default_enforcement_mode=soft_fail, got %s", specPolicyResp.Effective.DefaultEnforcementMode)
	}
	if specPolicyResp.Effective.SLADays != 5 || specPolicyResp.Provenance["sla_days"].Source != policy.SourceSpecOverride {
		t.Fatalf("expected spec_override sla_days=5, got %d (%+v)", specPolicyResp.Effective.SLADays, specPolicyResp.Provenance["sla_days"])
	}
	if specPolicyResp.Effective.StaleSpecRetireDays != 15 {
		t.Fatalf("expected spec_override stale_spec_retire_days=15, got %d", specPolicyResp.Effective.StaleSpecRetireDays)
	}

	// 5. Invalid YAML (attempting unknown/state-override key) returns 400, records error, and preserves prior valid policy.
	badYAML := `
quarantined_specs:
  - tests/checkout/pay.spec.ts
`
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/policy/sync-yaml", repoA), userKeyA, map[string]any{
		"yaml":       badYAML,
		"commit_sha": "deadbeef1234",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid quarantine.yaml with forbidden key, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), userKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /effective-policy after bad YAML failed (%d): %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &repoPolicyResp); err != nil {
		t.Fatalf("decode effective policy after bad YAML: %v", err)
	}
	if repoPolicyResp.Effective.BurnInRuns != 6 || repoPolicyResp.QuarantineYAMLSHA != "a1b2c3d4e5f6" {
		t.Fatalf("expected previous valid policy & SHA preserved after bad YAML, got burn_in=%d sha=%q", repoPolicyResp.Effective.BurnInRuns, repoPolicyResp.QuarantineYAMLSHA)
	}
	if repoPolicyResp.QuarantineYAMLError == "" {
		t.Fatalf("expected quarantine_yaml_error to be recorded after rejected YAML sync")
	}

	// 6. Negative cross-tenant RLS isolation: Org B cannot read/mutate Org A's repo policy,
	// and Org A's org_policy does not leak into Org B.
	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), userKeyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant GET effective-policy, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), userKeyB, map[string]any{"sla_days": 3})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant PUT repo policy, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/repos/%s/policy/sync-yaml", repoA), userKeyB, map[string]any{
		"yaml":       "sla_days: 3",
		"commit_sha": "1111111",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant sync-yaml, got %d", resp.StatusCode)
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoB), userKeyB, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Org B GET own effective-policy failed (%d): %s", resp.StatusCode, string(body))
	}
	var orgBPolicy policy.ResolvedPolicySnapshot
	if err := json.Unmarshal(body, &orgBPolicy); err != nil {
		t.Fatalf("decode Org B policy: %v", err)
	}
	if orgBPolicy.Effective.SLADays != policy.PlatformDefaults().SLADays {
		t.Fatalf("Org A policy leaked into Org B! expected default %d, got %d", policy.PlatformDefaults().SLADays, orgBPolicy.Effective.SLADays)
	}
}

// TestQuarantineBudgetEnforcementAndConcurrency verifies that concurrent proposal approvals
// serialize via LockRepositoryForUpdate and cannot exceed max_quarantined_specs.
func TestQuarantineBudgetEnforcementAndConcurrency(t *testing.T) {
	h := newOwnershipSLAHarness(t, false)

	org := seedOrg(t, "budget")
	repoID := seedRepo(t, org.ID, "acme/budget-repo")
	_, humanKey := seedAPIKey(t, org.ID, nil, "human-budget", "user",
		[]string{"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve"})
	_, agentKey := seedAPIKey(t, org.ID, nil, "agent-budget", "agent",
		[]string{"quarantine:read", "quarantine:propose"})

	// Set repo budget cap to 2 active quarantines.
	resp, body := h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoID), humanKey, map[string]any{
		"max_quarantined_specs": 2,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set repo budget failed (%d): %s", resp.StatusCode, string(body))
	}

	// Activate 1 quarantine directly (remaining budget = 1).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanKey, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoID,
		"reason_summary": "seed active #1",
		"owner_handle":   "@alice",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/budget-1.spec.ts",
			"test_title": "spec 1",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create active #1 failed (%d): %s", resp.StatusCode, string(body))
	}

	// Create 2 proposals (proposals do NOT consume active budget).
	var propIDs [2]uuid.UUID
	for i := 0; i < 2; i++ {
		resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", agentKey, map[string]any{
			"action":         "propose",
			"repo_id":        repoID,
			"reason_summary": fmt.Sprintf("proposal #%d", i+2),
			"identity": map[string]any{
				"suite":      "e2e",
				"file_path":  fmt.Sprintf("tests/budget-%d.spec.ts", i+2),
				"test_title": fmt.Sprintf("spec %d", i+2),
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create proposal #%d failed (%d): %s", i+2, resp.StatusCode, string(body))
		}
		var detail quarantine.QuarantineDetailDTO
		if err := json.Unmarshal(body, &detail); err != nil {
			t.Fatalf("decode proposal #%d: %v", i+2, err)
		}
		propIDs[i] = detail.ID
	}

	// Concurrently approve both proposals: exactly 1 must succeed (200) and 1 must fail (409 budget_exceeded).
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		budgetErr atomic.Int32
		otherErr  atomic.Int32
	)
	startCh := make(chan struct{})
	for i := 0; i < 2; i++ {
		id := propIDs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			r, b := h.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", id), humanKey, map[string]any{
				"target_state": "QUARANTINED",
			})
			switch r.StatusCode {
			case http.StatusOK:
				succeeded.Add(1)
			case http.StatusConflict:
				if strings.Contains(string(b), "budget_exceeded") {
					budgetErr.Add(1)
				} else {
					otherErr.Add(1)
				}
			default:
				otherErr.Add(1)
			}
		}()
	}
	close(startCh)
	wg.Wait()

	if succeeded.Load() != 1 || budgetErr.Load() != 1 || otherErr.Load() != 0 {
		t.Fatalf("expected exactly 1 approval + 1 budget_exceeded, got ok=%d budget_exceeded=%d other=%d",
			succeeded.Load(), budgetErr.Load(), otherErr.Load())
	}

	// Verify GET /effective-policy reports budget exhausted (active=2, limit=2, remaining=0, exceeded=true).
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoID), humanKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET effective-policy failed (%d): %s", resp.StatusCode, string(body))
	}
	var eff struct {
		Budget struct {
			ActiveCount int  `json:"active_count"`
			Limit       int  `json:"limit"`
			Remaining   int  `json:"remaining"`
			Exceeded    bool `json:"exceeded"`
		} `json:"budget"`
	}
	if err := json.Unmarshal(body, &eff); err != nil {
		t.Fatalf("decode budget: %v", err)
	}
	if eff.Budget.ActiveCount != 2 || eff.Budget.Limit != 2 || eff.Budget.Remaining != 0 || !eff.Budget.Exceeded {
		t.Fatalf("unexpected budget state: %+v", eff.Budget)
	}
}

// TestOwnershipResolutionCodeownersAndGitBlame verifies:
// 1. Automatic async ownership.resolve River worker resolves CODEOWNERS (last-match-wins) outside DB tx.
// 2. Falls back to git blame (GitHub commits API) when no CODEOWNERS rule matches.
// 3. Preserves explicit manual owners unless forced via POST /api/v1/quarantines/{id}/resolve-owner.
// 4. Enforces cross-tenant RLS isolation and tenant-bound GitHub installation authorization (CWE-862).
func TestOwnershipResolutionCodeownersAndGitBlame(t *testing.T) {
	h := newOwnershipSLAHarness(t, true)

	orgA := seedOrg(t, "own-a")
	orgB := seedOrg(t, "own-b")
	const instA int64 = 77001
	seedGitHubInstallation(t, orgA.ID, instA, "acme", []string{"acme/shop"})
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/shop", `{}`)
	unboundRepoA := seedRepo(t, orgA.ID, "rogue/unbound")

	_, humanKeyA := seedAPIKey(t, orgA.ID, nil, "human-own-a", "user",
		[]string{"repos:read", "quarantine:read", "quarantine:propose", "quarantine:approve"})
	_, humanKeyB := seedAPIKey(t, orgB.ID, nil, "human-own-b", "user",
		[]string{"repos:read", "quarantine:read", "quarantine:propose", "quarantine:approve"})

	h.ghOwnerStub.setCodeowners("acme/shop", ".github/CODEOWNERS", strings.Join([]string{
		"# Global fallback",
		"* @acme/platform",
		"tests/checkout/** @acme/payments @alice",
	}, "\n"))
	h.ghOwnerStub.setLastCommitAuthor("acme/shop", "tests/legacy/old.spec.ts", "bob-dev")

	// Case A: Empty owner_handle -> async River worker resolves CODEOWNERS (@alice + @acme/payments).
	resp, body := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanKeyA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "flaky checkout timeout",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/checkout/pay.spec.ts",
			"test_title": "completes checkout",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create checkout quarantine failed (%d): %s", resp.StatusCode, string(body))
	}
	var recA quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &recA); err != nil {
		t.Fatalf("decode recA: %v", err)
	}

	waitForCondition(t, 5*time.Second, "CODEOWNERS async resolution for checkout spec", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", recA.ID), humanKeyA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var d quarantine.QuarantineDetailDTO
		if err := json.Unmarshal(b, &d); err != nil {
			return false
		}
		return d.OwnerHandle == "@alice" && d.OwnerTeam == "@acme/payments" && d.OwnerSource == "codeowners"
	})

	// Case B: Override CODEOWNERS without catch-all so legacy file falls back to git blame (@bob-dev).
	h.ghOwnerStub.setCodeowners("acme/shop", ".github/CODEOWNERS", "tests/checkout/** @acme/payments @alice\n")
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanKeyA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "flaky legacy spec",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/legacy/old.spec.ts",
			"test_title": "legacy flow",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create legacy quarantine failed (%d): %s", resp.StatusCode, string(body))
	}
	var recB quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &recB); err != nil {
		t.Fatalf("decode recB: %v", err)
	}

	waitForCondition(t, 5*time.Second, "git blame fallback async resolution for legacy spec", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", recB.ID), humanKeyA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var d quarantine.QuarantineDetailDTO
		if err := json.Unmarshal(b, &d); err != nil {
			return false
		}
		return d.OwnerHandle == "@bob-dev" && d.OwnerSource == "git_blame"
	})

	// Case C: Manual owner is preserved unless force=true is explicitly requested.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanKeyA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "manual owned flake",
		"owner_handle":   "@carol-manual",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/checkout/refund.spec.ts",
			"test_title": "processes refund",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create manual quarantine failed (%d): %s", resp.StatusCode, string(body))
	}
	var recC quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &recC); err != nil {
		t.Fatalf("decode recC: %v", err)
	}
	if recC.OwnerHandle != "@carol-manual" || recC.OwnerSource != "manual" {
		t.Fatalf("expected manual owner preserved on create, got handle=%q source=%q", recC.OwnerHandle, recC.OwnerSource)
	}

	// Non-forced resolve-owner keeps manual owner intact.
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recC.ID), humanKeyA, map[string]any{"force": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-forced resolve-owner failed (%d): %s", resp.StatusCode, string(body))
	}
	var resolveResp struct {
		Resolved    bool   `json:"resolved"`
		OwnerHandle string `json:"owner_handle"`
		OwnerSource string `json:"owner_source"`
	}
	if err := json.Unmarshal(body, &resolveResp); err != nil {
		t.Fatalf("decode resolveResp: %v", err)
	}
	if resolveResp.OwnerHandle != "@carol-manual" || resolveResp.OwnerSource != "manual" {
		t.Fatalf("expected manual owner untouched when force=false, got %+v", resolveResp)
	}

	// Forced resolve-owner refreshes from CODEOWNERS.
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recC.ID), humanKeyA, map[string]any{"force": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forced resolve-owner failed (%d): %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &resolveResp); err != nil {
		t.Fatalf("decode forced resolveResp: %v", err)
	}
	if !resolveResp.Resolved || resolveResp.OwnerHandle != "@alice" || resolveResp.OwnerSource != "codeowners" {
		t.Fatalf("expected forced resolve-owner to update to @alice (codeowners), got %+v", resolveResp)
	}

	// Case C2: When CODEOWNERS removes the team and leaves only `@alice`, refreshing clears obsolete automatic owner_team.
	h.ghOwnerStub.setCodeowners("acme/shop", ".github/CODEOWNERS", "tests/checkout/** @alice\n")
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recA.ID), humanKeyA, map[string]any{"force": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh resolve-owner failed (%d): %s", resp.StatusCode, string(body))
	}
	var refreshedResp struct {
		Resolved    bool   `json:"resolved"`
		OwnerHandle string `json:"owner_handle"`
		OwnerTeam   string `json:"owner_team"`
	}
	if err := json.Unmarshal(body, &refreshedResp); err != nil {
		t.Fatalf("decode refreshedResp: %v", err)
	}
	if !refreshedResp.Resolved || refreshedResp.OwnerHandle != "@alice" || refreshedResp.OwnerTeam != "" {
		t.Fatalf("expected obsolete automatic owner_team cleared on refresh, got %+v", refreshedResp)
	}

	// Case D: Cross-tenant negative test & unbound repo installation check (CWE-862).
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recA.ID), humanKeyB, map[string]any{"force": true})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for Org B calling resolve-owner on Org A record, got %d", resp.StatusCode)
	}

	callsBefore := h.ghOwnerStub.calls.Load()
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", humanKeyA, map[string]any{
		"action":         "quarantine",
		"repo_id":        unboundRepoA,
		"reason_summary": "unbound repo spec",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/checkout/unbound.spec.ts",
			"test_title": "unbound test",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create unbound repo quarantine failed (%d): %s", resp.StatusCode, string(body))
	}
	var recUnbound quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &recUnbound)
	// Wait deterministically for the background ownership.resolve job enqueued on create to finish
	// (expected cancelled because the repo has no authorized GitHub installation).
	waitForCondition(t, 5*time.Second, "background ownership.resolve job cancelled for unbound repo", func() bool {
		var state string
		err := sharedEnv.adminPool.QueryRow(context.Background(),
			`SELECT state::text FROM river.river_job WHERE kind = $1 AND args->>'quarantine_record_id' = $2 ORDER BY id DESC LIMIT 1`,
			quarantine.JobKindResolveOwnership, recUnbound.ID.String()).Scan(&state)
		return err == nil && state == "cancelled"
	})
	resp, _ = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recUnbound.ID), humanKeyA, map[string]any{"force": true})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for resolve-owner on repo without bound GitHub installation, got %d", resp.StatusCode)
	}
	if h.ghOwnerStub.calls.Load() != callsBefore {
		t.Fatalf("unbound repository must fail closed before making any outbound GitHub call")
	}

	// Case E: Explicit POST /resolve-owner fails closed with 503 when ownership client is unconfigured.
	unconfResp, _ := doJSONRequest(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/resolve-owner", recA.ID), humanKeyA, map[string]any{"force": true})
	if unconfResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ownership client is unconfigured, got %d", unconfResp.StatusCode)
	}
}

// TestSLASweepIdempotentTierEscalationAndTenantIsolation verifies:
// 1. Periodic SLASweepWorker iterates orgs via river_list_org_ids() and runs per-org WithTenantTx (FORCE RLS).
// 2. Advances sla_notified_tier monotonically (Owner=1 -> Team=2 -> EM=3) via state-guarded SQL.
// 3. Running the sweep twice produces ZERO duplicate domain_events or Slack escalation cards.
// 4. Org B is strictly isolated (0 Slack alerts / 0 SLA events).
func TestSLASweepIdempotentTierEscalationAndTenantIsolation(t *testing.T) {
	h := newOwnershipSLAHarness(t, true)

	orgA := seedOrg(t, "sla-a")
	orgB := seedOrg(t, "sla-b")
	repoA := seedRepo(t, orgA.ID, "acme/sla-app")
	repoB := seedRepo(t, orgB.ID, "beta/sla-app")

	scopes := []string{"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve"}
	_, keyA := seedAPIKey(t, orgA.ID, nil, "admin-sla-a", "user", scopes)
	_, keyB := seedAPIKey(t, orgB.ID, nil, "admin-sla-b", "user", scopes)

	// Configure Slack for both Org A and Org B so we prove Org B receives zero notifications.
	h.slackStub.registerBotToken("xoxb-sla-a", "T_SLA_A")
	h.slackStub.registerBotToken("xoxb-sla-b", "T_SLA_B")
	for _, tc := range []struct {
		key, team, tok, ch string
	}{
		{keyA, "T_SLA_A", "xoxb-sla-a", "C_SLA_A"},
		{keyB, "T_SLA_B", "xoxb-sla-b", "C_SLA_B"},
	} {
		resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", tc.key, map[string]any{
			"external_tenant_id": tc.team,
			"base_url":           h.slackStub.server.URL,
			"credentials": map[string]string{
				"bot_token":      tc.tok,
				"signing_secret": "slack_secret_123",
			},
			"settings": map[string]any{
				"default_channel":         tc.ch,
				"escalation_team_channel": tc.ch + "_TEAM",
				"escalation_em_channel":   tc.ch + "_EM",
			},
			"enabled": true,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("configure slack failed (%d): %s", resp.StatusCode, string(body))
		}
	}

	// Set custom SLA tier delays on Repo A: Team +24h, EM +72h.
	resp, body := h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), keyA, map[string]any{
		"sla_days":                  7,
		"sla_escalation_team_hours": 24,
		"sla_escalation_em_hours":   72,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set repoA SLA policy failed (%d): %s", resp.StatusCode, string(body))
	}

	// Seed 3 quarantined records in Org A and 1 non-breached record in Org B.
	var recIDs [3]uuid.UUID
	for i := 0; i < 3; i++ {
		resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
			"action":         "quarantine",
			"repo_id":        repoA,
			"reason_summary": fmt.Sprintf("sla spec %d", i+1),
			"owner_handle":   "@alice",
			"identity": map[string]any{
				"suite":      "e2e",
				"file_path":  fmt.Sprintf("tests/sla-%d.spec.ts", i+1),
				"test_title": fmt.Sprintf("sla test %d", i+1),
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create sla spec %d failed (%d): %s", i+1, resp.StatusCode, string(body))
		}
		var d quarantine.QuarantineDetailDTO
		_ = json.Unmarshal(body, &d)
		recIDs[i] = d.ID
	}

	// Org B record remains fresh (sla_due_at in the future).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", keyB, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoB,
		"reason_summary": "orgB fresh quarantine",
		"owner_handle":   "@zoe",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/orgb.spec.ts",
			"test_title": "orgb test",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create orgB quarantine failed (%d): %s", resp.StatusCode, string(body))
	}

	// Backdate Org A SLA due timestamps: -2h (Tier 1), -30h (Tier 2), -80h (Tier 3).
	now := time.Now().UTC()
	dues := []time.Time{now.Add(-2 * time.Hour), now.Add(-30 * time.Hour), now.Add(-80 * time.Hour)}
	for i, id := range recIDs {
		if _, err := sharedEnv.adminPool.Exec(context.Background(),
			`UPDATE quarantine_records SET sla_due_at = $1 WHERE id = $2`, dues[i], id); err != nil {
			t.Fatalf("backdate sla_due_at %d: %v", i, err)
		}
	}

	// Trigger SLA sweep #1 and wait deterministically for both River job completion and all 3 Slack cards.
	sweep1, err := h.riverClient.Insert(context.Background(), quarantine.SLASweepArgs{}, nil)
	if err != nil {
		t.Fatalf("insert SLA sweep #1: %v", err)
	}
	waitForRiverJobState(t, sweep1.Job.ID, "completed")
	waitForCondition(t, 5*time.Second, "3 Slack SLA escalation cards after sweep #1", func() bool {
		return len(h.slackStub.listMessages()) == 3
	})

	// Trigger SLA sweep #2 and wait deterministically for the River job to reach state='completed'
	// (no flaky time.Sleep): state-guarded SQL must emit 0 additional events or Slack messages!
	sweep2, err := h.riverClient.Insert(context.Background(), quarantine.SLASweepArgs{}, nil)
	if err != nil {
		t.Fatalf("insert SLA sweep #2: %v", err)
	}
	waitForRiverJobState(t, sweep2.Job.ID, "completed")

	msgs := h.slackStub.listMessages()
	if len(msgs) != 3 {
		t.Fatalf("expected exactly 3 Slack escalation cards across 2 sweeps (zero duplicates), got %d", len(msgs))
	}
	seenChannels := map[string]bool{}
	for _, m := range msgs {
		if !strings.HasPrefix(m.Channel, "C_SLA_A") {
			t.Fatalf("cross-tenant Slack leak detected: message sent to channel %q", m.Channel)
		}
		seenChannels[m.Channel] = true
	}
	if !seenChannels["C_SLA_A"] || !seenChannels["C_SLA_A_TEAM"] || !seenChannels["C_SLA_A_EM"] {
		t.Fatalf("expected tiered channel routing across Owner/Team/EM channels, got %+v", seenChannels)
	}

	// Verify DB sla_notified_tier = 1, 2, 3, sla_delivery_status = DELIVERED, and domain_events contain policy provenance.
	expectedTiers := []int16{1, 2, 3}
	for i, id := range recIDs {
		var tier int16
		var deliveryStatus string
		waitForCondition(t, 5*time.Second, fmt.Sprintf("sla_delivery_status=DELIVERED for record %d", i), func() bool {
			err := sharedEnv.adminPool.QueryRow(context.Background(),
				`SELECT sla_notified_tier, sla_delivery_status FROM quarantine_records WHERE id = $1`, id).Scan(&tier, &deliveryStatus)
			return err == nil && tier == expectedTiers[i] && deliveryStatus == "DELIVERED"
		})

		var evCount int
		var payloadBytes []byte
		if err := sharedEnv.adminPool.QueryRow(context.Background(),
			`SELECT COUNT(*), MAX(payload::text)::bytea FROM domain_events WHERE org_id = $1 AND aggregate_id = $2 AND event_type = 'quarantine.sla.breached'`,
			orgA.ID, id).Scan(&evCount, &payloadBytes); err != nil {
			t.Fatalf("query sla domain_events %d: %v", i, err)
		}
		if evCount != 1 {
			t.Fatalf("record %d expected exactly 1 quarantine.sla.breached event, got %d", i, evCount)
		}
		if !strings.Contains(string(payloadBytes), `"resolved_policy"`) {
			t.Fatalf("expected resolved_policy provenance in quarantine.sla.breached payload: %s", string(payloadBytes))
		}
	}

	var orgBEvents int
	if err := sharedEnv.adminPool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM domain_events WHERE org_id = $1 AND event_type = 'quarantine.sla.breached'`, orgB.ID).Scan(&orgBEvents); err != nil {
		t.Fatalf("query orgB sla events: %v", err)
	}
	if orgBEvents != 0 {
		t.Fatalf("expected 0 SLA events for Org B, got %d", orgBEvents)
	}
}

// TestStaleSpecAutoRetirementAndReappearance verifies:
// 1. StaleSpecRetireSweepWorker transitions stale QUARANTINED specs -> RETIRED through the centralized state machine.
// 2. Respects spec_override stale_spec_retire_days and recent default-branch Heartbeat activity for skip-mode specs.
// 3. Preserves historical quarantine_records (Invariant #10 — never deleted), writes provenance audit event, and comments on Jira.
// 4. Re-appearing in POST /api/v1/ingest/runs automatically restores RETIRED -> HEALTHY via the centralized state machine.
func TestStaleSpecAutoRetirementAndReappearance(t *testing.T) {
	h := newOwnershipSLAHarness(t, true)

	orgA := seedOrg(t, "retire-a")
	orgB := seedOrg(t, "retire-b")
	repoA := seedRepo(t, orgA.ID, "acme/retire-app")
	repoB := seedRepo(t, orgB.ID, "beta/retire-app")

	scopes := []string{"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest"}
	_, keyA := seedAPIKey(t, orgA.ID, nil, "admin-retire-a", "user", scopes)
	_, keyB := seedAPIKey(t, orgB.ID, nil, "admin-retire-b", "user", scopes)

	// Enable Jira for Org A to verify quarantine.spec.retired async comment delivery.
	h.jiraStub.registerSiteToken("jira_tok_a", "cloud-retire-a")
	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", keyA, map[string]any{
		"external_tenant_id": "cloud-retire-a",
		"base_url":           h.jiraStub.server.URL,
		"credentials": map[string]string{
			"email":          "bot@acme.com",
			"api_token":      "jira_tok_a",
			"webhook_secret": "jira_wh_secret",
		},
		"settings": map[string]any{
			"project_key": "QA",
			"issue_type":  "Bug",
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure jira failed (%d): %s", resp.StatusCode, string(body))
	}

	// Set repo stale_spec_retire_days = 14, with spec_override giving tests/slow/** 30 days.
	resp, body = h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), keyA, map[string]any{
		"stale_spec_retire_days": 14,
		"spec_overrides": []map[string]any{
			{
				"file_pattern":           "tests/slow/**",
				"stale_spec_retire_days": 30,
			},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set repoA retire policy failed (%d): %s", resp.StatusCode, string(body))
	}

	createQ := func(key string, repo uuid.UUID, filePath, title, mode string) quarantine.QuarantineDetailDTO {
		r, b := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", key, map[string]any{
			"action":           "quarantine",
			"repo_id":          repo,
			"enforcement_mode": mode,
			"reason_summary":   "stale test candidate",
			"owner_handle":     "@alice",
			"identity": map[string]any{
				"suite":      "e2e",
				"file_path":  filePath,
				"test_title": title,
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create quarantine %s failed (%d): %s", filePath, r.StatusCode, string(b))
		}
		var d quarantine.QuarantineDetailDTO
		_ = json.Unmarshal(b, &d)
		return d
	}

	staleRec := createQ(keyA, repoA, "tests/checkout/stale.spec.ts", "deleted spec", "soft_fail")
	slowRec := createQ(keyA, repoA, "tests/slow/keep.spec.ts", "slow spec with 30d override", "soft_fail")
	skipActiveRec := createQ(keyA, repoA, "tests/checkout/skip-active.spec.ts", "active skip spec", "skip")
	orgBRec := createQ(keyB, repoB, "tests/orgb/fresh.spec.ts", "orgB fresh spec", "soft_fail")

	// Also seed a wildcard (variant="*") quarantined spec and verify a concrete browser ("chromium")
	// run on main refreshes the wildcard spec's last_seen_on_default_branch_at so it is NOT falsely retired.
	rWild, bWild := h.doJSON(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"reason_summary": "wildcard browser flake",
		"owner_handle":   "@alice",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/checkout/wildcard.spec.ts",
			"test_title": "wildcard spec",
			"variant":    "*",
		},
	})
	if rWild.StatusCode != http.StatusCreated {
		t.Fatalf("create wildcard quarantine failed (%d): %s", rWild.StatusCode, string(bWild))
	}
	var wildcardRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(bWild, &wildcardRec)

	// Wait for Jira ticket creation on Org A records before retiring so retirement comment posts cleanly.
	waitForCondition(t, 5*time.Second, "Jira ticket creation for Org A quarantined records", func() bool {
		return h.jiraStub.createCount() >= 4
	})

	// Backdate timestamps:
	// - staleRec: 20 days stale on default branch (> 14d repo policy), even WITH a recent PR last_confirmed_at -> MUST RETIRE (PR failures never block default-branch retirement)
	// - slowRec: 20 days stale (< 30d spec_override) -> MUST STAY QUARANTINED
	// - skipActiveRec: 25 days stale on default branch, skip mode with NO completed HEARTBEAT after last activity -> MUST STAY QUARANTINED (platform skip directive cannot cause false retirement)
	// - wildcardRec: backdated 20 days, then refreshed by a concrete chromium pass on main -> MUST STAY QUARANTINED
	now := time.Now().UTC()
	twentyDaysAgo := now.Add(-20 * 24 * time.Hour)
	twentyFiveDaysAgo := now.Add(-25 * 24 * time.Hour)
	oneDayAgo := now.Add(-24 * time.Hour)

	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE test_specs SET created_at = $1, last_seen_at = $2, last_seen_on_default_branch_at = $1 WHERE id = $3`, []any{twentyDaysAgo, oneDayAgo, staleRec.TestSpecID}},
		{`UPDATE quarantine_records SET created_at = $1, quarantined_at = $1, last_confirmed_at = $2 WHERE id = $3`, []any{twentyDaysAgo, oneDayAgo, staleRec.ID}},

		{`UPDATE test_specs SET created_at = $1, last_seen_at = $1, last_seen_on_default_branch_at = $1 WHERE id = $2`, []any{twentyDaysAgo, slowRec.TestSpecID}},
		{`UPDATE quarantine_records SET created_at = $1, quarantined_at = $1, last_confirmed_at = $1 WHERE id = $2`, []any{twentyDaysAgo, slowRec.ID}},

		{`UPDATE test_specs SET created_at = $1, last_seen_at = $1, last_seen_on_default_branch_at = $1 WHERE id = $2`, []any{twentyFiveDaysAgo, skipActiveRec.TestSpecID}},
		{`UPDATE quarantine_records SET created_at = $1, quarantined_at = $1, last_confirmed_at = $1 WHERE id = $2`, []any{twentyFiveDaysAgo, skipActiveRec.ID}},

		{`UPDATE test_specs SET created_at = $1, last_seen_at = $1, last_seen_on_default_branch_at = $1 WHERE id = $2`, []any{twentyDaysAgo, wildcardRec.TestSpecID}},
		{`UPDATE quarantine_records SET created_at = $1, quarantined_at = $1, last_confirmed_at = $1 WHERE id = $2`, []any{twentyDaysAgo, wildcardRec.ID}},
	} {
		if _, err := sharedEnv.adminPool.Exec(context.Background(), stmt.sql, stmt.args...); err != nil {
			t.Fatalf("backdate spec/record: %v", err)
		}
	}

	// Concrete chromium pass on main for the wildcard spec refreshes wildcardRec.TestSpecID.last_seen_on_default_branch_at!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "wildrefresh1",
		"observations": []report.TestObservation{
			{
				Suite:      "e2e",
				FilePath:   "tests/checkout/wildcard.spec.ts",
				TestTitle:  "wildcard spec",
				Variant:    "chromium",
				RawOutcome: report.OutcomePassed,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("wildcard concrete variant ingest failed (%d): %s", resp.StatusCode, string(body))
	}

	// Trigger StaleSpecRetireSweepWorker and wait deterministically for job completion.
	retireJob, err := h.riverClient.Insert(context.Background(), quarantine.StaleSpecRetireSweepArgs{}, nil)
	if err != nil {
		t.Fatalf("insert retire sweep: %v", err)
	}
	waitForRiverJobState(t, retireJob.Job.ID, "completed")

	// Wait for staleRec -> RETIRED and Jira retirement comment.
	waitForCondition(t, 5*time.Second, "stale spec RETIRED + Jira comment", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", staleRec.ID), keyA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var d quarantine.QuarantineDetailDTO
		_ = json.Unmarshal(b, &d)
		return d.Status == quarantine.StateRetired && d.ResolvedAt != nil && h.jiraStub.commentCount() >= 1
	})

	// Assert slowRec, skipActiveRec, wildcardRec, and orgBRec remain QUARANTINED.
	for _, check := range []struct {
		name string
		key  string
		id   uuid.UUID
	}{
		{"slowRec", keyA, slowRec.ID},
		{"skipActiveRec", keyA, skipActiveRec.ID},
		{"wildcardRec", keyA, wildcardRec.ID},
		{"orgBRec", keyB, orgBRec.ID},
	} {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", check.id), check.key, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("get %s failed (%d): %s", check.name, r.StatusCode, string(b))
		}
		var d quarantine.QuarantineDetailDTO
		_ = json.Unmarshal(b, &d)
		if d.Status != quarantine.StateQuarantined || d.ResolvedAt != nil {
			t.Fatalf("expected %s to remain QUARANTINED, got status=%s resolved_at=%v", check.name, d.Status, d.ResolvedAt)
		}
	}

	// Assert historical RETIRED record is preserved (Invariant #10) and audit event contains policy provenance.
	var retiredEvPayload []byte
	if err := sharedEnv.adminPool.QueryRow(context.Background(),
		`SELECT payload FROM domain_events WHERE org_id = $1 AND aggregate_id = $2 AND event_type = 'quarantine.spec.retired'`,
		orgA.ID, staleRec.ID).Scan(&retiredEvPayload); err != nil {
		t.Fatalf("expected quarantine.spec.retired domain_event: %v", err)
	}
	if !strings.Contains(string(retiredEvPayload), `"stale_spec_retire_days"`) {
		t.Fatalf("expected stale_spec_retire_days provenance in retire event payload: %s", string(retiredEvPayload))
	}

	// Re-ingest a passing run on main containing the retired spec -> automatically restores RETIRED -> HEALTHY!
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "reappear123",
		"observations": []report.TestObservation{
			{
				Suite:      "e2e",
				FilePath:   "tests/checkout/stale.spec.ts",
				TestTitle:  "deleted spec",
				RawOutcome: report.OutcomePassed,
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("re-appearance ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var ingestResp quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &ingestResp); err != nil {
		t.Fatalf("decode ingestResp: %v", err)
	}
	if len(ingestResp.Results) != 1 || ingestResp.Results[0].SpecState != quarantine.StateHealthy {
		t.Fatalf("expected retired spec to transition RETIRED -> HEALTHY on re-appearance, got %+v", ingestResp.Results)
	}

	// Historical RETIRED quarantine_records row must STILL exist intact (Invariant #10).
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/specs/%s", staleRec.TestSpecID), keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get restored spec detail failed (%d): %s", resp.StatusCode, string(body))
	}
	var specDetail quarantine.TestSpecDetail
	if err := json.Unmarshal(body, &specDetail); err != nil {
		t.Fatalf("decode specDetail: %v", err)
	}
	if specDetail.Spec.CurrentState != quarantine.StateHealthy || specDetail.ActiveQuarantine != nil || len(specDetail.QuarantineHistory) != 1 || specDetail.QuarantineHistory[0].Status != quarantine.StateRetired {
		t.Fatalf("expected restored HEALTHY spec with preserved RETIRED history, got state=%s active=%v history=%d",
			specDetail.Spec.CurrentState, specDetail.ActiveQuarantine, len(specDetail.QuarantineHistory))
	}

	// Verify Inline #17: spec_override drift_blocks_ci=false on a drift_blocks_ci=true repo
	// persists spec_overrides_applied on test_runs.resolved_policy, spec_policy on results, and
	// resolved_policy on spec.failure.ingested so the audit record fully explains the CI verdict.
	resp, body = h.doJSON(t, http.MethodPut, fmt.Sprintf("/api/v1/repos/%s/policy", repoA), keyA, map[string]any{
		"drift_blocks_ci": true,
		"spec_overrides": []map[string]any{
			{
				"file_pattern":    "tests/slow/**",
				"drift_blocks_ci": false,
			},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set drift_blocks_ci spec override failed (%d): %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "pr/spec-policy-provenance",
		"commit_sha": "prov1234",
		"observations": []report.TestObservation{
			{
				Suite:        "e2e",
				FilePath:     "tests/slow/keep.spec.ts",
				TestTitle:    "slow spec with 30d override",
				RawOutcome:   report.OutcomeFailed,
				ErrorType:    "AssertionError",
				ErrorMessage: "brand new drift error message",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("spec override provenance ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var provIngest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &provIngest); err != nil {
		t.Fatalf("decode provIngest: %v", err)
	}
	if provIngest.CIVerdict != quarantine.VerdictPass {
		t.Fatalf("expected ci_verdict=pass via spec_override drift_blocks_ci=false, got %s", provIngest.CIVerdict)
	}
	if len(provIngest.Results) != 1 || provIngest.Results[0].SpecPolicy == nil || provIngest.Results[0].SpecPolicy.Effective.DriftBlocksCI {
		t.Fatalf("expected spec_policy provenance on IngestResultItem with drift_blocks_ci=false, got %+v", provIngest.Results)
	}
	if len(provIngest.ResolvedPolicy.SpecOverridesApplied) == 0 {
		t.Fatalf("expected spec_overrides_applied persisted on resolved_policy")
	}
	var storedRunPolicy []byte
	if err := sharedEnv.adminPool.QueryRow(context.Background(),
		`SELECT resolved_policy FROM test_runs WHERE id = $1`, provIngest.RunID).Scan(&storedRunPolicy); err != nil {
		t.Fatalf("query stored test_runs.resolved_policy: %v", err)
	}
	if !strings.Contains(string(storedRunPolicy), `"spec_overrides_applied"`) {
		t.Fatalf("expected spec_overrides_applied persisted in test_runs.resolved_policy: %s", string(storedRunPolicy))
	}
}
