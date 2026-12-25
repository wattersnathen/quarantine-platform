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
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type recordedJiraCreate struct {
	Fields map[string]any `json:"fields"`
}

type recordedJiraComment struct {
	IssueKey string
	Body     map[string]any
}

type stubJiraIssue struct {
	ID          string
	Key         string
	Description string
	Fields      map[string]any
}

type stubJiraServer struct {
	server *httptest.Server

	mu                     sync.Mutex
	failFirstCreate        int32
	createAttempts         atomic.Int32
	truncateFirstCreateRsp atomic.Bool
	rejectCustomField      string
	nextIssueNum           atomic.Int32
	createdIssues          []recordedJiraCreate
	issues                 []stubJiraIssue
	createdKeys            []string
	comments               []recordedJiraComment
	lastAuthorization      string
	// authToken -> authoritative cloudId (used to verify /rest/api/3/myself and /_edge/tenant_info)
	validTokenCloudID map[string]string
}

func newStubJiraServer(t *testing.T, failFirstCreate int32, rejectCustomField string) *stubJiraServer {
	t.Helper()
	stub := &stubJiraServer{
		failFirstCreate:   failFirstCreate,
		rejectCustomField: rejectCustomField,
		validTokenCloudID: make(map[string]string),
	}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		stub.mu.Lock()
		stub.lastAuthorization = auth
		stub.mu.Unlock()

		// GET /rest/api/3/myself -> authenticate credentials
		if r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/myself" {
			if _, ok := stub.lookupCloudIDForAuth(auth); !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accountId":"bot-acct-1"}`))
			return
		}

		// GET /_edge/tenant_info -> authoritative Jira Cloud site identity
		if r.Method == http.MethodGet && r.URL.Path == "/_edge/tenant_info" {
			cloudID, ok := stub.lookupCloudIDForAuth(auth)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"cloudId":%q}`, cloudID)
			return
		}

		// GET /rest/api/3/search/jql -> remote correlation reconciliation
		if r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/search/jql" {
			jql := r.URL.Query().Get("jql")
			var matched []map[string]any
			stub.mu.Lock()
			for _, iss := range stub.issues {
				if idx := strings.Index(iss.Description, "qp-record-"); idx >= 0 {
					end := idx + len("qp-record-") + 36
					if end <= len(iss.Description) {
						tag := iss.Description[idx:end]
						if strings.Contains(jql, tag) {
							matched = append(matched, map[string]any{"id": iss.ID, "key": iss.Key})
							break
						}
					}
				}
			}
			stub.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"issues": matched})
			return
		}

		// POST /rest/api/3/issue -> create ticket
		if r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue" {
			n := stub.createAttempts.Add(1)
			if n <= stub.failFirstCreate {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"errorMessages":["jira outage 500"]}`))
				return
			}
			var payload recordedJiraCreate
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errorMessages":["invalid json"]}`))
				return
			}
			if stub.rejectCustomField != "" {
				if _, exists := payload.Fields[stub.rejectCustomField]; exists {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = fmt.Fprintf(w, `{"errorMessages":[],"errors":{"%s":"Field '%s' cannot be set on this screen"}}`, stub.rejectCustomField, stub.rejectCustomField)
					return
				}
			}
			issueNum := stub.nextIssueNum.Add(1)
			key := fmt.Sprintf("QA-%d", issueNum)
			descRaw, _ := json.Marshal(payload.Fields["description"])
			stub.mu.Lock()
			stub.createdIssues = append(stub.createdIssues, payload)
			stub.createdKeys = append(stub.createdKeys, key)
			stub.issues = append(stub.issues, stubJiraIssue{
				ID:          fmt.Sprintf("%d", 10000+issueNum),
				Key:         key,
				Description: string(descRaw),
				Fields:      payload.Fields,
			})
			stub.mu.Unlock()

			// Simulate remote commit succeeded but response was truncated/corrupted on first attempt.
			if stub.truncateFirstCreateRsp.CompareAndSwap(true, false) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"truncated`))
				return
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"id":"%d","key":"%s","self":"%s/rest/api/3/issue/%d"}`, 10000+issueNum, key, stub.server.URL, 10000+issueNum)
			return
		}

		// POST /rest/api/3/issue/{key}/comment -> add comment
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/rest/api/3/issue/") && strings.HasSuffix(r.URL.Path, "/comment") {
			trimmed := strings.TrimPrefix(r.URL.Path, "/rest/api/3/issue/")
			issueKey := strings.TrimSuffix(trimmed, "/comment")
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.mu.Lock()
			stub.comments = append(stub.comments, recordedJiraComment{IssueKey: issueKey, Body: body})
			stub.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"50001"}`))
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubJiraServer) registerSiteToken(apiToken, cloudID string) {
	s.mu.Lock()
	s.validTokenCloudID[apiToken] = cloudID
	s.mu.Unlock()
}

func (s *stubJiraServer) lookupCloudIDForAuth(authHeader string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.HasPrefix(authHeader, "Bearer ") {
		tok := strings.TrimPrefix(authHeader, "Bearer ")
		id, ok := s.validTokenCloudID[tok]
		return id, ok
	}
	if strings.HasPrefix(authHeader, "Basic ") {
		raw, err := decodeBasicToken(strings.TrimPrefix(authHeader, "Basic "))
		if err != nil {
			return "", false
		}
		id, ok := s.validTokenCloudID[raw]
		return id, ok
	}
	return "", false
}

func decodeBasicToken(b64 string) (string, error) {
	// Basic base64(email:api_token) -> return api_token portion
	req, _ := http.NewRequest(http.MethodGet, "http://localhost", nil)
	req.Header.Set("Authorization", "Basic "+b64)
	_, pass, ok := req.BasicAuth()
	if !ok {
		return "", fmt.Errorf("invalid basic auth")
	}
	return pass, nil
}

func (s *stubJiraServer) createCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.createdIssues)
}

func (s *stubJiraServer) commentCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.comments)
}

type recordedSlackMessage struct {
	Channel string           `json:"channel"`
	Text    string           `json:"text"`
	Blocks  []map[string]any `json:"blocks"`
	Auth    string           `json:"-"`
}

type stubSlackServer struct {
	server *httptest.Server

	mu              sync.Mutex
	messages        []recordedSlackMessage
	validTokenTeams map[string]string // bot_token -> team_id
}

func newStubSlackServer(t *testing.T) *stubSlackServer {
	t.Helper()
	stub := &stubSlackServer{
		validTokenTeams: make(map[string]string),
	}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/auth.test" {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			stub.mu.Lock()
			teamID, ok := stub.validTokenTeams[tok]
			stub.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if !ok {
				_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"ok":true,"team_id":%q,"bot_id":"B1"}`, teamID)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/chat.postMessage" {
			var msg recordedSlackMessage
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			msg.Auth = r.Header.Get("Authorization")
			stub.mu.Lock()
			stub.messages = append(stub.messages, msg)
			stub.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"ts":"1700000000.000100","channel":"C_QA"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubSlackServer) registerBotToken(botToken, teamID string) {
	s.mu.Lock()
	s.validTokenTeams[botToken] = teamID
	s.mu.Unlock()
}

func (s *stubSlackServer) listMessages() []recordedSlackMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedSlackMessage, len(s.messages))
	copy(out, s.messages)
	return out
}

type integrationHarness struct {
	riverClient *river.Client[pgx.Tx]
	server      *httptest.Server
	ghStub      *stubGitHubServer
	jiraStub    *stubJiraServer
	slackStub   *stubSlackServer
	cipher      secrets.Cipher
}

func newIntegrationHarness(t *testing.T, startWorkers bool, jiraFailFirst int32, jiraRejectField string, driftJudge drift.DriftJudge) *integrationHarness {
	t.Helper()
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}

	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = byte(i + 1)
	}
	cipher, err := secrets.NewAESGCMCipher(keyBytes, "v1")
	if err != nil {
		t.Fatalf("new AES-GCM cipher: %v", err)
	}

	ghStub := newStubGitHubServer(t, 0)
	jiraStub := newStubJiraServer(t, jiraFailFirst, jiraRejectField)
	slackStub := newStubSlackServer(t)

	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.server.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test_installation_token",
		AllowAnyOrgForTest:    true,
	})

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)

	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     startWorkers,
		TestOnly:                         true,
		HeartbeatInterval:                24 * time.Hour,
		FastRetryForTest:                 true,
		DriftJudge:                       driftJudge,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		JiraCommentSnoozeInterval:        75 * time.Millisecond,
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
			_ = rc.StopAndCancel(stopCtx)
		})
	}

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		CORSAllowedOrigins:               []string{"https://app.quarantine.example"},
		JobInserter:                      rc,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	}))
	t.Cleanup(srv.Close)

	return &integrationHarness{
		riverClient: rc,
		server:      srv,
		ghStub:      ghStub,
		jiraStub:    jiraStub,
		slackStub:   slackStub,
		cipher:      cipher,
	}
}

func (h *integrationHarness) doJSON(t *testing.T, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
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
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func signJiraHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func signSlackHMAC(secret string, timestamp string, rawBody []byte) string {
	base := fmt.Sprintf("v0:%s:%s", timestamp, string(rawBody))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(base))
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func TestIntegrations_ConfigEncryptionAndCrossTenantRLSIsolation(t *testing.T) {
	h := newIntegrationHarness(t, false, 0, "", nil)

	orgA := seedOrg(t, "int-rls-a")
	orgB := seedOrg(t, "int-rls-b")
	repoA := seedRepo(t, orgA.ID, "acme/int-web")

	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "admin-a", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
	})
	_, agentTokenA := seedAPIKey(t, orgA.ID, nil, "agent-a", tenant.ActorTypeAgent, []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose,
	})
	_, repoScopedUserA := seedAPIKey(t, orgA.ID, &repoA, "repo-user-a", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineApprove,
	})
	_, adminTokenB := seedAPIKey(t, orgB.ID, nil, "admin-b", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
	})

	slackTeamA := "T_ORGA_" + uuid.NewString()[:8]
	slackTeamB := "T_ORGB_" + uuid.NewString()[:8]
	jiraCloudA := "jira-cloud-a-" + uuid.NewString()[:8]

	rawSlackToken := "xoxb-super-secret-orga-token"
	rawSlackSecret := "slack-signing-secret-orga"
	h.slackStub.registerBotToken(rawSlackToken, slackTeamA)
	h.slackStub.registerBotToken("xoxb-orgb-token", slackTeamB)

	// 0. CORS preflight MUST include PUT so browser clients can call PUT /api/v1/integrations/{provider}.
	corsReq, _ := http.NewRequest(http.MethodOptions, h.server.URL+"/api/v1/integrations/slack", nil)
	corsReq.Header.Set("Origin", "https://app.quarantine.example")
	corsResp, err := h.server.Client().Do(corsReq)
	if err != nil {
		t.Fatalf("CORS preflight: %v", err)
	}
	_ = corsResp.Body.Close()
	if !strings.Contains(corsResp.Header.Get("Access-Control-Allow-Methods"), "PUT") {
		t.Fatalf("CORS Access-Control-Allow-Methods missing PUT: %q", corsResp.Header.Get("Access-Control-Allow-Methods"))
	}

	// 1. Agents and repo-scoped keys cannot mutate org-wide integration credentials (Invariant #15).
	resp, _ := h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", agentTokenA, map[string]any{
		"external_tenant_id": slackTeamA,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": rawSlackToken, "signing_secret": "sec"},
		"settings":           map[string]any{"default_channel": "C_QA"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent configuring slack integration, got %d", resp.StatusCode)
	}

	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", repoScopedUserA, map[string]any{
		"external_tenant_id": slackTeamA,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": rawSlackToken, "signing_secret": "sec"},
		"settings":           map[string]any{"default_channel": "C_QA"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for repo-scoped user configuring org integration, got %d", resp.StatusCode)
	}

	// 2. External tenant squatting prevention (CWE-862): Org B cannot claim Org A's unclaimed team_id
	//    with arbitrary credentials OR with Org B's token!
	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenB, map[string]any{
		"external_tenant_id": slackTeamA,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-orgb-token", "signing_secret": "hijack"},
		"settings":           map[string]any{"default_channel": "C_EVIL"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Org B tries to squat Org A slack_team_id without owning token, got %d", resp.StatusCode)
	}

	// 3. Non-HTTPS non-loopback Jira base_url MUST be rejected (Invariant #23 / CWE-319).
	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           "http://acme.atlassian.net",
		"credentials":        map[string]string{"email": "bot@acme.io", "api_token": "jira-secret", "webhook_secret": "whsec"},
		"settings":           map[string]any{"project_key": "QA"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for cleartext non-loopback Jira URL, got %d", resp.StatusCode)
	}

	// 4. Valid Slack config save for Org A & Org B.
	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenA, map[string]any{
		"external_tenant_id": slackTeamA,
		"base_url":           h.slackStub.server.URL,
		"credentials": map[string]string{
			"bot_token":      rawSlackToken,
			"signing_secret": rawSlackSecret,
		},
		"settings": map[string]any{"default_channel": "C_QA"},
		"enabled":  true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 saving Org A slack config, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), rawSlackToken) || strings.Contains(string(body), rawSlackSecret) {
		t.Fatalf("PUT response leaked plaintext credentials: %s", string(body))
	}

	// Verify GET masks credentials and raw DB column is encrypted (no plaintext leakage).
	resp, body = h.doJSON(t, http.MethodGet, "/api/v1/integrations/slack", adminTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 reading Org A slack config, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), rawSlackToken) || strings.Contains(string(body), rawSlackSecret) {
		t.Fatalf("GET response leaked plaintext credentials: %s", string(body))
	}
	var rawEncrypted []byte
	if err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT encrypted_credentials FROM integration_configs WHERE org_id = $1 AND provider = 'slack'`,
		orgA.ID,
	).Scan(&rawEncrypted); err != nil {
		t.Fatalf("query encrypted_credentials: %v", err)
	}
	if bytes.Contains(rawEncrypted, []byte(rawSlackToken)) || bytes.Contains(rawEncrypted, []byte(rawSlackSecret)) {
		t.Fatalf("encrypted_credentials stored plaintext secret!")
	}

	// Even with a valid token for Org A's team, Org B MUST still hit 409 Conflict (globally unique external_tenant_id).
	resp, _ = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenB, map[string]any{
		"external_tenant_id": slackTeamA,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": rawSlackToken, "signing_secret": "hijack"},
		"settings":           map[string]any{"default_channel": "C_EVIL"},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict when Org B attempts to claim already-bound Org A slack_team_id, got %d", resp.StatusCode)
	}

	// Org B saves its own distinct Slack workspace.
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenB, map[string]any{
		"external_tenant_id": slackTeamB,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-orgb-token", "signing_secret": "orgb-secret"},
		"settings":           map[string]any{"default_channel": "C_ORGB"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 saving Org B slack config, got %d: %s", resp.StatusCode, string(body))
	}

	// 5. Negative cross-tenant RLS test (app_user WITHOUT WHERE org_id clause sees ONLY its tenant's rows).
	ctxA := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgA.ID, ActorID: "rls-test", ActorType: tenant.ActorTypeUser})
	err = tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctxA, `SELECT org_id FROM integration_configs`)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var gotOrg uuid.UUID
			if err := rows.Scan(&gotOrg); err != nil {
				return err
			}
			if gotOrg != orgA.ID {
				t.Fatalf("RLS violation: Org A saw integration_configs row belonging to %s", gotOrg)
			}
			count++
		}
		if count != 1 {
			t.Fatalf("expected Org A to see exactly 1 integration_configs row under RLS, saw %d", count)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("RLS check on integration_configs failed: %v", err)
	}

	// Org B cannot read Org A's quarantine tickets.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/tickets-rls.spec.ts",
			"describe_hierarchy": []string{"Tickets"},
			"test_title":         "isolates tenant tickets",
			"variant":            "chromium",
		},
		"reason_summary": "flaky timeout",
		"action":         "quarantine",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create Org A quarantine: %d %s", resp.StatusCode, string(body))
	}
	var createdQ quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &createdQ); err != nil {
		t.Fatalf("unmarshal quarantine: %v", err)
	}

	resp, _ = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", createdQ.ID), adminTokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Org B lists Org A quarantine tickets, got %d", resp.StatusCode)
	}
}

func TestJiraAdapter_NonBlockingOutageRetryIdempotencyAndFallback(t *testing.T) {
	// Phase 2 Verification Ritual: stub Jira returns HTTP 500 for first 2 calls,
	// and rejects customfield_99999 with HTTP 400 to exercise graceful minimal-field fallback.
	h := newIntegrationHarness(t, true, 2, "customfield_99999", nil)

	orgA := seedOrg(t, "jira-ritual")
	repoA := seedRepo(t, orgA.ID, "acme/jira-web")
	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "admin-jira", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
	})

	jiraCloudA := "jira-ritual-" + uuid.NewString()[:8]
	h.jiraStub.registerSiteToken("jira-api-token-123", jiraCloudA)

	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           h.jiraStub.server.URL,
		"credentials": map[string]string{
			"email":          "qa-bot@acme.io",
			"api_token":      "jira-api-token-123",
			"webhook_secret": "jira-wh-secret-123",
		},
		"settings": map[string]any{
			"project_key": "QA",
			"issue_type":  "Bug",
		},
		"field_mappings": map[string]any{
			"labels": []string{"quarantined", "{{suite}}"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Jira: %d %s", resp.StatusCode, string(body))
	}

	// 1. Activate quarantine while stub Jira is returning HTTP 500:
	//    POST /api/v1/quarantines MUST succeed immediately without blocking on Jira (Invariant #13).
	start := time.Now()
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/checkout.spec.ts",
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         "submits payment password=leak-in-title",
			"variant":            "chromium",
		},
		"reason_summary": `flaky gateway timeout {"password":"leak-in-json"}`,
		"owner_handle":   "@checkout-team",
		"action":         "quarantine",
	})
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 activating quarantine while Jira is 500, got %d: %s", resp.StatusCode, string(body))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("POST /api/v1/quarantines took %s — must never block on Jira", elapsed)
	}
	var q1 quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &q1); err != nil {
		t.Fatalf("unmarshal q1: %v", err)
	}

	// 2. River retries after the two HTTP 500s and creates EXACTLY 1 Jira ticket, redacting secrets in both title & reason!
	waitForCondition(t, 10*time.Second, "Jira ticket synced after 500 retries", func() bool {
		return h.jiraStub.createCount() == 1
	})
	if got := h.jiraStub.createAttempts.Load(); got < 3 {
		t.Fatalf("expected at least 3 Jira HTTP attempts (2x 500 + 1x 201), got %d", got)
	}
	h.jiraStub.mu.Lock()
	createdPayloadBytes, _ := json.Marshal(h.jiraStub.createdIssues[0])
	h.jiraStub.mu.Unlock()
	if strings.Contains(string(createdPayloadBytes), "leak-in-title") || strings.Contains(string(createdPayloadBytes), "leak-in-json") {
		t.Fatalf("Jira payload leaked unredacted secret metadata: %s", string(createdPayloadBytes))
	}

	waitForCondition(t, 5*time.Second, "external_tickets row marked SYNCED", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", q1.ID), adminTokenA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []quarantine.ExternalTicketDTO `json:"items"`
		}
		if err := json.Unmarshal(b, &list); err != nil || len(list.Items) != 1 {
			return false
		}
		return list.Items[0].SyncStatus == "SYNCED" &&
			list.Items[0].ExternalKey == "QA-1" &&
			list.Items[0].ExternalTenantID == jiraCloudA &&
			!list.Items[0].UsedFallback
	})

	// 3. Idempotency: re-enqueuing JiraSyncArgs{Action: "create_ticket"} MUST NOT create a 2nd ticket (Invariant #13).
	ctxA := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgA.ID, ActorID: "idempotency-test", ActorType: tenant.ActorTypeUser})
	var dupJobID int64
	if err := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		res, err := h.riverClient.InsertTx(ctxA, tx, quarantine.JiraSyncArgs{
			OrgID:              orgA.ID,
			QuarantineRecordID: q1.ID,
			Action:             quarantine.JiraActionCreateTicket,
			IdempotencyKey:     "manual-replay-check",
		}, nil)
		if err != nil {
			return err
		}
		dupJobID = res.Job.ID
		return nil
	}); err != nil {
		t.Fatalf("insert duplicate jira.sync job: %v", err)
	}
	waitForRiverJobState(t, dupJobID, "completed")
	if h.jiraStub.createCount() != 1 {
		t.Fatalf("expected exactly 1 Jira ticket after replay, got %d", h.jiraStub.createCount())
	}

	// 4. Remote reconciliation on ambiguous create response:
	//    Stub Jira commits QA-2 remotely on attempt 1 but returns truncated JSON;
	//    River retries, reconciles via GET /rest/api/3/search/jql, and links QA-2 WITHOUT creating QA-3!
	h.jiraStub.truncateFirstCreateRsp.Store(true)
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite": "web-e2e", "file_path": "tests/reconcile.spec.ts", "test_title": "reconciles truncated create", "variant": "chromium",
		},
		"reason_summary": "ambiguous retry test",
		"action":         "quarantine",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create qReconcile: %d %s", resp.StatusCode, string(body))
	}
	var qReconcile quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &qReconcile)

	waitForCondition(t, 10*time.Second, "reconciled ticket QA-2 synced without remote duplicate", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", qReconcile.ID), adminTokenA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []quarantine.ExternalTicketDTO `json:"items"`
		}
		return json.Unmarshal(b, &list) == nil && len(list.Items) == 1 && list.Items[0].SyncStatus == "SYNCED" && list.Items[0].ExternalKey == "QA-2"
	})
	if h.jiraStub.createCount() != 2 {
		t.Fatalf("remote reconciliation failed: expected exactly 2 total created Jira issues (QA-1 + QA-2), got %d", h.jiraStub.createCount())
	}

	// 5. Custom-field 400 graceful fallback: configure invalid customfield_99999 and activate a third quarantine.
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           h.jiraStub.server.URL,
		"credentials": map[string]string{
			"email":          "qa-bot@acme.io",
			"api_token":      "jira-api-token-123",
			"webhook_secret": "jira-wh-secret-123",
		},
		"settings": map[string]any{
			"project_key": "QA",
			"issue_type":  "Bug",
		},
		"field_mappings": map[string]any{
			"customfield_99999": "{{owner_handle}}",
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update Jira with custom field mapping: %d %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/cart.spec.ts",
			"describe_hierarchy": []string{"Cart"},
			"test_title":         "updates quantity",
			"variant":            "chromium",
		},
		"reason_summary": "custom field fallback test",
		"owner_handle":   "@cart-team",
		"action":         "quarantine",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create q3: %d %s", resp.StatusCode, string(body))
	}
	var q3 quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &q3); err != nil {
		t.Fatalf("unmarshal q3: %v", err)
	}

	waitForCondition(t, 10*time.Second, "Jira fallback ticket synced", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", q3.ID), adminTokenA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []quarantine.ExternalTicketDTO `json:"items"`
		}
		if err := json.Unmarshal(b, &list); err != nil || len(list.Items) != 1 {
			return false
		}
		return list.Items[0].SyncStatus == "SYNCED_FALLBACK" &&
			list.Items[0].UsedFallback &&
			list.Items[0].ExternalKey == "QA-3"
	})
}

func TestJiraWebhook_HMACVerificationSiteIsolationDedupeAndDoneTriggersBurnInNeverHealthy(t *testing.T) {
	h := newIntegrationHarness(t, true, 0, "", nil)

	orgA := seedOrg(t, "jira-wh-a")
	orgB := seedOrg(t, "jira-wh-b")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/jira-burnin", `{"burn_in_runs": 4}`)

	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "admin-a", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, adminTokenB := seedAPIKey(t, orgB.ID, nil, "admin-b", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})

	jiraCloudA := "jira-wh-cloud-a-" + uuid.NewString()[:8]
	jiraCloudA2 := "jira-wh-cloud-a2-" + uuid.NewString()[:8]
	jiraCloudB := "jira-wh-cloud-b-" + uuid.NewString()[:8]
	secretA := "jira-secret-org-a"
	secretA2 := "jira-secret-org-a2"
	secretB := "jira-secret-org-b"

	h.jiraStub.registerSiteToken("tok-a", jiraCloudA)
	h.jiraStub.registerSiteToken("tok-a2", jiraCloudA2)
	h.jiraStub.registerSiteToken("tok-b", jiraCloudB)

	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           h.jiraStub.server.URL,
		"credentials":        map[string]string{"email": "bot@a.io", "api_token": "tok-a", "webhook_secret": secretA},
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
		"enabled":            true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org A jira: %d %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenB, map[string]any{
		"external_tenant_id": jiraCloudB,
		"base_url":           h.jiraStub.server.URL,
		"credentials":        map[string]string{"email": "bot@b.io", "api_token": "tok-b", "webhook_secret": secretB},
		"settings":           map[string]any{"project_key": "QB", "issue_type": "Bug"},
		"enabled":            true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org B jira: %d %s", resp.StatusCode, string(body))
	}

	// Activate quarantine and wait for Jira ticket QA-1 (bound to jiraCloudA) to sync.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/login.spec.ts",
			"describe_hierarchy": []string{"Auth"},
			"test_title":         "signs in user",
			"variant":            "chromium",
		},
		"reason_summary": "flaky session cookie",
		"action":         "quarantine",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "cookie missing",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine: %d %s", resp.StatusCode, string(body))
	}
	var qRec quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qRec); err != nil {
		t.Fatalf("unmarshal quarantine: %v", err)
	}

	var ticketKey string
	waitForCondition(t, 10*time.Second, "Org A Jira ticket synced", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", qRec.ID), adminTokenA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []quarantine.ExternalTicketDTO `json:"items"`
		}
		if err := json.Unmarshal(b, &list); err != nil || len(list.Items) != 1 || list.Items[0].ExternalKey == "" {
			return false
		}
		ticketKey = list.Items[0].ExternalKey
		return true
	})

	sendJiraWebhook := func(cloudID, sig string, rawBody []byte) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/webhooks/jira/"+cloudID, bytes.NewReader(rawBody))
		if err != nil {
			t.Fatalf("new jira webhook req: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if sig != "" {
			req.Header.Set("X-Hub-Signature-256", sig)
		}
		r, err := h.server.Client().Do(req)
		if err != nil {
			t.Fatalf("post jira webhook: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	donePayload := []byte(fmt.Sprintf(`{
		"webhookEvent": "jira:issue_updated",
		"timestamp": 1735000001000,
		"changelog": {"id": "chg-100"},
		"issue": {
			"key": %q,
			"fields": {
				"status": {
					"name": "Done",
					"statusCategory": {"key": "done"}
				}
			}
		}
	}`, ticketKey))

	// 1. Negative HMAC verification checks (Invariant #19).
	if r, _ := sendJiraWebhook(jiraCloudA, "", donePayload); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing Jira HMAC, got %d", r.StatusCode)
	}
	if r, _ := sendJiraWebhook(jiraCloudA, "sha256=deadbeef", donePayload); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid Jira HMAC, got %d", r.StatusCode)
	}
	if r, _ := sendJiraWebhook(jiraCloudA, signJiraHMAC(secretB, donePayload), donePayload); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Org B secret signs Org A webhook, got %d", r.StatusCode)
	}
	if r, _ := sendJiraWebhook("unknown-cloud-id", signJiraHMAC(secretA, donePayload), donePayload); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown Jira cloud_id, got %d", r.StatusCode)
	}

	// 2. Non-Done status transition is ignored cleanly.
	inProgressPayload := []byte(fmt.Sprintf(`{
		"webhookEvent": "jira:issue_updated",
		"issue": {"key": %q, "fields": {"status": {"name": "In Progress", "statusCategory": {"key": "indeterminate"}}}}
	}`, ticketKey))
	r, b := sendJiraWebhook(jiraCloudA, signJiraHMAC(secretA, inProgressPayload), inProgressPayload)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(b), `"ignored"`) {
		t.Fatalf("expected 200 ignored for In Progress status, got %d: %s", r.StatusCode, string(b))
	}

	// 3. Valid Jira "Done" webhook MUST enqueue BURN_IN (CANDIDATE_RECOVERY), NEVER transition to HEALTHY (Invariant #14).
	r, b = sendJiraWebhook(jiraCloudA, signJiraHMAC(secretA, donePayload), donePayload)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid Jira Done webhook, got %d: %s", r.StatusCode, string(b))
	}
	var whResp struct {
		Action             string    `json:"action"`
		QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
		RerunJobID         uuid.UUID `json:"rerun_job_id"`
	}
	if err := json.Unmarshal(b, &whResp); err != nil {
		t.Fatalf("unmarshal jira webhook response: %v", err)
	}
	if whResp.Action != "burn_in_enqueued" || whResp.RerunJobID == uuid.Nil {
		t.Fatalf("expected burn_in_enqueued with rerun_job_id, got %+v", whResp)
	}

	// Confirm record is CANDIDATE_RECOVERY (NOT HEALTHY!) and GitHub workflow_dispatch fires with BURN_IN.
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qRec.ID), adminTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get quarantine after Jira Done: %d %s", resp.StatusCode, string(body))
	}
	var updatedQ quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &updatedQ); err != nil {
		t.Fatalf("unmarshal updated quarantine: %v", err)
	}
	if updatedQ.Status != quarantine.StateCandidateRecovery || updatedQ.ResolvedAt != nil {
		t.Fatalf("Invariant #14 violation: expected unresolved CANDIDATE_RECOVERY after Jira Done, got status=%s resolved=%v", updatedQ.Status, updatedQ.ResolvedAt)
	}

	waitForCondition(t, 10*time.Second, "GitHub BURN_IN workflow_dispatch triggered by Jira Done webhook", func() bool {
		return h.ghStub.count() == 1
	})
	dispatches := h.ghStub.list()
	if dispatches[0].Inputs["mode"] != "BURN_IN" || dispatches[0].Inputs["repeat_count"] != "4" {
		t.Fatalf("unexpected GitHub dispatch inputs from Jira Done: %+v", dispatches[0].Inputs)
	}

	// 4. Fail the Burn-In with known signature so record returns to QUARANTINED,
	//    then redeliver the exact same Done event -> MUST be deduplicated (no second Burn-In!).
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", adminTokenA, map[string]any{
		"repo_id": repoA, "run_type": "burn_in", "branch": "main",
		"rerun_job_id": whResp.RerunJobID, "rerun_execution_key": "fail-1",
		"observations": []map[string]any{{
			"suite": "web-e2e", "file_path": "tests/login.spec.ts",
			"describe_hierarchy": []string{"Auth"}, "test_title": "signs in user", "variant": "chromium",
			"raw_outcome": "failed", "error_type": "TimeoutError", "error_message": "cookie missing",
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest burn-in failure: %d %s", resp.StatusCode, string(body))
	}

	r, b = sendJiraWebhook(jiraCloudA, signJiraHMAC(secretA, donePayload), donePayload)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(b), `"superseded_done_event"`) && !strings.Contains(string(b), `"duplicate_done_event"`) {
		t.Fatalf("expected redelivered Done webhook after failed Burn-In to be ignored, got %d: %s", r.StatusCode, string(b))
	}

	// 5. Jira Site Replacement Isolation: replace Org A's Jira site from jiraCloudA to jiraCloudA2.
	//    A Done webhook from jiraCloudA2 with the SAME key QA-1 MUST NOT match jiraCloudA's ticket!
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA2,
		"base_url":           h.jiraStub.server.URL,
		"credentials":        map[string]string{"email": "bot2@a.io", "api_token": "tok-a2", "webhook_secret": secretA2},
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
		"enabled":            true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replace Org A Jira site to jiraCloudA2: %d %s", resp.StatusCode, string(body))
	}
	newSiteDone := []byte(fmt.Sprintf(`{
		"webhookEvent": "jira:issue_updated",
		"timestamp": 1735000099000,
		"changelog": {"id": "chg-site2"},
		"issue": {"key": %q, "fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}}}}
	}`, ticketKey))
	r, b = sendJiraWebhook(jiraCloudA2, signJiraHMAC(secretA2, newSiteDone), newSiteDone)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(b), `"ticket_not_linked"`) {
		t.Fatalf("expected new Jira site QA-1 to be ignored as ticket_not_linked, got %d: %s", r.StatusCode, string(b))
	}
}

func TestSlackAdapter_AsyncBlockKitCardsAndInteractiveHMACTransitions(t *testing.T) {
	// Drift judge that reports UNCERTAIN so we also verify drift.Verdict is preserved (not overwritten).
	stubJudge := &fixedDriftJudge{
		verdict: drift.JudgeVerdict{
			Verdict:     drift.VerdictUncertain,
			Confidence:  0.42,
			DiffSummary: "Ambiguous error shift on checkout total",
			Model:       "stub-judge",
		},
	}
	h := newIntegrationHarness(t, true, 0, "", stubJudge)

	orgA := seedOrg(t, "slack-a")
	orgB := seedOrg(t, "slack-b")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/slack-web", `{"burn_in_runs": 2}`)

	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "admin-a", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, agentTokenA := seedAPIKey(t, orgA.ID, nil, "agent-a", tenant.ActorTypeAgent, []string{
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose,
	})
	_, adminTokenB := seedAPIKey(t, orgB.ID, nil, "admin-b", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})

	teamA := "T_SLACKA_" + uuid.NewString()[:8]
	teamB := "T_SLACKB_" + uuid.NewString()[:8]
	jiraCloudA := "jira-slack-a-" + uuid.NewString()[:8]
	slackSecretA := "slack-signing-secret-a"
	slackSecretB := "slack-signing-secret-b"

	h.slackStub.registerBotToken("xoxb-orga", teamA)
	h.slackStub.registerBotToken("xoxb-orgb", teamB)
	h.jiraStub.registerSiteToken("tok-a", jiraCloudA)

	// Configure Slack (explicitly authorizing U_ALICE for approvals — fail-closed!) + Jira for Org A and Slack for Org B.
	resp, body := h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenA, map[string]any{
		"external_tenant_id": teamA,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-orga", "signing_secret": slackSecretA},
		"settings": map[string]any{
			"default_channel":           "C_QA_ALERTS",
			"app_base_url":              "https://app.quarantine.example",
			"allowed_approver_user_ids": []string{"U_ALICE"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org A slack: %d %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminTokenA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           h.jiraStub.server.URL,
		"credentials":        map[string]string{"email": "bot@a.io", "api_token": "tok-a", "webhook_secret": "wh-a"},
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
		"enabled":            true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org A jira: %d %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminTokenB, map[string]any{
		"external_tenant_id": teamB,
		"base_url":           h.slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-orgb", "signing_secret": slackSecretB},
		"settings": map[string]any{
			"default_channel":           "C_ORGB",
			"allowed_approver_user_ids": []string{"U_BOB"},
		},
		"enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure Org B slack: %d %s", resp.StatusCode, string(body))
	}

	// 1. Agent proposes quarantine -> async Slack Proposal Block Kit card posted.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", agentTokenA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":              "web-e2e",
			"file_path":          "tests/billing.spec.ts",
			"describe_hierarchy": []string{"Billing"},
			"test_title":         "renders invoice",
			"variant":            "chromium",
		},
		"reason_summary": "flaky stripe iframe timeout",
		"action":         "propose",
		"failure": map[string]any{
			"error_type":     "TimeoutError",
			"error_message":  "Timeout 30000ms exceeded waiting for iframe",
			"failed_locator": "iframe[name=stripe]",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("agent propose quarantine: %d %s", resp.StatusCode, string(body))
	}
	var proposed quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &proposed); err != nil {
		t.Fatalf("unmarshal proposed: %v", err)
	}

	waitForCondition(t, 10*time.Second, "Slack proposal Block Kit card posted", func() bool {
		msgs := h.slackStub.listMessages()
		return len(msgs) >= 1 && msgs[0].Channel == "C_QA_ALERTS" && len(msgs[0].Blocks) > 0
	})

	sendSlackInteraction := func(pathTeamID, secret string, ts int64, payload map[string]any) (*http.Response, []byte) {
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal slack payload: %v", err)
		}
		form := url.Values{}
		form.Set("payload", string(payloadJSON))
		rawBody := []byte(form.Encode())
		tsStr := strconv.FormatInt(ts, 10)
		req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/webhooks/slack/interactions/"+pathTeamID, bytes.NewReader(rawBody))
		if err != nil {
			t.Fatalf("new slack req: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		if secret != "" {
			req.Header.Set("X-Slack-Signature", signSlackHMAC(secret, tsStr, rawBody))
		}
		r, err := h.server.Client().Do(req)
		if err != nil {
			t.Fatalf("post slack interaction: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	approveValue, _ := json.Marshal(map[string]string{
		"quarantine_record_id": proposed.ID.String(),
	})
	makeInteractionPayload := func(teamID, userID string, isBot bool, actionID string, value string) map[string]any {
		return map[string]any{
			"type": "block_actions",
			"team": map[string]any{"id": teamID},
			"user": map[string]any{"id": userID, "username": "alice", "is_bot": isBot},
			"actions": []map[string]any{
				{"action_id": actionID, "value": value},
			},
		}
	}

	nowTS := time.Now().Unix()

	// 2. Negative Slack webhook security tests (Invariant #15 & #19).
	if r, _ := sendSlackInteraction(teamA, "wrong-secret", nowTS, makeInteractionPayload(teamA, "U_ALICE", false, "quarantine_approve_soft_fail", string(approveValue))); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid Slack HMAC, got %d", r.StatusCode)
	}
	if r, _ := sendSlackInteraction(teamA, slackSecretA, nowTS-600, makeInteractionPayload(teamA, "U_ALICE", false, "quarantine_approve_soft_fail", string(approveValue))); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on stale Slack timestamp (>5m), got %d", r.StatusCode)
	}
	if r, _ := sendSlackInteraction(teamA, slackSecretA, nowTS, makeInteractionPayload(teamB, "U_ALICE", false, "quarantine_approve_soft_fail", string(approveValue))); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on mismatched payload team_id vs route team_id, got %d", r.StatusCode)
	}
	if r, _ := sendSlackInteraction(teamA, slackSecretA, nowTS, makeInteractionPayload(teamA, "B_BOT", true, "quarantine_approve_soft_fail", string(approveValue))); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Slack bot attempts approval (Invariant #15), got %d", r.StatusCode)
	}

	// Cross-tenant Slack attack: Org B authorized approver clicks Approve with Org A's quarantine_record_id.
	// Must fail closed with 404 under RLS; Org A's record MUST stay PROPOSED_QUARANTINE!
	r, _ := sendSlackInteraction(teamB, slackSecretB, nowTS, makeInteractionPayload(teamB, "U_BOB", false, "quarantine_approve_soft_fail", string(approveValue)))
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant Slack interaction under RLS, got %d", r.StatusCode)
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
	var afterAttack quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &afterAttack)
	if afterAttack.Status != quarantine.StateProposedQuarantine {
		t.Fatalf("cross-tenant Slack action mutated Org A quarantine! status=%s", afterAttack.Status)
	}

	// 3. Valid Org A human clicks [Approve Soft-Fail] -> QUARANTINED + triggers async Jira ticket creation!
	r, b := sendSlackInteraction(teamA, slackSecretA, nowTS, makeInteractionPayload(teamA, "U_ALICE", false, "quarantine_approve_soft_fail", string(approveValue)))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid Slack approve_soft_fail, got %d: %s", r.StatusCode, string(b))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
	var approved quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &approved)
	if approved.Status != quarantine.StateQuarantined {
		t.Fatalf("expected QUARANTINED after Slack approval, got %s", approved.Status)
	}
	if approved.ApprovedByUser == nil || *approved.ApprovedByUser != "slack:U_ALICE" {
		t.Fatalf("expected approved_by_user=slack:U_ALICE, got %v", approved.ApprovedByUser)
	}

	waitForCondition(t, 10*time.Second, "Jira ticket created after Slack approval", func() bool {
		return h.jiraStub.createCount() == 1
	})

	// 4. Trigger Stage 2 Drift -> async Drift Slack card (preserving UNCERTAIN verdict!) + Jira drift comment,
	//    then Slack [Claim] -> DIAGNOSING -> [Append Known Flake] -> QUARANTINED.
	resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", adminTokenA, map[string]any{
		"repo_id":  repoA,
		"run_type": "ci",
		"branch":   "main",
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/billing.spec.ts",
				"describe_hierarchy": []string{"Billing"},
				"test_title":         "renders invoice",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"error_type":         "AssertionError",
				"error_message":      "Expected invoice total $42.00, received $0.00",
				"failed_locator":     "[data-testid=invoice-total]",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest drift failure: %d %s", resp.StatusCode, string(body))
	}

	waitForCondition(t, 10*time.Second, "record enters DRIFT_DETECTED + Slack drift card & Jira drift comment sent", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var d quarantine.QuarantineDetailDTO
		if err := json.Unmarshal(b, &d); err != nil || d.Status != quarantine.StateDriftDetected {
			return false
		}
		return len(h.slackStub.listMessages()) >= 2 && h.jiraStub.commentCount() >= 1
	})

	// Verify UNCERTAIN verdict was preserved (not replaced by NEW_FAILURE_SIGNATURE fallback!).
	msgs := h.slackStub.listMessages()
	driftCardJSON, _ := json.Marshal(msgs[1])
	if !strings.Contains(string(driftCardJSON), "UNCERTAIN") {
		t.Fatalf("expected Slack drift card to preserve UNCERTAIN verdict, got: %s", string(driftCardJSON))
	}

	// Fetch drift incident ID to construct Slack [Claim] and [Append Known Flake] clicks.
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/drift", proposed.ID), adminTokenA, nil)
	var driftList struct {
		Items []quarantine.DriftIncidentSummaryDTO `json:"items"`
	}
	if err := json.Unmarshal(body, &driftList); err != nil || len(driftList.Items) != 1 {
		t.Fatalf("expected 1 drift incident, got %d (body=%s)", len(driftList.Items), string(body))
	}
	incidentID := driftList.Items[0].ID

	driftActionVal, _ := json.Marshal(map[string]string{
		"quarantine_record_id": proposed.ID.String(),
		"drift_incident_id":    incidentID.String(),
	})

	// Click [Claim] in Slack -> DIAGNOSING
	r, b = sendSlackInteraction(teamA, slackSecretA, time.Now().Unix(), makeInteractionPayload(teamA, "U_ALICE", false, "drift_claim", string(driftActionVal)))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Slack drift_claim, got %d: %s", r.StatusCode, string(b))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
	var claimed quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &claimed)
	if claimed.Status != quarantine.StateDiagnosing {
		t.Fatalf("expected DIAGNOSING after Slack drift_claim, got %s", claimed.Status)
	}

	// Click [Append Known Flake] in Slack -> QUARANTINED
	r, b = sendSlackInteraction(teamA, slackSecretA, time.Now().Unix(), makeInteractionPayload(teamA, "U_ALICE", false, "drift_append_signature", string(driftActionVal)))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Slack drift_append_signature, got %d: %s", r.StatusCode, string(b))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
	var afterAppend quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &afterAppend)
	if afterAppend.Status != quarantine.StateQuarantined {
		t.Fatalf("expected QUARANTINED after Slack drift_append_signature, got %s", afterAppend.Status)
	}

	// 5. Verified Burn-In passes -> PROPOSED_UNQUARANTINE -> async Slack Burn-In Approval card -> Slack [Approve Unquarantine] -> HEALTHY + Jira resolution comment!
	resp, body = h.doJSON(t, http.MethodPost, fmt.Sprintf("/api/v1/quarantines/%s/reruns", proposed.ID), adminTokenA, map[string]any{
		"mode": "BURN_IN",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("start burn-in: %d %s", resp.StatusCode, string(body))
	}
	var rerun quarantine.RerunJobDTO
	if err := json.Unmarshal(body, &rerun); err != nil {
		t.Fatalf("unmarshal rerun: %v", err)
	}
	for i := 1; i <= 2; i++ {
		resp, body = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", adminTokenA, map[string]any{
			"repo_id":             repoA,
			"run_type":            "burn_in",
			"branch":              "main",
			"rerun_job_id":        rerun.ID,
			"rerun_execution_key": fmt.Sprintf("shard-%d", i),
			"observations": []map[string]any{
				{
					"suite":              "web-e2e",
					"file_path":          "tests/billing.spec.ts",
					"describe_hierarchy": []string{"Billing"},
					"test_title":         "renders invoice",
					"variant":            "chromium",
					"raw_outcome":        "passed",
				},
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("ingest burn-in pass %d: %d %s", i, resp.StatusCode, string(body))
		}
	}

	waitForCondition(t, 10*time.Second, "Slack Burn-In approval card posted", func() bool {
		return len(h.slackStub.listMessages()) >= 3
	})

	// Click [Approve Unquarantine] in Slack -> HEALTHY + Jira resolution comment
	r, b = sendSlackInteraction(teamA, slackSecretA, time.Now().Unix(), makeInteractionPayload(teamA, "U_ALICE", false, "unquarantine_approve", string(approveValue)))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Slack unquarantine_approve, got %d: %s", r.StatusCode, string(b))
	}
	resp, body = h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", proposed.ID), adminTokenA, nil)
	var healthy quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &healthy)
	if healthy.Status != quarantine.StateHealthy || healthy.ResolvedAt == nil {
		t.Fatalf("expected HEALTHY with resolved_at after Slack unquarantine_approve, got status=%s resolved=%v", healthy.Status, healthy.ResolvedAt)
	}
	waitForCondition(t, 10*time.Second, "Jira unquarantine resolution comment posted", func() bool {
		return h.jiraStub.commentCount() >= 2
	})
}

type fixedDriftJudge struct {
	verdict drift.JudgeVerdict
}

func (f *fixedDriftJudge) Model() string { return f.verdict.Model }

func (f *fixedDriftJudge) Classify(_ context.Context, _ drift.DriftInput) (drift.JudgeVerdict, error) {
	return f.verdict, nil
}

func TestIntegrations_HardeningEdgeCases(t *testing.T) {
	// 1. UnconfiguredCipher MUST fail closed with 503 on PUT /integrations/{provider} and webhooks.
	unconfSrv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{}))
	t.Cleanup(unconfSrv.Close)

	orgUnconf := seedOrg(t, "int-unconf")
	_, unconfAdmin := seedAPIKey(t, orgUnconf.ID, nil, "admin-unconf", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineApprove,
	})
	req, _ := http.NewRequest(http.MethodPut, unconfSrv.URL+"/api/v1/integrations/slack", strings.NewReader(`{
		"external_tenant_id":"T_UNCONF",
		"credentials":{"bot_token":"xoxb-1","signing_secret":"sec-1"},
		"settings":{"default_channel":"C1"}
	}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+unconfAdmin)
	resp, err := unconfSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("unconf PUT failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when IntegrationCipher is unconfigured, got %d", resp.StatusCode)
	}

	// 2. Full harness with global Slack signing secret.
	if _, err := sharedEnv.adminPool.Exec(context.Background(), `TRUNCATE TABLE river.river_job`); err != nil {
		t.Fatalf("truncate river.river_job: %v", err)
	}
	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = byte(i + 42)
	}
	cipher, err := secrets.NewAESGCMCipher(keyBytes, "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	globalSlackSecret := "global-app-signing-secret"
	ghStub := newStubGitHubServer(t, 0)
	jiraStub := newStubJiraServer(t, 0, "")
	slackStub := newStubSlackServer(t)

	dispatcher := github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
		BaseURL:               ghStub.server.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test",
		AllowAnyOrgForTest:    true,
	})
	stubJudge := &fixedDriftJudge{
		verdict: drift.JudgeVerdict{
			Verdict:     drift.VerdictNewFailureSignature,
			Confidence:  0.96,
			DiffSummary: "New drift failure",
			Model:       "stub-judge",
		},
	}

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)

	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		TestOnly:                         true,
		HeartbeatInterval:                24 * time.Hour,
		FastRetryForTest:                 true,
		DriftJudge:                       stubJudge,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		JiraCommentSnoozeInterval:        75 * time.Millisecond,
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

	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      rc,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		SlackGlobalSigningSecret:         globalSlackSecret,
	}))
	t.Cleanup(srv.Close)

	h := &integrationHarness{
		riverClient: rc,
		server:      srv,
		ghStub:      ghStub,
		jiraStub:    jiraStub,
		slackStub:   slackStub,
		cipher:      cipher,
	}

	orgA := seedOrg(t, "hard-a")
	orgB := seedOrg(t, "hard-b")
	instA := allocInstallID()
	seedGitHubInstallation(t, orgA.ID, instA, "acme", nil)
	repoA := seedBoundRepoWithPolicy(t, orgA.ID, instA, "acme/hard-web", `{"burn_in_runs": 2}`)

	_, adminA := seedAPIKey(t, orgA.ID, nil, "admin-a", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, agentA := seedAPIKey(t, orgA.ID, nil, "agent-a", tenant.ActorTypeAgent, []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose,
	})
	_, adminB := seedAPIKey(t, orgB.ID, nil, "admin-b", tenant.ActorTypeUser, []string{
		"repos:read", "repos:write", quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantineApprove,
	})

	teamA := "T_HARD_A_" + uuid.NewString()[:8]
	teamB := "T_HARD_B_" + uuid.NewString()[:8]
	jiraCloudA := "jira-hard-a-" + uuid.NewString()[:8]
	jiraSecretA := "jira-hard-wh-secret"

	slackStub.registerBotToken("xoxb-a", teamA)
	slackStub.registerBotToken("xoxb-b", teamB)
	jiraStub.registerSiteToken("tok-1", jiraCloudA)

	// Org A initially omits allowed_approver_user_ids -> Slack approvals MUST fail closed (403)!
	r, b := h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminA, map[string]any{
		"external_tenant_id": teamA,
		"base_url":           slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-a", "signing_secret": globalSlackSecret},
		"settings":           map[string]any{"default_channel": "C_A"},
		"enabled":            true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("save Org A slack (empty approvers): %d %s", r.StatusCode, string(b))
	}

	// Org B uses a DISTINCT per-tenant signing_secret (must NOT be bypassable via globalSlackSecret!).
	r, b = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminB, map[string]any{
		"external_tenant_id": teamB,
		"base_url":           slackStub.server.URL,
		"credentials":        map[string]string{"bot_token": "xoxb-b", "signing_secret": "orgb-private-secret"},
		"settings":           map[string]any{"default_channel": "C_B", "allowed_approver_user_ids": []string{"U_B"}},
		"enabled":            true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("save Org B slack: %d %s", r.StatusCode, string(b))
	}

	// Partial update + clearing Jira email (Basic -> Bearer auth) works cleanly.
	r, b = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           jiraStub.server.URL,
		"credentials":        map[string]string{"email": "bot@acme.io", "api_token": "tok-1", "webhook_secret": jiraSecretA},
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
		"enabled":            true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("save Org A jira: %d %s", r.StatusCode, string(b))
	}
	// Changing Jira base_url without re-supplying api_token MUST be rejected (400) so retained tokens cannot be exfiltrated!
	r, _ = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           "https://attacker.example",
		"credentials":        map[string]string{},
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
	})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing Jira base_url without re-supplying api_token, got %d", r.StatusCode)
	}
	r, b = h.doJSON(t, http.MethodPut, "/api/v1/integrations/jira", adminA, map[string]any{
		"external_tenant_id": jiraCloudA,
		"base_url":           jiraStub.server.URL,
		"credentials":        map[string]string{"email": ""}, // clear email while preserving api_token + webhook_secret
		"settings":           map[string]any{"project_key": "QA", "issue_type": "Bug"},
		"enabled":            true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("partial Jira update clearing email failed: %d %s", r.StatusCode, string(b))
	}
	var jiraCfgDTO quarantine.IntegrationConfigDTO
	_ = json.Unmarshal(b, &jiraCfgDTO)
	if jiraCfgDTO.CredentialsConfigured["email"] || !jiraCfgDTO.CredentialsConfigured["api_token"] || !jiraCfgDTO.CredentialsConfigured["webhook_secret"] {
		t.Fatalf("expected email cleared and tokens preserved, got %+v", jiraCfgDTO.CredentialsConfigured)
	}

	// Agent proposes quarantine in Org A.
	r, b = h.doJSON(t, http.MethodPost, "/api/v1/quarantines", agentA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite": "e2e", "file_path": "tests/hard.spec.ts", "test_title": "checks global secret", "variant": "chromium",
		},
		"reason_summary": "flaky",
		"action":         "propose",
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("propose quarantine: %d %s", r.StatusCode, string(b))
	}
	var propQ quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(b, &propQ)

	postGlobalSlack := func(secret string, payload map[string]any) *http.Response {
		pJSON, _ := json.Marshal(payload)
		form := url.Values{}
		form.Set("payload", string(pJSON))
		raw := []byte(form.Encode())
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/webhooks/slack/interactions", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", ts)
		req.Header.Set("X-Slack-Signature", signSlackHMAC(secret, ts, raw))
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("post global slack: %v", err)
		}
		_ = res.Body.Close()
		return res
	}

	valBytes, _ := json.Marshal(map[string]any{"quarantine_record_id": propQ.ID.String()})

	// Fail-closed Slack approval: with empty allowed_approver_user_ids, ANY Slack user gets 403!
	if res := postGlobalSlack(globalSlackSecret, map[string]any{
		"type":    "block_actions",
		"team":    map[string]any{"id": teamA},
		"user":    map[string]any{"id": "U_ALLOW"},
		"actions": []map[string]any{{"action_id": "quarantine_approve_soft_fail", "value": string(valBytes)}},
	}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when allowed_approver_user_ids is empty (fail closed), got %d", res.StatusCode)
	}

	// Now explicitly authorize U_ALLOW in Org A's Slack settings.
	r, b = h.doJSON(t, http.MethodPut, "/api/v1/integrations/slack", adminA, map[string]any{
		"external_tenant_id": teamA,
		"base_url":           slackStub.server.URL,
		"credentials":        map[string]string{},
		"settings":           map[string]any{"default_channel": "C_A", "allowed_approver_user_ids": []string{"U_ALLOW"}},
		"enabled":            true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("update Org A slack approvers: %d %s", r.StatusCode, string(b))
	}

	// H1 regression: globalSlackSecret MUST NOT bypass Org B's distinct per-tenant signing_secret (401)!
	if res := postGlobalSlack(globalSlackSecret, map[string]any{
		"type":    "block_actions",
		"team":    map[string]any{"id": teamB},
		"user":    map[string]any{"id": "U_B"},
		"actions": []map[string]any{{"action_id": "quarantine_approve_soft_fail", "value": string(valBytes)}},
	}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("H1 violation: expected 401 when global secret targets org with distinct signing_secret, got %d", res.StatusCode)
	}

	// Allowed approver check: U_DENY is NOT in Org A's allowed_approver_user_ids -> 403!
	if res := postGlobalSlack(globalSlackSecret, map[string]any{
		"type":    "block_actions",
		"team":    map[string]any{"id": teamA},
		"user":    map[string]any{"id": "U_DENY"},
		"actions": []map[string]any{{"action_id": "quarantine_approve_soft_fail", "value": string(valBytes)}},
	}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Slack user not in allowed_approver_user_ids, got %d", res.StatusCode)
	}

	// Authorized Org A user approves via global route -> 200; replaying stale approve button -> 409 Conflict!
	if res := postGlobalSlack(globalSlackSecret, map[string]any{
		"type":    "block_actions",
		"team":    map[string]any{"id": teamA},
		"user":    map[string]any{"id": "U_ALLOW"},
		"actions": []map[string]any{{"action_id": "quarantine_approve_soft_fail", "value": string(valBytes)}},
	}); res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authorized Org A user on global Slack route, got %d", res.StatusCode)
	}
	if res := postGlobalSlack(globalSlackSecret, map[string]any{
		"type":    "block_actions",
		"team":    map[string]any{"id": teamA},
		"user":    map[string]any{"id": "U_ALLOW"},
		"actions": []map[string]any{{"action_id": "quarantine_approve_soft_fail", "value": string(valBytes)}},
	}); res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on stale Slack approve button click, got %d", res.StatusCode)
	}

	// Wait for Jira ticket QA-1 (using Bearer auth since email was cleared).
	var ticketKey string
	waitForCondition(t, 10*time.Second, "Jira ticket created with Bearer auth", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s/tickets", propQ.ID), adminA, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var list struct {
			Items []quarantine.ExternalTicketDTO `json:"items"`
		}
		if json.Unmarshal(b, &list) != nil || len(list.Items) != 1 || list.Items[0].ExternalKey == "" {
			return false
		}
		ticketKey = list.Items[0].ExternalKey
		return true
	})
	jiraStub.mu.Lock()
	gotAuth := jiraStub.lastAuthorization
	jiraStub.mu.Unlock()
	if !strings.HasPrefix(gotAuth, "Bearer ") {
		t.Fatalf("expected Bearer auth after clearing Jira email, got %q", gotAuth)
	}

	// Raw RLS SELECT isolation + DELETE denial (Invariant #10) on external_tickets under app_user.
	ctxB := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgB.ID, ActorID: "rls-b", ActorType: tenant.ActorTypeUser})
	_ = tenant.WithTenantTx(ctxB, sharedEnv.appPool, func(tx pgx.Tx) error {
		var cnt int
		if err := tx.QueryRow(ctxB, `SELECT COUNT(*) FROM external_tickets`).Scan(&cnt); err != nil {
			t.Fatalf("Org B count external_tickets: %v", err)
		}
		if cnt != 0 {
			t.Fatalf("RLS violation: Org B saw %d external_tickets belonging to Org A", cnt)
		}
		return nil
	})
	ctxA := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgA.ID, ActorID: "rls-a", ActorType: tenant.ActorTypeUser})
	err = tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		_, delErr := tx.Exec(ctxA, `DELETE FROM external_tickets WHERE quarantine_record_id = $1`, propQ.ID)
		return delErr
	})
	if err == nil {
		t.Fatalf("Invariant #10 violation: app_user MUST NOT have DELETE privilege on external_tickets")
	}

	// Trigger Drift -> Jira Done webhook while in DRIFT_DETECTED MUST be ignored (cannot skip diagnosis!).
	r, b = h.doJSON(t, http.MethodPost, "/api/v1/ingest/runs", adminA, map[string]any{
		"repo_id": repoA, "run_type": "ci", "branch": "main",
		"observations": []map[string]any{{
			"suite": "e2e", "file_path": "tests/hard.spec.ts", "test_title": "checks global secret", "variant": "chromium",
			"raw_outcome": "failed", "error_type": "AssertionError", "error_message": "completely new failure",
		}},
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("ingest drift: %d %s", r.StatusCode, string(b))
	}
	waitForCondition(t, 10*time.Second, "record reaches DRIFT_DETECTED", func() bool {
		r, b := h.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", propQ.ID), adminA, nil)
		var d quarantine.QuarantineDetailDTO
		return r.StatusCode == http.StatusOK && json.Unmarshal(b, &d) == nil && d.Status == quarantine.StateDriftDetected
	})

	donePayload := []byte(fmt.Sprintf(`{"webhookEvent":"jira:issue_updated","issue":{"key":%q,"fields":{"status":{"name":"Done","statusCategory":{"key":"done"}}}}}`, ticketKey))
	whReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/webhooks/jira/"+jiraCloudA, bytes.NewReader(donePayload))
	whReq.Header.Set("Content-Type", "application/json")
	whReq.Header.Set("X-Hub-Signature-256", signJiraHMAC(jiraSecretA, donePayload))
	whResp, _ := srv.Client().Do(whReq)
	whBody, _ := io.ReadAll(whResp.Body)
	_ = whResp.Body.Close()
	if whResp.StatusCode != http.StatusOK || !strings.Contains(string(whBody), `"state_ineligible_for_burn_in"`) {
		t.Fatalf("expected Jira Done on DRIFT_DETECTED to be ignored with state_ineligible_for_burn_in, got %d: %s", whResp.StatusCode, string(whBody))
	}

	// DELETE /api/v1/integrations/{provider}: agent gets 403, admin gets 204, second DELETE gets 404.
	if r, _ := h.doJSON(t, http.MethodDelete, "/api/v1/integrations/slack", agentA, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent deleting Slack config, got %d", r.StatusCode)
	}
	if r, _ := h.doJSON(t, http.MethodDelete, "/api/v1/integrations/slack", adminA, nil); r.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 deleting Org A Slack config, got %d", r.StatusCode)
	}
	if r, _ := h.doJSON(t, http.MethodDelete, "/api/v1/integrations/slack", adminA, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted Slack config, got %d", r.StatusCode)
	}
}
