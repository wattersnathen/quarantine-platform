package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/riverqueue/river"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/agentwebhook"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type bearerRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (b bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	if b.token != "" {
		cloned.Header.Set("Authorization", "Bearer "+b.token)
	}
	rt := b.base
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(cloned)
}

func connectMCPClient(t *testing.T, serverURL, bearerToken string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "integration-test-agent",
		Version: "1.0.0",
	}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             serverURL + "/mcp",
		DisableStandaloneSSE: true,
		HTTPClient: &http.Client{
			Transport: bearerRoundTripper{token: bearerToken},
		},
	}
	session, err := client.Connect(context.Background(), transport, nil)
	if err != nil {
		t.Fatalf("connect MCP client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

type capturedAgentWebhook struct {
	EventHeader     string
	DeliveryHeader  string
	TimestampHeader string
	SignatureHeader string
	RawBody         []byte
	Payload         agentwebhook.Payload
}

type noopWorkflowDispatcher struct{}

func (noopWorkflowDispatcher) DispatchWorkflow(_ context.Context, _ github.WorkflowDispatchRequest) error {
	return nil
}

type stubDriftNewSigJudge struct{}

func (stubDriftNewSigJudge) Model() string { return "stub-judge-4b" }
func (stubDriftNewSigJudge) Classify(_ context.Context, _ drift.DriftInput) (drift.JudgeVerdict, error) {
	return drift.JudgeVerdict{
		Verdict:     drift.VerdictNewFailureSignature,
		Confidence:  0.96,
		DiffSummary: "Distinct TypeError failure signature detected on checkout flow",
		Model:       "stub-judge-4b",
	}, nil
}

func TestDBConstraint_AgentScopedTokenCannotHaveApproveScope(t *testing.T) {
	org := seedOrg(t, "agent-tok-chk")
	repoID := seedRepo(t, org.ID, "acme/tok-check")
	_, userKey := seedAPIKey(t, org.ID, nil, "human-admin", "user", []string{
		"quarantine:read", "quarantine:propose", "quarantine:approve", "runs:ingest",
	})

	recID := createDirectQuarantine(t, sharedEnv.server.URL, userKey, repoID, "tests/tok.spec.ts", "checks token constraint")

	_, err := sharedEnv.adminPool.Exec(
		context.Background(),
		`INSERT INTO agent_scoped_tokens (
			org_id, repo_id, quarantine_record_id, token_prefix, token_hash,
			scopes, issued_for_event, issued_by_actor, expires_at
		) VALUES ($1, $2, $3, 'qtk_agt_bad00000', $4, $5, 'agent.dispatch.manual', 'user:admin', now() + interval '1 hour')`,
		org.ID, repoID, recID, "hash-"+uuid.NewString(), []string{"quarantine:read", "quarantine:approve"},
	)
	if err == nil {
		t.Fatalf("INVARIANT VIOLATION: database allowed agent_scoped_tokens row with quarantine:approve scope")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("expected check_violation (23514), got %v", err)
	}
}

func TestMCP_ResourcesAndTools_EndToEnd_WithHITLAndCrossTenantIsolation(t *testing.T) {
	cipher, err := secrets.NewAESGCMCipher(bytes.Repeat([]byte{0x4b}, 32), "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              "https://s3.us-east-1.amazonaws.com",
		Bucket:                "qp-test-bucket",
		Region:                "us-east-1",
		AccessKeyID:           "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey:       "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		ForcePathStyle:        true,
		AllowInsecureLoopback: false,
	})
	if err != nil {
		t.Fatalf("new presigner: %v", err)
	}

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetArtifactPresigner(presigner)
	qSvc.SetIntegrationCipher(cipher)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		MaxWorkers:                       4,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		DriftJudge:                       stubDriftNewSigJudge{},
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	driftSub, cancelDrift := riverClient.Subscribe(river.EventKindJobCompleted)
	defer cancelDrift()

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	if err := riverClient.Start(runCtx); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		ArtifactPresigner:                presigner,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	// Seed Org A (two repos) and Org B (cross-tenant negative target).
	orgA := seedOrg(t, "mcp-org-a")
	orgB := seedOrg(t, "mcp-org-b")
	repoA1 := seedRepo(t, orgA.ID, "acme/web-e2e")
	repoA2 := seedRepo(t, orgA.ID, "acme/billing-e2e")
	repoB := seedRepo(t, orgB.ID, "globex/web-e2e")

	_, humanAKey := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{
		"org:read", "repos:read", "repos:write", "runs:ingest",
		"quarantine:read", "quarantine:propose", "quarantine:approve", "keys:manage",
	})
	_, agentAOrgKey := seedAPIKey(t, orgA.ID, nil, "agent-a-org", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, agentARepo1Key := seedAPIKey(t, orgA.ID, &repoA1, "agent-a-repo1", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, humanBKey := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{
		"repos:read", "runs:ingest", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})

	// Seed active quarantine in Org B and Repo A2 for negative isolation checks.
	recBID := createDirectQuarantine(t, srv.URL, humanBKey, repoB, "tests/secret.spec.ts", "org B secret spec")
	_ = createDirectQuarantine(t, srv.URL, humanAKey, repoA2, "tests/billing.spec.ts", "repo A2 spec")

	// 1. Unauthenticated POST /mcp MUST fail closed with 401 Unauthorized.
	unauthResp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatalf("unauth mcp request: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /mcp, got %d", unauthResp.StatusCode)
	}

	// Connect Org A org-scoped agent MCP client.
	agentSession := connectMCPClient(t, srv.URL, agentAOrgKey)

	// Verify server exposes all 5 required tools and 2 resource templates.
	toolsRes, err := agentSession.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	toolSet := map[string]bool{}
	for _, tl := range toolsRes.Tools {
		toolSet[tl.Name] = true
	}
	for _, requiredTool := range []string{
		"propose_quarantine",
		"submit_drift_diagnosis",
		"trigger_diagnostic_rerun",
		"link_remediation_pr",
		"request_unquarantine",
	} {
		if !toolSet[requiredTool] {
			t.Fatalf("expected MCP tool %q to be registered, got %v", requiredTool, toolSet)
		}
	}

	// 2. Tool: propose_quarantine — agent proposes quarantine -> PROPOSED_QUARANTINE + PENDING approval_request.
	propRes, err := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "propose_quarantine",
		Arguments: map[string]any{
			"repo_id":        repoA1.String(),
			"suite":          "e2e",
			"file_path":      "tests/checkout.spec.ts",
			"test_title":     "applies promo code",
			"variant":        "chromium",
			"reason_summary": "Flaky checkout promo timing across unrelated PRs",
			"error_type":     "TimeoutError",
			"error_message":  "locator.click: Timeout 30000ms exceeded waiting for [data-testid='apply-promo']",
			"failed_locator": "[data-testid='apply-promo']",
		},
	})
	if err != nil {
		t.Fatalf("CallTool propose_quarantine transport error: %v", err)
	}
	if propRes.IsError {
		t.Fatalf("propose_quarantine returned tool error: %+v", propRes.Content)
	}
	var proposedDetail quarantine.QuarantineDetailDTO
	unmarshalMCPToolJSON(t, propRes, &proposedDetail)
	if proposedDetail.Status != quarantine.StateProposedQuarantine {
		t.Fatalf("expected PROPOSED_QUARANTINE, got %s", proposedDetail.Status)
	}
	recA1ID := proposedDetail.ID

	// 3. Negative Agent-RBAC test: Agent CANNOT approve its own proposal via REST approval endpoint or PATCH.
	var approvalsList struct {
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	status, raw := doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+recA1ID.String()+"/approvals", humanAKey, nil)
	if status != http.StatusOK {
		t.Fatalf("list approvals: %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &approvalsList); err != nil || len(approvalsList.Items) != 1 {
		t.Fatalf("expected 1 pending approval request, got %d (%v)", len(approvalsList.Items), err)
	}
	approvalID := approvalsList.Items[0].ID

	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+recA1ID.String()+"/approvals/"+approvalID.String(), agentAOrgKey, map[string]any{
		"decision": "approve",
	})
	if status != http.StatusForbidden {
		t.Fatalf("INVARIANT #15 VIOLATION: agent approval MUST return 403, got %d %s", status, raw)
	}
	status, raw = doJSON(t, http.MethodPatch, srv.URL+"/api/v1/quarantines/"+recA1ID.String(), agentAOrgKey, map[string]any{
		"target_state": "QUARANTINED",
	})
	if status != http.StatusForbidden {
		t.Fatalf("INVARIANT #15 VIOLATION: agent PATCH to QUARANTINED MUST return 403, got %d %s", status, raw)
	}

	// Human approves the proposal -> transitions to QUARANTINED.
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+recA1ID.String()+"/approvals/"+approvalID.String(), humanAKey, map[string]any{
		"decision":         "approve",
		"enforcement_mode": "soft_fail",
		"notes":            "Approved by QA lead",
	})
	if status != http.StatusOK {
		t.Fatalf("human approve proposal failed: %d %s", status, raw)
	}

	// 4. Resource: quarantine://repos/{repo}/active (UUID + URL-encoded owner/repo + negative cross-tenant & repo-scope).
	readActiveUUID, err := agentSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + repoA1.String() + "/active",
	})
	if err != nil {
		t.Fatalf("ReadResource active by UUID: %v", err)
	}
	var activePayload quarantine.RepoActiveQuarantinesDTO
	if err := json.Unmarshal([]byte(readActiveUUID.Contents[0].Text), &activePayload); err != nil {
		t.Fatalf("decode active resource: %v", err)
	}
	if activePayload.RepoID != repoA1 || len(activePayload.Items) != 1 || activePayload.Items[0].ID != recA1ID {
		t.Fatalf("unexpected active repo payload: %+v", activePayload)
	}

	readActiveName, err := agentSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + url.PathEscape("acme/web-e2e") + "/active",
	})
	if err != nil {
		t.Fatalf("ReadResource active by owner/repo: %v", err)
	}
	var activeByName quarantine.RepoActiveQuarantinesDTO
	if err := json.Unmarshal([]byte(readActiveName.Contents[0].Text), &activeByName); err != nil {
		t.Fatalf("decode active by name: %v", err)
	}
	if activeByName.RepoID != repoA1 || len(activeByName.Items) != 1 {
		t.Fatalf("unexpected active by name payload: %+v", activeByName)
	}

	// Cross-tenant negative MCP checks: Org A agent MUST NOT access Org B's repo or record bundle.
	if _, err := agentSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + repoB.String() + "/active",
	}); err == nil {
		t.Fatalf("INVARIANT VIOLATION: Org A agent read Org B active repo resource")
	}
	if _, err := agentSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://records/" + recBID.String() + "/bundle",
	}); err == nil {
		t.Fatalf("INVARIANT VIOLATION: Org A agent read Org B record bundle")
	}

	// Repo-scoped negative MCP check: Repo-A1-scoped agent MUST NOT read Repo-A2 active list.
	repoScopedSession := connectMCPClient(t, srv.URL, agentARepo1Key)
	if _, err := repoScopedSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://repos/" + repoA2.String() + "/active",
	}); err == nil {
		t.Fatalf("expected repo-scoped agent to be denied reading sibling Repo A2 active resource")
	}

	// 5. Attach a presigned Playwright trace artifact and ingest an unrecognized failure to trigger Stage 2 drift.
	var presignResp quarantine.PresignArtifactUploadResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/artifacts/presign", humanAKey, map[string]any{
		"repo_id":      repoA1,
		"name":         "trace",
		"filename":     "checkout-trace.zip",
		"content_type": "application/zip",
		"size_bytes":   4096,
	})
	if status != http.StatusCreated {
		t.Fatalf("presign artifact: %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &presignResp); err != nil {
		t.Fatalf("decode presign response: %v", err)
	}

	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/ingest/runs", humanAKey, map[string]any{
		"repo_id":    repoA1,
		"run_type":   "ci",
		"branch":     "feature/promo-refactor",
		"commit_sha": "abc123def456",
		"observations": []map[string]any{
			{
				"suite":          "e2e",
				"file_path":      "tests/checkout.spec.ts",
				"test_title":     "applies promo code",
				"variant":        "chromium",
				"raw_outcome":    "failed",
				"error_type":     "TypeError",
				"error_message":  "Cannot read properties of undefined (reading 'discountCents')",
				"stack_trace":    "at applyPromo (src/promo.ts:42:10)",
				"failed_locator": "",
				"artifacts": []map[string]any{
					{
						"artifact_id":  presignResp.ArtifactID,
						"name":         "trace",
						"filename":     "checkout-trace.zip",
						"content_type": "application/zip",
						"size_bytes":   4096,
					},
				},
				"diagnostic_context": map[string]any{
					"trace_viewer_hint": "checkout promo calculation",
					"sentry_url":        "https://sentry.acme.test/issues/99",
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("ingest drift run: %d %s", status, raw)
	}

	waitForRiverJobKind(t, driftSub, quarantine.JobKindDriftClassify, 10*time.Second)

	// 6. Resource: quarantine://records/{id}/bundle — verify logs, normalized stacks, presigned trace URL, diagnostic_context, drift history.
	bundleRead, err := agentSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://records/" + recA1ID.String() + "/bundle",
	})
	if err != nil {
		t.Fatalf("ReadResource record bundle: %v", err)
	}
	var bundle quarantine.QuarantineDiagnosticBundleDTO
	if err := json.Unmarshal([]byte(bundleRead.Contents[0].Text), &bundle); err != nil {
		t.Fatalf("decode diagnostic bundle: %v", err)
	}
	if bundle.Quarantine.ID != recA1ID {
		t.Fatalf("expected bundle quarantine %s, got %s", recA1ID, bundle.Quarantine.ID)
	}
	if bundle.Quarantine.Status != quarantine.StateDriftDetected {
		t.Fatalf("expected DRIFT_DETECTED in bundle, got %s", bundle.Quarantine.Status)
	}
	if len(bundle.DriftIncidents) == 0 {
		t.Fatalf("expected drift incident in diagnostic bundle")
	}
	if len(bundle.PresignedArtifacts) != 1 || !strings.Contains(bundle.PresignedArtifacts[0].Download.URL, "X-Amz-Signature=") {
		t.Fatalf("expected 1 presigned artifact download URL in bundle, got %+v", bundle.PresignedArtifacts)
	}
	if bundle.UntrustedDataNotice == "" {
		t.Fatalf("expected non-empty untrusted_data_notice in diagnostic bundle")
	}
	incidentID := bundle.DriftIncidents[0].ID

	// 7. Tool: submit_drift_diagnosis — agent records tenant diagnosis (DRIFT_DETECTED -> DIAGNOSING),
	//    but CANNOT append_signature or escalate_regression (Invariants #15 & #16).
	diagRes, err := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "submit_drift_diagnosis",
		Arguments: map[string]any{
			"quarantine_record_id": recA1ID.String(),
			"drift_incident_id":    incidentID.String(),
			"diagnosis_summary":    "Promo object is null when cart total is zero after commit abc123def456",
			"suspected_category":   "product_regression",
			"confidence":           0.89,
			"recommended_action":   "escalate_regression",
		},
	})
	if err != nil || diagRes.IsError {
		t.Fatalf("submit_drift_diagnosis failed: err=%v res=%+v", err, diagRes)
	}
	var diagOut quarantine.SubmitDriftDiagnosisResponse
	unmarshalMCPToolJSON(t, diagRes, &diagOut)
	if diagOut.Incident.DiagnosisStatus != quarantine.DriftStatusDiagnosing {
		t.Fatalf("expected incident DIAGNOSING, got %s", diagOut.Incident.DiagnosisStatus)
	}
	if diagOut.Incident.QuarantineStatus != quarantine.StateDiagnosing {
		t.Fatalf("expected record DIAGNOSING, got %s", diagOut.Incident.QuarantineStatus)
	}

	// Negative RBAC: agent attempting append_signature or escalate_regression via MCP tool MUST fail closed!
	for _, forbiddenAction := range []string{"append_signature", "escalate_regression"} {
		forbRes, callErr := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
			Name: "submit_drift_diagnosis",
			Arguments: map[string]any{
				"quarantine_record_id": recA1ID.String(),
				"drift_incident_id":    incidentID.String(),
				"action":               forbiddenAction,
				"diagnosis_summary":    "trying to bypass human approval",
			},
		})
		if callErr == nil && !forbRes.IsError {
			t.Fatalf("INVARIANT #15/#16 VIOLATION: agent succeeded calling submit_drift_diagnosis action=%s", forbiddenAction)
		}
	}

	// 8. Tool: trigger_diagnostic_rerun — dispatches DIAGNOSE rerun with trace enabled.
	rerunRes, err := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "trigger_diagnostic_rerun",
		Arguments: map[string]any{
			"quarantine_record_id": recA1ID.String(),
			"ref":                  "feature/promo-refactor",
			"target_iterations":    1,
			"reason":               "agent trace repro",
		},
	})
	if err != nil || rerunRes.IsError {
		t.Fatalf("trigger_diagnostic_rerun failed: err=%v res=%+v", err, rerunRes)
	}
	var diagRerun quarantine.RerunJobDTO
	unmarshalMCPToolJSON(t, rerunRes, &diagRerun)
	if diagRerun.Mode != quarantine.RerunModeDiagnose || diagRerun.Ref != "feature/promo-refactor" {
		t.Fatalf("unexpected diagnostic rerun DTO: %+v", diagRerun)
	}

	// 9. Tool: link_remediation_pr — rejects cross-repo URL, accepts matching repo PR URL -> CANDIDATE_RECOVERY.
	badPRRes, badPRErr := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "link_remediation_pr",
		Arguments: map[string]any{
			"quarantine_record_id": recA1ID.String(),
			"fix_pr_url":           "https://github.com/evil/other-repo/pull/1",
		},
	})
	if badPRErr == nil && !badPRRes.IsError {
		t.Fatalf("expected cross-repo fix_pr_url to be rejected")
	}

	linkRes, err := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "link_remediation_pr",
		Arguments: map[string]any{
			"quarantine_record_id": recA1ID.String(),
			"drift_incident_id":    incidentID.String(),
			"fix_pr_url":           "https://github.com/acme/web-e2e/pull/42/",
			"notes":                "Null-guard promo object before reading discountCents",
		},
	})
	if err != nil || linkRes.IsError {
		t.Fatalf("link_remediation_pr failed: err=%v res=%+v", err, linkRes)
	}
	var linkedOut quarantine.LinkRemediationPRResponse
	unmarshalMCPToolJSON(t, linkRes, &linkedOut)
	if linkedOut.Detail.Status != quarantine.StateCandidateRecovery {
		t.Fatalf("expected CANDIDATE_RECOVERY after link_remediation_pr, got %s", linkedOut.Detail.Status)
	}
	if linkedOut.Detail.FixPRURL != "https://github.com/acme/web-e2e/pull/42" {
		t.Fatalf("expected canonical fix_pr_url, got %q", linkedOut.Detail.FixPRURL)
	}

	// 10. Tool: request_unquarantine — initiates BURN_IN verification, NEVER transitions directly to HEALTHY!
	unqRes, err := agentSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "request_unquarantine",
		Arguments: map[string]any{
			"quarantine_record_id": recA1ID.String(),
			"reason":               "PR #42 merged; requesting burn-in verification",
		},
	})
	if err != nil || unqRes.IsError {
		t.Fatalf("request_unquarantine failed: err=%v res=%+v", err, unqRes)
	}
	var unqOut quarantine.RequestUnquarantineResponse
	unmarshalMCPToolJSON(t, unqRes, &unqOut)
	if unqOut.Detail.Status != quarantine.StateCandidateRecovery {
		t.Fatalf("INVARIANT VIOLATION: request_unquarantine must stay in CANDIDATE_RECOVERY awaiting Burn-In, got %s", unqOut.Detail.Status)
	}
	if unqOut.RerunJob.Mode != quarantine.RerunModeBurnIn || unqOut.RerunJob.TargetIterations < 1 {
		t.Fatalf("expected BURN_IN rerun job from request_unquarantine, got %+v", unqOut.RerunJob)
	}
}

func TestAgentWebhooks_SignedDispatch_Retries_RedirectBlock_And_SingleRecordTokenScope(t *testing.T) {
	cipher, err := secrets.NewAESGCMCipher(bytes.Repeat([]byte{0x4c}, 32), "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:        "https://s3.us-east-1.amazonaws.com",
		Bucket:          "qp-webhook-bucket",
		Region:          "us-east-1",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("new presigner: %v", err)
	}

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetArtifactPresigner(presigner)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		MaxWorkers:                       4,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		DriftJudge:                       stubDriftNewSigJudge{},
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	completedSub, cancelCompleted := riverClient.Subscribe(river.EventKindJobCompleted, river.EventKindJobCancelled)
	defer cancelCompleted()

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	if err := riverClient.Start(runCtx); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		ArtifactPresigner:                presigner,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	// Stub receiver capturing signed webhooks (with controllable transient 503 failure for retry test).
	var (
		mu             sync.Mutex
		received       []capturedAgentWebhook
		failNextManual atomic.Bool
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p agentwebhook.Payload
		_ = json.Unmarshal(body, &p)
		rec := capturedAgentWebhook{
			EventHeader:     r.Header.Get(agentwebhook.HeaderEvent),
			DeliveryHeader:  r.Header.Get(agentwebhook.HeaderDeliveryID),
			TimestampHeader: r.Header.Get(agentwebhook.HeaderTimestamp),
			SignatureHeader: r.Header.Get(agentwebhook.HeaderSignature),
			RawBody:         body,
			Payload:         p,
		}
		mu.Lock()
		received = append(received, rec)
		mu.Unlock()

		if rec.EventHeader == quarantine.AgentWebhookEventManualDispatch && failNextManual.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer receiver.Close()

	orgA := seedOrg(t, "wh-org-a")
	orgB := seedOrg(t, "wh-org-b")
	repoA := seedRepo(t, orgA.ID, "acme/agent-app")
	_ = seedRepo(t, orgB.ID, "globex/agent-app")

	_, humanAKey := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{
		"org:read", "repos:read", "repos:write", "runs:ingest",
		"quarantine:read", "quarantine:propose", "quarantine:approve", "keys:manage",
	})
	_, agentAKey := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, humanBKey := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{
		"repos:read", "repos:write", "quarantine:read", "quarantine:propose", "quarantine:approve",
	})

	// 1. Agent principal CANNOT register webhooks (403).
	status, raw := doJSON(t, http.MethodPost, srv.URL+"/api/v1/agent-webhooks", agentAKey, map[string]any{
		"name":         "agent-created",
		"endpoint_url": receiver.URL,
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 when agent creates webhook, got %d %s", status, raw)
	}

	// 2. Human registers signed webhook for Org A; verify secret returned once and hidden on GET.
	var createdWH quarantine.CreateAgentWebhookResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/agent-webhooks", humanAKey, map[string]any{
		"name":              "Acme Coding Agent",
		"endpoint_url":      receiver.URL,
		"token_ttl_minutes": 30,
	})
	if status != http.StatusCreated {
		t.Fatalf("create agent webhook: %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &createdWH); err != nil {
		t.Fatalf("decode create webhook: %v", err)
	}
	if !strings.HasPrefix(createdWH.SigningSecret, "whsec_") || !createdWH.Webhook.SigningSecretConfigured {
		t.Fatalf("unexpected webhook creation response: %+v", createdWH)
	}

	// Cross-tenant isolation (Invariant #21): Org B cannot GET, PUT, or DELETE Org A's webhook.
	status, _ = doJSON(t, http.MethodGet, srv.URL+"/api/v1/agent-webhooks/"+createdWH.Webhook.ID.String(), humanBKey, nil)
	if status != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant GET agent-webhook, got %d", status)
	}
	status, raw = doJSON(t, http.MethodPut, srv.URL+"/api/v1/agent-webhooks/"+createdWH.Webhook.ID.String(), humanBKey, map[string]any{
		"name":    "Hijacked By Org B",
		"enabled": false,
	})
	if status != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant PUT agent-webhook, got %d %s", status, raw)
	}
	status, _ = doJSON(t, http.MethodDelete, srv.URL+"/api/v1/agent-webhooks/"+createdWH.Webhook.ID.String(), humanBKey, nil)
	if status != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant DELETE agent-webhook, got %d", status)
	}

	// GET in Org A must NEVER leak plaintext signing_secret and must remain unchanged after Org B's PUT.
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/agent-webhooks/"+createdWH.Webhook.ID.String(), humanAKey, nil)
	if status != http.StatusOK {
		t.Fatalf("get agent webhook: %d %s", status, raw)
	}
	if strings.Contains(string(raw), createdWH.SigningSecret) {
		t.Fatalf("SECURITY VIOLATION: GET /api/v1/agent-webhooks/{id} leaked plaintext signing_secret")
	}
	var verifiedWH quarantine.AgentWebhookDTO
	if err := json.Unmarshal(raw, &verifiedWH); err != nil {
		t.Fatalf("decode verified webhook: %v", err)
	}
	if verifiedWH.Name != "Acme Coding Agent" || !verifiedWH.Enabled {
		t.Fatalf("Org A webhook was unexpectedly mutated: %+v", verifiedWH)
	}

	// Create TWO quarantined records in the SAME org & SAME repo to verify single-record token isolation.
	rec1ID := createDirectQuarantine(t, srv.URL, humanAKey, repoA, "tests/cart.spec.ts", "cart totals")
	rec2ID := createDirectQuarantine(t, srv.URL, humanAKey, repoA, "tests/profile.spec.ts", "profile edit")

	// Attach an artifact to rec2 so we can verify rec1's scoped token cannot download rec2's artifact!
	var rec2Art quarantine.PresignArtifactUploadResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/artifacts/presign", humanAKey, map[string]any{
		"repo_id":      repoA,
		"name":         "trace",
		"filename":     "profile-trace.zip",
		"content_type": "application/zip",
		"size_bytes":   2048,
	})
	if status != http.StatusCreated {
		t.Fatalf("presign rec2 artifact: %d %s", status, raw)
	}
	_ = json.Unmarshal(raw, &rec2Art)
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/ingest/runs", humanAKey, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "rec2sha",
		"observations": []map[string]any{
			{
				"suite":          "e2e",
				"file_path":      "tests/profile.spec.ts",
				"test_title":     "profile edit",
				"variant":        "chromium",
				"raw_outcome":    "failed",
				"error_type":     "AssertionError",
				"error_message":  "expected element to be visible",
				"failed_locator": "",
				"artifacts": []map[string]any{
					{
						"artifact_id":  rec2Art.ArtifactID,
						"name":         "trace",
						"filename":     "profile-trace.zip",
						"content_type": "application/zip",
						"size_bytes":   2048,
					},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("ingest rec2 run: %d %s", status, raw)
	}

	// 3. Automatic drift webhook dispatch: ingest new unrecognized failure on rec1 -> drift -> signed webhook!
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/ingest/runs", humanAKey, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "feature/cart-v2",
		"commit_sha": "cartsha123",
		"observations": []map[string]any{
			{
				"suite":         "e2e",
				"file_path":     "tests/cart.spec.ts",
				"test_title":    "cart totals",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "ReferenceError",
				"error_message": "calcTax is not defined",
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("ingest drift on rec1: %d %s", status, raw)
	}

	// Wait specifically for rec1's drift delivery (rec2's earlier ingest may also have triggered a delivery).
	deadline := time.Now().Add(10 * time.Second)
	var driftCapture *capturedAgentWebhook
	for time.Now().Before(deadline) {
		mu.Lock()
		for i := range received {
			if received[i].EventHeader == quarantine.AgentWebhookEventDriftDetected && received[i].Payload.QuarantineRecordID == rec1ID {
				cp := received[i]
				driftCapture = &cp
				break
			}
		}
		mu.Unlock()
		if driftCapture != nil {
			break
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if !waitForRiverJobContainingNonFatal(completedSub, quarantine.JobKindAgentWebhookDeliver, "", remaining) {
			break
		}
	}
	if driftCapture == nil {
		t.Fatalf("expected quarantine.drift.detected webhook delivery for rec1")
	}

	// Verify HMAC-SHA256 signature against exact raw request body!
	if err := agentwebhook.VerifySignature(
		createdWH.SigningSecret,
		driftCapture.TimestampHeader,
		driftCapture.SignatureHeader,
		driftCapture.RawBody,
		time.Now().UTC(),
	); err != nil {
		t.Fatalf("HMAC signature verification failed: %v", err)
	}
	scopedToken := driftCapture.Payload.AgentAuth.AccessToken
	if !strings.HasPrefix(scopedToken, tenant.AgentTokenPrefix) {
		t.Fatalf("expected short-lived %s token in webhook payload, got %q", tenant.AgentTokenPrefix, scopedToken)
	}
	if driftCapture.Payload.AgentAuth.ScopedQuarantineRecordID != rec1ID {
		t.Fatalf("expected token scoped to %s, got %s", rec1ID, driftCapture.Payload.AgentAuth.ScopedQuarantineRecordID)
	}

	// 4. Single-record scoped token: POSITIVE on rec1, NEGATIVE on sibling rec2, rec2 artifact, approvals, new proposals, & dispatch-agent!
	scopedSession := connectMCPClient(t, srv.URL, scopedToken)
	if _, err := scopedSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://records/" + rec1ID.String() + "/bundle",
	}); err != nil {
		t.Fatalf("scoped token MUST be able to read bound rec1 bundle: %v", err)
	}

	// MUST FAIL reading sibling rec2 in the SAME org & SAME repo via MCP & REST!
	if _, err := scopedSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://records/" + rec2ID.String() + "/bundle",
	}); err == nil {
		t.Fatalf("SECURITY VIOLATION: single-record token read sibling rec2 MCP bundle")
	}
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+rec2ID.String(), scopedToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: single-record token GET sibling rec2 expected 403, got %d %s", status, raw)
	}

	// MUST FAIL downloading sibling rec2's artifact!
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/artifacts/"+rec2Art.ArtifactID.String()+"/download-url", scopedToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: single-record token download sibling artifact expected 403, got %d %s", status, raw)
	}

	// MUST FAIL proposing a new quarantine for another spec!
	propScopedRes, propScopedErr := scopedSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "propose_quarantine",
		Arguments: map[string]any{
			"repo_id":        repoA.String(),
			"suite":          "e2e",
			"file_path":      "tests/other.spec.ts",
			"test_title":     "other test",
			"reason_summary": "unauthorized proposal",
		},
	})
	if propScopedErr == nil && !propScopedRes.IsError {
		t.Fatalf("SECURITY VIOLATION: single-record token proposed a new quarantine")
	}

	// MUST FAIL reading agent-deliveries (prevents enumerating other org webhooks' endpoint URLs),
	// altering enforcement_mode, fabricating DRIFT_DETECTED (prevents token self-renewal loop),
	// resolving drift via append_signature, or recursively dispatching agent!
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+rec1ID.String()+"/agent-deliveries", scopedToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: single-record token GET agent-deliveries expected 403, got %d %s", status, raw)
	}
	status, raw = doJSON(t, http.MethodPatch, srv.URL+"/api/v1/quarantines/"+rec2ID.String(), agentAKey, map[string]any{
		"target_state": "DRIFT_DETECTED",
	})
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: agent PATCH target_state=DRIFT_DETECTED expected 403, got %d %s", status, raw)
	}
	// PUT /api/v1/agent-webhooks/{id} with explicit empty subscribed_events MUST return 400.
	status, raw = doJSON(t, http.MethodPut, srv.URL+"/api/v1/agent-webhooks/"+createdWH.Webhook.ID.String(), humanAKey, map[string]any{
		"subscribed_events": []string{},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for explicit empty subscribed_events on PUT agent-webhook, got %d %s", status, raw)
	}
	status, raw = doJSON(t, http.MethodPatch, srv.URL+"/api/v1/quarantines/"+rec1ID.String(), scopedToken, map[string]any{
		"enforcement_mode": "skip",
	})
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: single-record token PATCH enforcement_mode=skip expected 403, got %d %s", status, raw)
	}
	if driftCapture.Payload.Context.DriftIncidentID != nil {
		status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+rec1ID.String()+"/drift/"+driftCapture.Payload.Context.DriftIncidentID.String()+"/resolve", scopedToken, map[string]any{
			"action": "append_signature",
			"notes":  "unauthorized agent signature append",
		})
		if status != http.StatusForbidden {
			t.Fatalf("SECURITY VIOLATION: single-record token drift append_signature expected 403, got %d %s", status, raw)
		}
	}
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+rec1ID.String()+"/dispatch-agent", scopedToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: agent token calling dispatch-agent expected 403, got %d %s", status, raw)
	}

	// 5. Manual Dispatch Agent + transient 503 retry: verify rejected attempt token is revoked and retry succeeds!
	failNextManual.Store(true)
	var dispatchResp quarantine.DispatchAgentResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+rec1ID.String()+"/dispatch-agent", humanAKey, map[string]any{
		"webhook_id": createdWH.Webhook.ID,
		"reason":     "Please diagnose checkout drift",
	})
	if status != http.StatusAccepted {
		t.Fatalf("manual dispatch-agent: %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &dispatchResp); err != nil || len(dispatchResp.Deliveries) != 1 {
		t.Fatalf("expected 1 enqueued delivery, got %d (%v)", len(dispatchResp.Deliveries), err)
	}
	manualDeliveryID := dispatchResp.Deliveries[0].ID

	waitForRiverJobContaining(t, completedSub, quarantine.JobKindAgentWebhookDeliver, manualDeliveryID.String(), 10*time.Second)

	mu.Lock()
	var manualAttempts []capturedAgentWebhook
	for _, r := range received {
		if r.DeliveryHeader == manualDeliveryID.String() {
			manualAttempts = append(manualAttempts, r)
		}
	}
	mu.Unlock()
	if len(manualAttempts) != 2 {
		t.Fatalf("expected 2 webhook delivery attempts (503 then 202), got %d", len(manualAttempts))
	}
	// Attempt 1's token MUST be revoked after receiving HTTP 503!
	status, _ = doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+rec1ID.String(), manualAttempts[0].Payload.AgentAuth.AccessToken, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected Attempt 1 rejected-delivery token to be revoked (401), got %d", status)
	}
	// Attempt 2's fresh token MUST work on rec1!
	status, _ = doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+rec1ID.String(), manualAttempts[1].Payload.AgentAuth.AccessToken, nil)
	if status != http.StatusOK {
		t.Fatalf("expected Attempt 2 token to authenticate on rec1 (200), got %d", status)
	}

	// 6. Expired token MUST fail closed immediately with 401 Unauthorized!
	if _, err := sharedEnv.adminPool.Exec(
		context.Background(),
		`UPDATE agent_scoped_tokens SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour' WHERE id = $1`,
		manualAttempts[1].Payload.AgentAuth.TokenID,
	); err != nil {
		t.Fatalf("expire scoped token: %v", err)
	}
	status, _ = doJSON(t, http.MethodGet, srv.URL+"/api/v1/quarantines/"+rec1ID.String(), manualAttempts[1].Payload.AgentAuth.AccessToken, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected expired scoped token to fail closed with 401, got %d", status)
	}

	// 7. Redirect-blocking defense (Invariant #23): 307 redirect must fail non-retryable without hitting target!
	var redirectTargetHit atomic.Bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	var redirWH quarantine.CreateAgentWebhookResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/agent-webhooks", humanAKey, map[string]any{
		"name":              "Redirecting Hook",
		"endpoint_url":      redirector.URL,
		"subscribed_events": []string{"agent.dispatch.manual"},
	})
	if status != http.StatusCreated {
		t.Fatalf("create redirecting webhook: %d %s", status, raw)
	}
	_ = json.Unmarshal(raw, &redirWH)

	var redirDispatch quarantine.DispatchAgentResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+rec1ID.String()+"/dispatch-agent", humanAKey, map[string]any{
		"webhook_id": redirWH.Webhook.ID,
	})
	if status != http.StatusAccepted {
		t.Fatalf("dispatch redirecting webhook: %d %s", status, raw)
	}
	_ = json.Unmarshal(raw, &redirDispatch)
	waitForRiverJobContaining(t, completedSub, quarantine.JobKindAgentWebhookDeliver, redirDispatch.Deliveries[0].ID.String(), 10*time.Second)
	if redirectTargetHit.Load() {
		t.Fatalf("SECURITY VIOLATION: outbound agent webhook followed redirect and leaked bearer token")
	}

	// 8. Automatic SLA breach webhook dispatch via SLASweepWorker!
	pastDue := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := sharedEnv.adminPool.Exec(
		context.Background(),
		`UPDATE quarantine_records SET sla_due_at = $1, sla_notified_tier = 0 WHERE id = $2`,
		pastDue, rec2ID,
	); err != nil {
		t.Fatalf("backdate rec2 sla_due_at: %v", err)
	}
	if _, err := riverClient.Insert(context.Background(), quarantine.SLASweepArgs{}, nil); err != nil {
		t.Fatalf("insert sla sweep: %v", err)
	}
	slaDeadline := time.Now().Add(10 * time.Second)
	foundSLA := false
	for time.Now().Before(slaDeadline) {
		mu.Lock()
		for _, r := range received {
			if r.EventHeader == quarantine.AgentWebhookEventSLABreached && r.Payload.QuarantineRecordID == rec2ID {
				foundSLA = true
				if r.Payload.Context.SLATier != 1 || r.Payload.AgentAuth.ScopedQuarantineRecordID != rec2ID {
					t.Errorf("unexpected SLA webhook payload: %+v", r.Payload)
				}
				break
			}
		}
		mu.Unlock()
		if foundSLA {
			break
		}
		remaining := time.Until(slaDeadline)
		if remaining <= 0 {
			break
		}
		if !waitForRiverJobContainingNonFatal(completedSub, quarantine.JobKindAgentWebhookDeliver, "", remaining) {
			break
		}
	}
	if !foundSLA {
		t.Fatalf("expected quarantine.sla.breached webhook delivery for overdue rec2")
	}

	// 9. Wildcard (variant = "*") diagnostic bundle & single-record artifact download regression (HIGH 6A).
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines", humanAKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoA,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Cross-browser wildcard quarantine",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/wildcard.spec.ts",
			"test_title": "loads dashboard",
			"variant":    "*",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "timeout waiting for dashboard",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create wildcard quarantine: %d %s", status, raw)
	}
	var wildcardRec quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(raw, &wildcardRec)

	var wildcardArt quarantine.PresignArtifactUploadResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/artifacts/presign", humanAKey, map[string]any{
		"repo_id":      repoA,
		"name":         "trace",
		"filename":     "wildcard-chromium-trace.zip",
		"content_type": "application/zip",
		"size_bytes":   3072,
	})
	if status != http.StatusCreated {
		t.Fatalf("presign wildcard artifact: %d %s", status, raw)
	}
	_ = json.Unmarshal(raw, &wildcardArt)

	// Ingest a concrete chromium variant failure with trace attached against the wildcard quarantine.
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/ingest/runs", humanAKey, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "wildcardsha1",
		"observations": []map[string]any{
			{
				"suite":         "e2e",
				"file_path":     "tests/wildcard.spec.ts",
				"test_title":    "loads dashboard",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "timeout waiting for dashboard",
				"artifacts": []map[string]any{
					{
						"artifact_id":  wildcardArt.ArtifactID,
						"name":         "trace",
						"filename":     "wildcard-chromium-trace.zip",
						"content_type": "application/zip",
						"size_bytes":   3072,
					},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("ingest concrete run for wildcard spec: %d %s", status, raw)
	}

	// Dispatch an agent token scoped strictly to the wildcard record and verify it sees both
	// the concrete chromium run in MCP bundle AND can download the concrete chromium artifact.
	var wcDispatch quarantine.DispatchAgentResponse
	status, raw = doJSON(t, http.MethodPost, srv.URL+"/api/v1/quarantines/"+wildcardRec.ID.String()+"/dispatch-agent", humanAKey, map[string]any{
		"webhook_id": createdWH.Webhook.ID,
		"reason":     "Diagnose wildcard spec",
	})
	if status != http.StatusAccepted {
		t.Fatalf("dispatch wildcard agent: %d %s", status, raw)
	}
	_ = json.Unmarshal(raw, &wcDispatch)
	waitForRiverJobContaining(t, completedSub, quarantine.JobKindAgentWebhookDeliver, wcDispatch.Deliveries[0].ID.String(), 10*time.Second)

	mu.Lock()
	wcToken := ""
	for _, r := range received {
		if r.DeliveryHeader == wcDispatch.Deliveries[0].ID.String() {
			wcToken = r.Payload.AgentAuth.AccessToken
			break
		}
	}
	mu.Unlock()
	if wcToken == "" {
		t.Fatalf("expected wildcard agent webhook delivery with token")
	}

	wcSession := connectMCPClient(t, srv.URL, wcToken)
	wcBundleRead, err := wcSession.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "quarantine://records/" + wildcardRec.ID.String() + "/bundle",
	})
	if err != nil {
		t.Fatalf("wildcard scoped token ReadResource bundle failed: %v", err)
	}
	var wcBundle quarantine.QuarantineDiagnosticBundleDTO
	if err := json.Unmarshal([]byte(wcBundleRead.Contents[0].Text), &wcBundle); err != nil {
		t.Fatalf("decode wildcard bundle: %v", err)
	}
	if len(wcBundle.RecentResults) == 0 {
		t.Fatalf("expected concrete chromium run results in wildcard diagnostic bundle, got 0")
	}
	if len(wcBundle.PresignedArtifacts) != 1 || wcBundle.PresignedArtifacts[0].ArtifactID != wildcardArt.ArtifactID {
		t.Fatalf("expected concrete chromium presigned trace in wildcard bundle, got %+v", wcBundle.PresignedArtifacts)
	}
	// And verify direct download works for wildcard artifact while STILL failing closed on rec2's artifact!
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/artifacts/"+wildcardArt.ArtifactID.String()+"/download-url", wcToken, nil)
	if status != http.StatusOK {
		t.Fatalf("expected 200 downloading wildcard record's concrete artifact, got %d %s", status, raw)
	}
	status, raw = doJSON(t, http.MethodGet, srv.URL+"/api/v1/artifacts/"+rec2Art.ArtifactID.String()+"/download-url", wcToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 downloading sibling rec2 artifact with wildcard token, got %d %s", status, raw)
	}
}

func createDirectQuarantine(t *testing.T, baseURL, humanKey string, repoID uuid.UUID, filePath, title string) uuid.UUID {
	t.Helper()
	status, raw := doJSON(t, http.MethodPost, baseURL+"/api/v1/quarantines", humanKey, map[string]any{
		"action":           "quarantine",
		"repo_id":          repoID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Seeded quarantine for Slice 4B integration test",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  filePath,
			"test_title": title,
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "expected element to be visible",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("createDirectQuarantine failed: %d %s", status, raw)
	}
	var detail quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode quarantine detail: %v", err)
	}
	return detail.ID
}

func unmarshalMCPToolJSON(t *testing.T, res *mcp.CallToolResult, dst any) {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatalf("MCP tool returned empty content")
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent, got %T", res.Content[0])
	}
	if err := json.Unmarshal([]byte(tc.Text), dst); err != nil {
		t.Fatalf("unmarshal MCP tool JSON (%s): %v", tc.Text, err)
	}
}

func waitForRiverJobKind(t *testing.T, sub <-chan *river.Event, kind string, timeout time.Duration) {
	t.Helper()
	waitForRiverJobContaining(t, sub, kind, "", timeout)
}

func waitForRiverJobContaining(t *testing.T, sub <-chan *river.Event, kind, argsSubstr string, timeout time.Duration) {
	t.Helper()
	if !waitForRiverJobContainingNonFatal(sub, kind, argsSubstr, timeout) {
		t.Fatalf("timed out waiting for River job kind %q (argsSubstr=%q)", kind, argsSubstr)
	}
}

func waitForRiverJobContainingNonFatal(sub <-chan *river.Event, kind, argsSubstr string, timeout time.Duration) bool {
	deadline := time.After(timeout)
	for {
		select {
		case ev := <-sub:
			if ev != nil && ev.Job != nil && ev.Job.Kind == kind {
				if argsSubstr == "" || strings.Contains(string(ev.Job.EncodedArgs), argsSubstr) {
					return true
				}
			}
		case <-deadline:
			return false
		}
	}
}

// Keep unused imports guard clean if pgx is used in RLS helper assertions below.
var _ = pgx.ErrNoRows

func doJSON(t *testing.T, method, fullURL, bearerToken string, body any) (int, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, fullURL, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("execute request %s %s: %v", method, fullURL, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, fullURL, err)
	}
	return resp.StatusCode, respBody
}
