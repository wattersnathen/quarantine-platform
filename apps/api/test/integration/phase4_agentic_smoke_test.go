package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/riverqueue/river"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/agentwebhook"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
)

// TestPhase4_EndToEndAgenticGovernanceSmoke exercises the complete Phase 4 agentic loop
// against real Postgres (app_user + FORCE RLS), live River workers, the Go MCP server (/mcp),
// signed outbound agent webhooks, and the HITL Approvals Inbox API:
//
//  1. Unrelated PR failures -> ProposalEvaluateWorker creates PROPOSED_QUARANTINE + PENDING
//     QUARANTINE_PROPOSAL with deterministic PR-diff zero-overlap evidence.
//  2. Negative RBAC + Cross-Tenant RLS: Org A agent receives 403 trying to approve; Org B
//     sees zero approvals and receives 404 on Org A's approval record.
//  3. Human approves QUARANTINE_PROPOSAL (surface="web") -> QUARANTINED.
//  4. New failure signature triggers DriftClassifyWorker -> DRIFT_DETECTED -> signed outbound
//     agent webhook delivers short-lived single-record qtk_agt_ token.
//  5. External agent uses single-record token over /mcp: reads diagnostic bundle, records
//     diagnosis, links fix PR -> CANDIDATE_RECOVERY, and requests Burn-In (never HEALTHY).
//  6. Clean Burn-In runs pass -> PROPOSED_UNQUARANTINE + PENDING UNQUARANTINE_PROPOSAL.
//  7. Single-record agent token is rejected (403) trying to approve UNQUARANTINE_PROPOSAL.
//  8. Human approves UNQUARANTINE_PROPOSAL (surface="web") -> HEALTHY and single-record
//     agent token is immediately revoked (401 on subsequent /mcp call).
func TestPhase4_EndToEndAgenticGovernanceSmoke(t *testing.T) {
	cipher, err := secrets.NewAESGCMCipher(bytes.Repeat([]byte{0x4f}, 32), "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	prFiles := &stubPRFilesMap{}
	prFiles.Set(410, []github.PullRequestFile{{Filename: "docs/changelog.md", Status: "modified"}})
	prFiles.Set(411, []github.PullRequestFile{{Filename: "README.md", Status: "modified"}})

	judge := &spyRelevanceJudge{
		verdict: relevance.RelevanceVerdict{
			Verdict:    relevance.VerdictUnrelated,
			Confidence: 0.94,
			Summary:    "Documentation-only PR diffs are unrelated to checkout payment timeout.",
		},
	}

	qSvc := quarantine.NewService(sharedEnv.appPool)
	qSvc.SetPullRequestClient(prFiles)
	qSvc.SetIntegrationCipher(cipher)
	qSvc.SetAllowInsecureIntegrationLoopback(true)

	riverClient, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:                           db.RiverSchema,
		StartWorkers:                     true,
		MaxWorkers:                       4,
		TestOnly:                         true,
		FastRetryForTest:                 true,
		PullRequestClient:                prFiles,
		RelevanceJudge:                   judge,
		DriftJudge:                       stubDriftNewSigJudge{},
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	qSvc.SetJobInserter(riverClient)

	// Stub external coding agent webhook receiver (registered via t.Cleanup in LIFO order
	// so River workers stop BEFORE receiver/server/context close).
	var (
		mu       sync.Mutex
		received []capturedAgentWebhook
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p agentwebhook.Payload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		received = append(received, capturedAgentWebhook{
			EventHeader:     r.Header.Get(agentwebhook.HeaderEvent),
			DeliveryHeader:  r.Header.Get(agentwebhook.HeaderDeliveryID),
			TimestampHeader: r.Header.Get(agentwebhook.HeaderTimestamp),
			SignatureHeader: r.Header.Get(agentwebhook.HeaderSignature),
			RawBody:         body,
			Payload:         p,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(receiver.Close)

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter:                      riverClient,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
		PullRequestClient:                prFiles,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	completedSub, cancelCompleted := riverClient.Subscribe(river.EventKindJobCompleted, river.EventKindJobCancelled)
	t.Cleanup(cancelCompleted)

	runCtx, cancelRun := context.WithCancel(context.Background())
	t.Cleanup(cancelRun)
	if err := riverClient.Start(runCtx); err != nil {
		t.Fatalf("start river: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})

	// Seed Org A and Org B.
	orgA := seedOrg(t, "p4-smoke-org-a")
	orgB := seedOrg(t, "p4-smoke-org-b")
	seedGitHubInstallation(t, orgA.ID, 44044, "acme", []string{"acme/p4-smoke"})

	_, humanAKey := seedAPIKey(t, orgA.ID, nil, "human-a", "user", []string{
		"org:read", "repos:read", "repos:write", "runs:ingest",
		"quarantine:read", "quarantine:propose", "quarantine:approve",
	})
	_, agentAKey := seedAPIKey(t, orgA.ID, nil, "agent-a", "agent", []string{
		"repos:read", "quarantine:read", "quarantine:propose",
	})
	_, humanBKey := seedAPIKey(t, orgB.ID, nil, "human-b", "user", []string{
		"org:read", "repos:read", "repos:write",
		"quarantine:read", "quarantine:propose", "quarantine:approve",
	})

	// Register repo in Org A with burn_in_runs=2 for fast deterministic Burn-In completion.
	repoResp, repoBody := doJSONRequestToServer(t, srv, http.MethodPost, "/api/v1/repos", humanAKey, map[string]any{
		"github_full_name":       "acme/p4-smoke",
		"github_installation_id": int64(44044),
		"policy_config": map[string]any{
			"auto_propose_enabled":          true,
			"auto_propose_min_distinct_prs": 2,
			"auto_propose_window_hours":     72,
			"proposal_ttl_hours":            72,
			"burn_in_runs":                  2,
		},
	})
	if repoResp.StatusCode != http.StatusCreated {
		t.Fatalf("create repo expected 201, got %d: %s", repoResp.StatusCode, repoBody)
	}
	var createdRepo struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(repoBody, &createdRepo); err != nil {
		t.Fatalf("unmarshal created repo: %v", err)
	}
	repoA := createdRepo.ID
	_ = seedRepo(t, orgB.ID, "globex/p4-smoke")

	// Register signed outbound agent webhook for drift events in Org A.
	whCreateResp, whCreateBody := doJSONRequestToServer(t, srv, http.MethodPost, "/api/v1/agent-webhooks", humanAKey, map[string]any{
		"name":              "Coding Agent Drift Responder",
		"repo_id":           repoA,
		"endpoint_url":      receiver.URL + "/hooks/agent",
		"subscribed_events": []string{quarantine.AgentWebhookEventDriftDetected},
		"token_ttl_minutes": 30,
	})
	if whCreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("create agent webhook expected 201, got %d: %s", whCreateResp.StatusCode, whCreateBody)
	}
	var whResp struct {
		Webhook       quarantine.AgentWebhookDTO `json:"webhook"`
		SigningSecret string                     `json:"signing_secret"`
	}
	if err := json.Unmarshal(whCreateBody, &whResp); err != nil {
		t.Fatalf("unmarshal webhook resp: %v", err)
	}

	// Stage 1: Ingest identical Stage 1 failures on 2 unrelated PRs (410, 411).
	specFile := "tests/checkout/payment.spec.ts"
	specTitle := "completes Stripe checkout"
	for _, prNum := range []int32{410, 411} {
		resp, body := doJSONRequestToServer(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanAKey, map[string]any{
			"repo_id":    repoA,
			"branch":     fmt.Sprintf("feat/pr-%d", prNum),
			"commit_sha": fmt.Sprintf("sha-%d", prNum),
			"pr_number":  prNum,
			"observations": []map[string]any{{
				"suite":              "web-e2e",
				"file_path":          specFile,
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         specTitle,
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"duration_ms":        2800,
				"error_type":         "TimeoutError",
				"error_message":      "locator.click: Timeout 30000ms exceeded on Stripe iframe",
				"stack_trace":        "at tests/checkout/payment.spec.ts:44:11",
				"failed_locator":     "getByTestId('stripe-pay-btn')",
			}},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("ingest PR %d expected 201, got %d: %s", prNum, resp.StatusCode, body)
		}
	}

	// Wait deterministically via River job completion events until ProposalEvaluateWorker commits the PENDING QUARANTINE_PROPOSAL.
	var pendingProposal quarantine.ApprovalRequestDTO
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, body := doJSONRequestToServer(t, srv, http.MethodGet, "/api/v1/approvals?decision=PENDING", humanAKey, nil)
		if resp.StatusCode == http.StatusOK {
			var listResp struct {
				Items []quarantine.ApprovalRequestDTO `json:"items"`
			}
			if json.Unmarshal(body, &listResp) == nil && len(listResp.Items) == 1 {
				pendingProposal = listResp.Items[0]
				break
			}
		}
		select {
		case <-completedSub:
		case <-time.After(50 * time.Millisecond):
		}
	}
	if pendingProposal.ID == uuid.Nil {
		t.Fatalf("timed out waiting for built-in ProposalEvaluateWorker to create PENDING QUARANTINE_PROPOSAL")
	}
	if pendingProposal.RequestType != quarantine.ApprovalTypeQuarantineProposal {
		t.Fatalf("expected QUARANTINE_PROPOSAL, got %s", pendingProposal.RequestType)
	}
	if pendingProposal.ProposedByActorType != "agent" {
		t.Fatalf("expected proposed_by_actor_type=agent, got %s", pendingProposal.ProposedByActorType)
	}
	if !strings.Contains(string(pendingProposal.EvidencePayload), `"deterministic_overlap":false`) {
		t.Fatalf("expected deterministic_overlap:false proof in evidence_payload, got %s", string(pendingProposal.EvidencePayload))
	}

	// Stage 2: Negative RBAC (agent cannot self-approve) + Cross-Tenant RLS (Org B sees nothing).
	agentApproveResp, _ := doJSONRequestToServer(
		t, srv, http.MethodPost,
		fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", pendingProposal.QuarantineRecordID, pendingProposal.ID),
		agentAKey,
		map[string]any{"decision": "approve", "surface": "api"},
	)
	if agentApproveResp.StatusCode != http.StatusForbidden {
		t.Fatalf("INVARIANT #15 VIOLATION: agent approval attempt expected 403, got %d", agentApproveResp.StatusCode)
	}

	orgBListResp, orgBListBody := doJSONRequestToServer(t, srv, http.MethodGet, "/api/v1/approvals?decision=all", humanBKey, nil)
	if orgBListResp.StatusCode != http.StatusOK {
		t.Fatalf("Org B list approvals expected 200, got %d", orgBListResp.StatusCode)
	}
	var orgBList struct {
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	if err := json.Unmarshal(orgBListBody, &orgBList); err != nil {
		t.Fatalf("unmarshal Org B approvals: %v", err)
	}
	if len(orgBList.Items) != 0 {
		t.Fatalf("RLS VIOLATION: Org B saw %d Org A approvals", len(orgBList.Items))
	}
	orgBDecideResp, _ := doJSONRequestToServer(
		t, srv, http.MethodPost,
		fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", pendingProposal.QuarantineRecordID, pendingProposal.ID),
		humanBKey,
		map[string]any{"decision": "approve", "surface": "web"},
	)
	if orgBDecideResp.StatusCode != http.StatusNotFound {
		t.Fatalf("RLS VIOLATION: Org B decide on Org A approval expected 404, got %d", orgBDecideResp.StatusCode)
	}

	// Stage 3: Human approves QUARANTINE_PROPOSAL via web surface -> QUARANTINED.
	approveRespHTTP, approveBody := doJSONRequestToServer(
		t, srv, http.MethodPost,
		fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", pendingProposal.QuarantineRecordID, pendingProposal.ID),
		humanAKey,
		map[string]any{
			"decision":         "approve",
			"enforcement_mode": "soft_fail",
			"surface":          "web",
			"notes":            "Verified zero PR diff overlap in Approvals Inbox",
		},
	)
	if approveRespHTTP.StatusCode != http.StatusOK {
		t.Fatalf("human approve expected 200, got %d: %s", approveRespHTTP.StatusCode, approveBody)
	}
	var approveResp quarantine.DecideApprovalResponse
	if err := json.Unmarshal(approveBody, &approveResp); err != nil {
		t.Fatalf("unmarshal approve resp: %v", err)
	}
	if approveResp.Approval.Decision != quarantine.ApprovalDecisionApproved || approveResp.Approval.DecisionSurface != "web" {
		t.Fatalf("unexpected approval result: %+v", approveResp.Approval)
	}
	if approveResp.Detail.Status != quarantine.StateQuarantined {
		t.Fatalf("expected QUARANTINED after human approval, got %s", approveResp.Detail.Status)
	}

	// Stage 4: Ingest a NEW failure signature -> DriftClassifyWorker -> DRIFT_DETECTED ->
	// AgentWebhookDeliverWorker sends signed webhook with short-lived qtk_agt_ token.
	driftIngestResp, driftIngestBody := doJSONRequestToServer(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanAKey, map[string]any{
		"repo_id":    repoA,
		"branch":     "feat/new-drift",
		"commit_sha": "sha-drift-1",
		"pr_number":  412,
		"observations": []map[string]any{{
			"suite":              "web-e2e",
			"file_path":          specFile,
			"describe_hierarchy": []string{"Checkout"},
			"test_title":         specTitle,
			"variant":            "chromium",
			"raw_outcome":        "failed",
			"duration_ms":        1100,
			"error_type":         "TypeError",
			"error_message":      "Cannot read properties of undefined (reading 'clientSecret')",
			"stack_trace":        "at tests/checkout/payment.spec.ts:71:5",
			"failed_locator":     "POST /api/payments/intent",
		}},
	})
	if driftIngestResp.StatusCode != http.StatusCreated {
		t.Fatalf("drift ingest expected 201, got %d: %s", driftIngestResp.StatusCode, driftIngestBody)
	}

	// Wait for signed outbound agent webhook delivery.
	var driftDelivery capturedAgentWebhook
	whDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(whDeadline) {
		mu.Lock()
		if len(received) > 0 {
			driftDelivery = received[0]
		}
		mu.Unlock()
		if driftDelivery.EventHeader != "" {
			break
		}
		select {
		case <-completedSub:
		case <-time.After(50 * time.Millisecond):
		}
	}
	if driftDelivery.EventHeader != quarantine.AgentWebhookEventDriftDetected {
		t.Fatalf("expected signed drift webhook %q, got %q", quarantine.AgentWebhookEventDriftDetected, driftDelivery.EventHeader)
	}
	if err := agentwebhook.VerifySignature(whResp.SigningSecret, driftDelivery.TimestampHeader, driftDelivery.SignatureHeader, driftDelivery.RawBody, time.Now()); err != nil {
		t.Fatalf("verify outbound agent webhook signature failed: %v", err)
	}
	scopedToken := driftDelivery.Payload.AgentAuth.AccessToken
	if !strings.HasPrefix(scopedToken, "qtk_agt_") {
		t.Fatalf("expected qtk_agt_ scoped bearer token in webhook payload, got %q", scopedToken)
	}

	// Stage 5: External agent connects to /mcp with the single-record token and remediates.
	session := connectMCPClient(t, srv.URL, scopedToken)

	bundleURI := fmt.Sprintf("quarantine://records/%s/bundle", pendingProposal.QuarantineRecordID)
	bundleRes, err := session.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: bundleURI})
	if err != nil {
		t.Fatalf("MCP ReadResource bundle failed: %v", err)
	}
	if len(bundleRes.Contents) == 0 || !strings.Contains(bundleRes.Contents[0].Text, "clientSecret") {
		t.Fatalf("expected drift failure details in MCP diagnostic bundle")
	}

	var bundleObj struct {
		DriftIncidents []struct {
			ID string `json:"id"`
		} `json:"drift_incidents"`
	}
	if err := json.Unmarshal([]byte(bundleRes.Contents[0].Text), &bundleObj); err != nil {
		t.Fatalf("unmarshal bundle JSON: %v", err)
	}
	if len(bundleObj.DriftIncidents) == 0 {
		t.Fatalf("expected at least 1 drift incident in diagnostic bundle")
	}
	incidentID := bundleObj.DriftIncidents[0].ID

	// Record diagnosis -> DIAGNOSING.
	diagRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "submit_drift_diagnosis",
		Arguments: map[string]any{
			"quarantine_record_id": pendingProposal.QuarantineRecordID.String(),
			"drift_incident_id":    incidentID,
			"action":               "record_diagnosis",
			"suspected_category":   "product_regression",
			"diagnosis_summary":    "Payment intent response omitted clientSecret when Stripe test key rotated.",
			"recommended_action":   "Guard missing clientSecret and link fix PR",
		},
	})
	if err != nil || diagRes.IsError {
		t.Fatalf("MCP submit_drift_diagnosis failed: err=%v res=%+v", err, diagRes)
	}

	// Link remediation PR -> CANDIDATE_RECOVERY.
	linkRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "link_remediation_pr",
		Arguments: map[string]any{
			"quarantine_record_id": pendingProposal.QuarantineRecordID.String(),
			"fix_pr_url":           "https://github.com/acme/p4-smoke/pull/999",
			"notes":                "Fixes null clientSecret guard and adds Stripe iframe readiness wait",
		},
	})
	if err != nil || linkRes.IsError {
		t.Fatalf("MCP link_remediation_pr failed: err=%v res=%+v", err, linkRes)
	}

	// Request unquarantine -> enqueues BURN_IN (never skips directly to HEALTHY).
	unqRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "request_unquarantine",
		Arguments: map[string]any{
			"quarantine_record_id": pendingProposal.QuarantineRecordID.String(),
			"reason":               "Fix PR merged; verify 2x Burn-In stability before human approval",
		},
	})
	if err != nil || unqRes.IsError {
		t.Fatalf("MCP request_unquarantine failed: err=%v res=%+v", err, unqRes)
	}
	var unqOut struct {
		RerunJob struct {
			ID   string `json:"id"`
			Mode string `json:"mode"`
		} `json:"rerun_job"`
	}
	if len(unqRes.Content) == 0 {
		t.Fatalf("expected non-empty content from MCP request_unquarantine")
	}
	unqText, ok := unqRes.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent from MCP request_unquarantine, got %T", unqRes.Content[0])
	}
	if err := json.Unmarshal([]byte(unqText.Text), &unqOut); err != nil {
		t.Fatalf("unmarshal request_unquarantine output: %v", err)
	}
	if unqOut.RerunJob.Mode != string(quarantine.RerunModeBurnIn) || unqOut.RerunJob.ID == "" {
		t.Fatalf("expected BURN_IN rerun job, got %+v", unqOut.RerunJob)
	}

	// Stage 6: Ingest 2 clean Burn-In passes -> PROPOSED_UNQUARANTINE + PENDING UNQUARANTINE_PROPOSAL.
	for i := 1; i <= 2; i++ {
		burnResp, burnBody := doJSONRequestToServer(t, srv, http.MethodPost, "/api/v1/ingest/runs", humanAKey, map[string]any{
			"repo_id":             repoA,
			"run_type":            "quarantine_rerun",
			"rerun_job_id":        unqOut.RerunJob.ID,
			"rerun_execution_key": fmt.Sprintf("p4-smoke-burnin-%d", i),
			"branch":              "main",
			"commit_sha":          "sha-main-fixed",
			"observations": []map[string]any{{
				"suite":              "web-e2e",
				"file_path":          specFile,
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         specTitle,
				"variant":            "chromium",
				"raw_outcome":        "passed",
				"duration_ms":        900,
			}},
		})
		if burnResp.StatusCode != http.StatusCreated {
			t.Fatalf("burn-in pass %d expected 201, got %d: %s", i, burnResp.StatusCode, burnBody)
		}
	}

	// Fetch PENDING UNQUARANTINE_PROPOSAL from Approvals Inbox API.
	unqListResp, unqListBody := doJSONRequestToServer(
		t, srv, http.MethodGet,
		"/api/v1/approvals?decision=PENDING&request_type=UNQUARANTINE_PROPOSAL",
		humanAKey, nil,
	)
	if unqListResp.StatusCode != http.StatusOK {
		t.Fatalf("list unquarantine approvals expected 200, got %d: %s", unqListResp.StatusCode, unqListBody)
	}
	var unqApprovals struct {
		Items []quarantine.ApprovalRequestDTO `json:"items"`
	}
	if err := json.Unmarshal(unqListBody, &unqApprovals); err != nil {
		t.Fatalf("unmarshal unquarantine approvals: %v", err)
	}
	if len(unqApprovals.Items) != 1 {
		t.Fatalf("expected 1 PENDING UNQUARANTINE_PROPOSAL after Burn-In, got %d", len(unqApprovals.Items))
	}
	unqApproval := unqApprovals.Items[0]

	// Stage 7: Single-record agent token MUST be rejected (403) trying to approve UNQUARANTINE_PROPOSAL.
	scopedApproveResp, _ := doJSONRequestToServer(
		t, srv, http.MethodPost,
		fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", unqApproval.QuarantineRecordID, unqApproval.ID),
		scopedToken,
		map[string]any{"decision": "approve", "surface": "api"},
	)
	if scopedApproveResp.StatusCode != http.StatusForbidden {
		t.Fatalf("INVARIANT #15 VIOLATION: scoped agent token approval expected 403, got %d", scopedApproveResp.StatusCode)
	}

	// Stage 8: Human approves UNQUARANTINE_PROPOSAL -> HEALTHY & single-record agent token auto-revoked.
	finalApproveResp, finalApproveBody := doJSONRequestToServer(
		t, srv, http.MethodPost,
		fmt.Sprintf("/api/v1/quarantines/%s/approvals/%s", unqApproval.QuarantineRecordID, unqApproval.ID),
		humanAKey,
		map[string]any{
			"decision": "approve",
			"surface":  "web",
			"notes":    "2/2 Burn-In passed; returning spec to HEALTHY",
		},
	)
	if finalApproveResp.StatusCode != http.StatusOK {
		t.Fatalf("human unquarantine approve expected 200, got %d: %s", finalApproveResp.StatusCode, finalApproveBody)
	}
	var finalResp quarantine.DecideApprovalResponse
	if err := json.Unmarshal(finalApproveBody, &finalResp); err != nil {
		t.Fatalf("unmarshal final approve resp: %v", err)
	}
	if finalResp.Detail.Status != quarantine.StateHealthy {
		t.Fatalf("expected HEALTHY after unquarantine approval, got %s", finalResp.Detail.Status)
	}

	// Verify single-record agent token was revoked upon terminal HEALTHY transition (401 on REST & /mcp).
	revokedResp, _ := doJSONRequestToServer(
		t, srv, http.MethodGet,
		fmt.Sprintf("/api/v1/quarantines/%s", pendingProposal.QuarantineRecordID),
		scopedToken, nil,
	)
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked single-record token on REST after HEALTHY transition, got %d", revokedResp.StatusCode)
	}
	revokedMCPResp, _ := doJSONRequestToServer(
		t, srv, http.MethodPost,
		"/mcp",
		scopedToken,
		map[string]any{
			"jsonrpc": "2.0",
			"id":      99,
			"method":  "resources/read",
			"params":  map[string]any{"uri": bundleURI},
		},
	)
	if revokedMCPResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked single-record token on /mcp after HEALTHY transition, got %d", revokedMCPResp.StatusCode)
	}
}
