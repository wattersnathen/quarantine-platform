package integration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/seed"
)

func doSeedTestJSONRequest(t *testing.T, srv *httptest.Server, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		bodyReader = strings.NewReader(string(raw))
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
		t.Fatalf("read response body: %v", err)
	}
	return resp, respBytes
}

func newTestSeedCipher(t *testing.T) secrets.Cipher {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	c, err := secrets.NewAESGCMCipherFromString(base64.StdEncoding.EncodeToString(key), "seed-test-v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	return c
}

func TestSlice7D_Seeder_FullProfile_AllNineStates_Artifacts_Rollups_Pagination_AndIdempotency(t *testing.T) {
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	primaryClerkOrg := "org_seed_full_acme_" + suffix
	secondaryClerkOrg := "org_seed_full_globex_" + suffix

	s3Stub := newStubS3Server(t, "quarantine-artifacts", "us-east-1", "seed-access", "seed-secret")
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              s3Stub.server.URL,
		Bucket:                s3Stub.bucket,
		Region:                s3Stub.region,
		AccessKeyID:           s3Stub.accessKeyID,
		SecretAccessKey:       s3Stub.secretAccessKey,
		ForcePathStyle:        true,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new s3 presigner: %v", err)
	}
	srv := newArtifactTestServer(t, presigner)
	cipher := newTestSeedCipher(t)

	opts := seed.Options{
		AppPool:             sharedEnv.appPool,
		Profile:             seed.ProfileFull,
		PrimaryClerkOrgID:   primaryClerkOrg,
		PrimaryOrgSlug:      "seed-acme-" + suffix,
		PrimaryOrgName:      "Acme Engineering (Seed)",
		SecondaryClerkOrgID: secondaryClerkOrg,
		SecondaryOrgSlug:    "seed-globex-" + suffix,
		SecondaryOrgName:    "Globex Corp (Seed)",
		IncludeSecondary:    true,
		ArtifactPresigner:   presigner,
		RequireArtifacts:    true,
		IntegrationCipher:   cipher,
		Now:                 func() time.Time { return time.Now().UTC() },
	}

	res1, err := seed.Run(ctx, opts)
	if err != nil {
		t.Fatalf("seed.Run(full) #1 failed: %v", err)
	}
	if res1.Primary.OrgID == uuid.Nil {
		t.Fatalf("expected non-nil primary org ID")
	}
	if res1.Secondary == nil || res1.Secondary.OrgID == uuid.Nil || res1.Secondary.OrgID == res1.Primary.OrgID {
		t.Fatalf("expected distinct secondary org summary, got %+v", res1.Secondary)
	}
	if res1.Primary.ArtifactsUploaded < 3 {
		t.Fatalf("expected >= 3 uploaded artifacts (screenshot.png, error-context.md, trace.zip), got %d", res1.Primary.ArtifactsUploaded)
	}

	// Provision read/approve user keys for Primary (Acme) and Secondary (Globex) to verify via real HTTP API.
	_, acmeKey := seedAPIKey(t, res1.Primary.OrgID, nil, "verify-acme-user", "user", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:read",
	})
	_, globexKey := seedAPIKey(t, res1.Secondary.OrgID, nil, "verify-globex-user", "user", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:read",
	})

	// 1. Verify all 9 lifecycle states exist in Primary org specs + at least one human-locked spec.
	specsResp, specsBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/specs?limit=200", acmeKey, nil)
	if specsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs failed (%d): %s", specsResp.StatusCode, string(specsBody))
	}
	var specsPayload struct {
		Items []struct {
			ID           uuid.UUID `json:"id"`
			CurrentState string    `json:"current_state"`
			HumanLocked  bool      `json:"human_locked"`
			OwnerTeam    string    `json:"owner_team"`
		} `json:"items"`
	}
	if err := json.Unmarshal(specsBody, &specsPayload); err != nil {
		t.Fatalf("unmarshal specs: %v", err)
	}
	expectedStates := []quarantine.State{
		quarantine.StateHealthy,
		quarantine.StateProposedQuarantine,
		quarantine.StateQuarantined,
		quarantine.StateDriftDetected,
		quarantine.StateDiagnosing,
		quarantine.StateRegressionEscalated,
		quarantine.StateCandidateRecovery,
		quarantine.StateProposedUnquarantine,
		quarantine.StateRetired,
	}
	stateCounts1 := make(map[string]int)
	humanLockedCount := 0
	for _, item := range specsPayload.Items {
		stateCounts1[item.CurrentState]++
		if item.HumanLocked {
			humanLockedCount++
		}
	}
	for _, st := range expectedStates {
		if stateCounts1[string(st)] == 0 {
			t.Fatalf("missing lifecycle state %q in full profile (counts=%v)", st, stateCounts1)
		}
	}
	if humanLockedCount == 0 {
		t.Fatalf("expected at least 1 human-locked spec in full profile")
	}

	// 2. Verify Flake Radar returns ranked pre-quarantine noisy HEALTHY specs.
	radarResp, radarBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/specs/flake-radar?days=30&limit=25", acmeKey, nil)
	if radarResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/specs/flake-radar failed (%d): %s", radarResp.StatusCode, string(radarBody))
	}
	var radarPayload struct {
		Items []struct {
			ID                 uuid.UUID `json:"id"`
			CurrentState       string    `json:"current_state"`
			DistinctFailingPRs int32     `json:"distinct_failing_prs"`
		} `json:"items"`
	}
	if err := json.Unmarshal(radarBody, &radarPayload); err != nil {
		t.Fatalf("unmarshal flake radar: %v", err)
	}
	if len(radarPayload.Items) < 2 {
		t.Fatalf("expected >= 2 noisy HEALTHY specs on Flake Radar, got %d: %s", len(radarPayload.Items), string(radarBody))
	}

	// 3. Verify Approvals Inbox has PENDING QUARANTINE_PROPOSAL (with PR zero-overlap proof)
	//    AND PENDING UNQUARANTINE_PROPOSAL (with Burn-In proof).
	appResp, appBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/approvals?decision=PENDING&limit=50", acmeKey, nil)
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/approvals failed (%d): %s", appResp.StatusCode, string(appBody))
	}
	var approvalsPayload struct {
		Items []struct {
			ID              uuid.UUID      `json:"id"`
			RequestType     string         `json:"request_type"`
			EvidencePayload map[string]any `json:"evidence_payload"`
		} `json:"items"`
	}
	if err := json.Unmarshal(appBody, &approvalsPayload); err != nil {
		t.Fatalf("unmarshal approvals: %v", err)
	}
	var hasQProposalWithProof, hasUnqProposalWithProof bool
	for _, a := range approvalsPayload.Items {
		if a.RequestType == quarantine.ApprovalTypeQuarantineProposal {
			if detOverlap, ok := a.EvidencePayload["deterministic_overlap"].(bool); ok && !detOverlap {
				if prs, ok := a.EvidencePayload["evaluated_prs"].([]any); ok && len(prs) >= 2 {
					hasQProposalWithProof = true
				}
			}
		}
		if a.RequestType == quarantine.ApprovalTypeUnquarantineProposal {
			if passed, ok := a.EvidencePayload["passed_iterations"].(float64); ok && passed >= 3 {
				hasUnqProposalWithProof = true
			}
		}
	}
	if !hasQProposalWithProof {
		t.Fatalf("expected PENDING QUARANTINE_PROPOSAL with zero-overlap PR proof, got: %s", string(appBody))
	}
	if !hasUnqProposalWithProof {
		t.Fatalf("expected PENDING UNQUARANTINE_PROPOSAL with >=3 Burn-In passes proof, got: %s", string(appBody))
	}

	// 4. Verify active quarantines include a reversible policy_engine auto-quarantine (1-Click Undo)
	//    and an in-flight BURN_IN rerun on CANDIDATE_RECOVERY.
	qResp, qBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/quarantines?active_only=true", acmeKey, nil)
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/quarantines failed (%d): %s", qResp.StatusCode, string(qBody))
	}
	var qPayload struct {
		Items []struct {
			ID             uuid.UUID `json:"id"`
			Status         string    `json:"status"`
			AutonomyOrigin string    `json:"autonomy_origin"`
		} `json:"items"`
	}
	if err := json.Unmarshal(qBody, &qPayload); err != nil {
		t.Fatalf("unmarshal quarantines: %v", err)
	}
	var (
		acmeAnyRecordID     uuid.UUID
		candidateRecoveryID uuid.UUID
		hasPolicyEngineAuto bool
	)
	for _, q := range qPayload.Items {
		if acmeAnyRecordID == uuid.Nil {
			acmeAnyRecordID = q.ID
		}
		if q.AutonomyOrigin == quarantine.AutonomyOriginPolicyEngine && q.Status == string(quarantine.StateQuarantined) {
			hasPolicyEngineAuto = true
		}
		if q.Status == string(quarantine.StateCandidateRecovery) {
			candidateRecoveryID = q.ID
		}
	}
	if !hasPolicyEngineAuto {
		t.Fatalf("expected active policy_engine auto-quarantine for 1-Click Undo banner, got: %s", string(qBody))
	}
	if candidateRecoveryID == uuid.Nil {
		t.Fatalf("expected active CANDIDATE_RECOVERY quarantine record")
	}

	rrResp, rrBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/quarantines/"+candidateRecoveryID.String()+"/reruns", acmeKey, nil)
	if rrResp.StatusCode != http.StatusOK {
		t.Fatalf("GET reruns failed (%d): %s", rrResp.StatusCode, string(rrBody))
	}
	var rrPayload struct {
		Items []struct {
			Mode             string `json:"mode"`
			Status           string `json:"status"`
			PassedIterations int32  `json:"passed_iterations"`
			TargetIterations int32  `json:"target_iterations"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rrBody, &rrPayload); err != nil {
		t.Fatalf("unmarshal reruns: %v", err)
	}
	if len(rrPayload.Items) == 0 || rrPayload.Items[0].Mode != string(quarantine.RerunModeBurnIn) || rrPayload.Items[0].PassedIterations < 2 {
		t.Fatalf("expected in-flight BURN_IN rerun with >=2 passes on CANDIDATE_RECOVERY, got: %s", string(rrBody))
	}

	// 5. Verify Drift Workbench has open incidents with inline MinIO/S3 artifacts (screenshot, error-context.md, trace.zip).
	driftResp, driftBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/drift-incidents?active_only=true&limit=25", acmeKey, nil)
	if driftResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/drift-incidents failed (%d): %s", driftResp.StatusCode, string(driftBody))
	}
	var driftList struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(driftBody, &driftList); err != nil {
		t.Fatalf("unmarshal drift list: %v", err)
	}
	if len(driftList.Items) == 0 {
		t.Fatalf("expected open drift incidents in full profile")
	}

	var markdownArtifactID, pngArtifactID, zipArtifactID uuid.UUID
	for _, inc := range driftList.Items {
		dResp, dBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/drift-incidents/"+inc.ID.String(), acmeKey, nil)
		if dResp.StatusCode != http.StatusOK {
			t.Fatalf("GET drift detail failed (%d): %s", dResp.StatusCode, string(dBody))
		}
		var detail struct {
			ObservedResult struct {
				ArtifactURLs []struct {
					ArtifactID  string `json:"artifact_id"`
					ContentType string `json:"content_type"`
					Filename    string `json:"filename"`
				} `json:"artifact_urls"`
			} `json:"observed_result"`
		}
		if err := json.Unmarshal(dBody, &detail); err != nil {
			t.Fatalf("unmarshal drift detail: %v", err)
		}
		for _, a := range detail.ObservedResult.ArtifactURLs {
			id, err := uuid.Parse(a.ArtifactID)
			if err != nil {
				continue
			}
			switch a.ContentType {
			case "text/markdown":
				markdownArtifactID = id
			case "image/png":
				pngArtifactID = id
			case "application/zip":
				zipArtifactID = id
			}
		}
	}
	if markdownArtifactID == uuid.Nil || pngArtifactID == uuid.Nil || zipArtifactID == uuid.Nil {
		t.Fatalf("expected attached text/markdown, image/png, and application/zip artifacts on drift incidents (md=%s png=%s zip=%s)", markdownArtifactID, pngArtifactID, zipArtifactID)
	}

	// Verify inline text preview (error-context.md) works end-to-end against stub S3.
	mdResp, mdBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+markdownArtifactID.String()+"/content", acmeKey, nil)
	if mdResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/artifacts/{md}/content failed (%d): %s", mdResp.StatusCode, string(mdBody))
	}
	if !strings.Contains(string(mdBody), "Page snapshot") {
		t.Fatalf("expected Playwright error-context.md snapshot content, got: %s", string(mdBody))
	}
	// Verify download URL works for PNG and trace.zip.
	for _, artID := range []uuid.UUID{pngArtifactID, zipArtifactID} {
		dlResp, dlBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+artID.String()+"/download-url", acmeKey, nil)
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("GET download-url for %s failed (%d): %s", artID, dlResp.StatusCode, string(dlBody))
		}
	}

	// 6. Verify 30-day CI Analytics, Shadow ROI, AI/MCP FinOps Telemetry, 30+ paginated Waste Alerts, & Layer 3 feedback.
	ovResp, ovBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/overview?days=30", acmeKey, nil)
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/overview failed (%d): %s", ovResp.StatusCode, string(ovBody))
	}
	var overview struct {
		Summary struct {
			CIRunsTotal         int64 `json:"ci_runs_total"`
			CIRunsUnblocked     int64 `json:"ci_runs_unblocked"`
			MaskedKnownFailures int64 `json:"masked_known_failures"`
		} `json:"summary"`
		DailySeries []map[string]any `json:"daily_series"`
	}
	if err := json.Unmarshal(ovBody, &overview); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(overview.DailySeries) < 28 || overview.Summary.CIRunsUnblocked == 0 || overview.Summary.MaskedKnownFailures == 0 {
		t.Fatalf("expected 30-day CI analytics rollups with unblocked runs & masked failures, got days=%d summary=%+v", len(overview.DailySeries), overview.Summary)
	}

	shResp, shBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/shadow-roi?days=30", acmeKey, nil)
	if shResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/shadow-roi failed (%d): %s", shResp.StatusCode, string(shBody))
	}
	var shadowROI struct {
		Summary struct {
			ShadowRunsTotal        int64 `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock int64 `json:"shadow_runs_would_unblock"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(shBody, &shadowROI); err != nil {
		t.Fatalf("unmarshal shadow roi: %v", err)
	}
	if shadowROI.Summary.ShadowRunsTotal == 0 || shadowROI.Summary.ShadowRunsWouldUnblock == 0 {
		t.Fatalf("expected non-zero shadow ROI metrics in full profile, got %+v", shadowROI.Summary)
	}

	aiResp, aiBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/ai-telemetry?days=30", acmeKey, nil)
	if aiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/ai-telemetry failed (%d): %s", aiResp.StatusCode, string(aiBody))
	}
	var aiTelemetry struct {
		DailySeries    []map[string]any `json:"daily_series"`
		LLMOperations  []map[string]any `json:"llm_by_operation"`
		MCPTargets     []map[string]any `json:"mcp_by_target"`
		HumanAgreement []struct {
			TotalFeedback  int64 `json:"total_feedback"`
			AgreedCount    int64 `json:"agreed_count"`
			DisagreedCount int64 `json:"disagreed_count"`
		} `json:"human_agreement_summary"`
	}
	if err := json.Unmarshal(aiBody, &aiTelemetry); err != nil {
		t.Fatalf("unmarshal ai telemetry: %v", err)
	}
	if len(aiTelemetry.DailySeries) < 28 || len(aiTelemetry.LLMOperations) == 0 || len(aiTelemetry.MCPTargets) == 0 || len(aiTelemetry.HumanAgreement) == 0 {
		t.Fatalf("expected 30-day AI/MCP FinOps rollups + operations + MCP targets + Layer 3 human_agreement, got days=%d ops=%d mcp=%d fb=%d",
			len(aiTelemetry.DailySeries), len(aiTelemetry.LLMOperations), len(aiTelemetry.MCPTargets), len(aiTelemetry.HumanAgreement))
	}

	// Verify 30+ paginated waste alerts (page 1 = 25 with has_more=true, page 2 >= 7).
	wa1Resp, wa1Body := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?status=all&limit=25&offset=0", acmeKey, nil)
	if wa1Resp.StatusCode != http.StatusOK {
		t.Fatalf("GET waste alerts page 1 failed (%d): %s", wa1Resp.StatusCode, string(wa1Body))
	}
	var wa1 struct {
		Items      []map[string]any `json:"items"`
		HasMore    bool             `json:"has_more"`
		NextOffset *int32           `json:"next_offset"`
	}
	if err := json.Unmarshal(wa1Body, &wa1); err != nil {
		t.Fatalf("unmarshal waste page 1: %v", err)
	}
	if len(wa1.Items) != 25 || !wa1.HasMore || wa1.NextOffset == nil || *wa1.NextOffset != 25 {
		t.Fatalf("expected 25 waste alerts on page 1 with has_more=true next_offset=25, got count=%d has_more=%v next=%v", len(wa1.Items), wa1.HasMore, wa1.NextOffset)
	}
	wa2Resp, wa2Body := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?status=all&limit=25&offset=25", acmeKey, nil)
	if wa2Resp.StatusCode != http.StatusOK {
		t.Fatalf("GET waste alerts page 2 failed (%d): %s", wa2Resp.StatusCode, string(wa2Body))
	}
	var wa2 struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(wa2Body, &wa2); err != nil {
		t.Fatalf("unmarshal waste page 2: %v", err)
	}
	totalAlerts1 := len(wa1.Items) + len(wa2.Items)
	if totalAlerts1 < 30 {
		t.Fatalf("expected >= 30 total paginated waste alerts, got %d", totalAlerts1)
	}

	// 7. Negative Cross-Tenant RLS Isolation (Primary Acme vs Secondary Globex).
	globexSpecsResp, globexSpecsBody := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/specs?limit=200", globexKey, nil)
	if globexSpecsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET Globex specs failed (%d): %s", globexSpecsResp.StatusCode, string(globexSpecsBody))
	}
	if strings.Contains(string(globexSpecsBody), "acme/") {
		t.Fatalf("RLS violation: Globex specs leaked Acme repository data: %s", string(globexSpecsBody))
	}
	crossArtResp, _ := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+markdownArtifactID.String()+"/content", globexKey, nil)
	if crossArtResp.StatusCode != http.StatusNotFound {
		t.Fatalf("RLS violation: expected 404 when Globex fetches Acme artifact, got %d", crossArtResp.StatusCode)
	}
	crossQResp, _ := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/quarantines/"+acmeAnyRecordID.String(), globexKey, nil)
	if crossQResp.StatusCode != http.StatusNotFound {
		t.Fatalf("RLS violation: expected 404 when Globex fetches Acme quarantine record, got %d", crossQResp.StatusCode)
	}

	// 8. Idempotency: re-running seed.Run(full) MUST succeed without duplicating rows or inflating counts.
	res2, err := seed.Run(ctx, opts)
	if err != nil {
		t.Fatalf("seed.Run(full) #2 (idempotency check) failed: %v", err)
	}
	if res2.Primary.OrgID != res1.Primary.OrgID {
		t.Fatalf("idempotency violation: org ID changed (%s -> %s)", res1.Primary.OrgID, res2.Primary.OrgID)
	}

	specsResp2, specsBody2 := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/specs?limit=200", acmeKey, nil)
	if specsResp2.StatusCode != http.StatusOK {
		t.Fatalf("GET specs after re-seed failed: %d", specsResp2.StatusCode)
	}
	var specsPayload2 struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}
	_ = json.Unmarshal(specsBody2, &specsPayload2)
	if len(specsPayload2.Items) != len(specsPayload.Items) {
		t.Fatalf("idempotency violation: spec count changed from %d to %d", len(specsPayload.Items), len(specsPayload2.Items))
	}

	waAll2Resp, waAll2Body := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?status=all&limit=100&offset=0", acmeKey, nil)
	if waAll2Resp.StatusCode != http.StatusOK {
		t.Fatalf("GET waste alerts after re-seed failed: %d", waAll2Resp.StatusCode)
	}
	var waAll2 struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(waAll2Body, &waAll2)
	if len(waAll2.Items) != totalAlerts1 {
		t.Fatalf("idempotency violation: waste alert count changed from %d to %d", totalAlerts1, len(waAll2.Items))
	}

	ovResp2, ovBody2 := doSeedTestJSONRequest(t, srv, http.MethodGet, "/api/v1/analytics/overview?days=30", acmeKey, nil)
	if ovResp2.StatusCode != http.StatusOK {
		t.Fatalf("GET overview after re-seed failed: %d", ovResp2.StatusCode)
	}
	var overview2 struct {
		Summary struct {
			CIRunsTotal int64 `json:"ci_runs_total"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(ovBody2, &overview2); err != nil {
		t.Fatalf("unmarshal overview after re-seed: %v", err)
	}
	if overview2.Summary.CIRunsTotal != overview.Summary.CIRunsTotal {
		t.Fatalf("idempotency violation: ci_runs_total inflated from %d to %d", overview.Summary.CIRunsTotal, overview2.Summary.CIRunsTotal)
	}

	// 8b. Re-seeding with a different requested slug/name MUST report the persisted DB org slug & name.
	renamedOpts := opts
	renamedOpts.PrimaryOrgSlug = "ignored-different-slug-" + suffix
	renamedOpts.PrimaryOrgName = "Ignored Different Display Name"
	resRenamed, err := seed.Run(ctx, renamedOpts)
	if err != nil {
		t.Fatalf("seed.Run(full) with alternate name/slug failed: %v", err)
	}
	if resRenamed.Primary.Name != res1.Primary.Name || resRenamed.Primary.Slug != res1.Primary.Slug {
		t.Fatalf("expected persisted org metadata (name=%q slug=%q), got (name=%q slug=%q)",
			res1.Primary.Name, res1.Primary.Slug, resRenamed.Primary.Name, resRenamed.Primary.Slug)
	}

	// 9. Re-seeding after interactive 1-Click Undo (policy_engine auto-quarantine reverted)
	//    MUST succeed cleanly without pgx.ErrNoRows or nil-UUID FK errors, and must NOT overwrite user change.
	var autoRecID uuid.UUID
	for _, q := range qPayload.Items {
		if q.AutonomyOrigin == quarantine.AutonomyOriginPolicyEngine && q.Status == string(quarantine.StateQuarantined) {
			autoRecID = q.ID
			break
		}
	}
	revResp, revBody := doSeedTestJSONRequest(t, srv, http.MethodPost, "/api/v1/quarantines/"+autoRecID.String()+"/revert", acmeKey, map[string]any{
		"reason":  "Interactive 1-Click Undo regression test",
		"surface": "web",
	})
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("revert policy_engine record failed (%d): %s", revResp.StatusCode, string(revBody))
	}
	if _, err := seed.Run(ctx, opts); err != nil {
		t.Fatalf("seed.Run(full) #3 after interactive 1-Click Undo failed: %v", err)
	}

	// 10. Required-artifacts check on pre-existing scenario seeded without artifacts:
	//     seeding once with UnconfiguredPresigner, then rerunning with RequireArtifacts=true MUST fail.
	noArtClerkOrg := "org_seed_noart_" + suffix
	if _, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileFull,
		PrimaryClerkOrgID: noArtClerkOrg,
		PrimaryOrgSlug:    "noart-" + suffix,
		IncludeSecondary:  false,
	}); err != nil {
		t.Fatalf("seed without artifacts failed: %v", err)
	}
	if _, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileFull,
		PrimaryClerkOrgID: noArtClerkOrg,
		PrimaryOrgSlug:    "noart-" + suffix,
		IncludeSecondary:  false,
		ArtifactPresigner: presigner,
		RequireArtifacts:  true,
	}); err == nil {
		t.Fatalf("expected seed.Run with RequireArtifacts=true to fail when existing drift/diagnosing scenario lacks attached artifacts")
	}

	// 11. Partial multi-step scenario resumption & pre-marker RETIRED compatibility:
	//     (a) Create product-gallery.spec.ts with an existing 3-iteration BURN_IN job and 1 committed
	//         pass under the seeder's execution key (simulating crash mid-Burn-In with no completion marker).
	//     (b) Create legacy v1-checkout-redirect.spec.ts already in RETIRED state with no completion marker.
	//     Re-running seed.Run(full) MUST resume the existing Burn-In job without duplicating iter-1,
	//     finish with exactly 3 distinct executions -> PROPOSED_UNQUARANTINE, and preserve RETIRED cleanly.
	resumeOrg := "org_seed_resume_" + suffix
	resumeRes1, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileOnboardingEmpty,
		PrimaryClerkOrgID: resumeOrg,
		PrimaryOrgSlug:    "resume-" + suffix,
		IncludeSecondary:  false,
	})
	if err != nil {
		t.Fatalf("seed onboarding-empty for resume test: %v", err)
	}
	resumeRepoID := seedRepo(t, resumeRes1.Primary.OrgID, "acme/web-storefront")
	if _, err := sharedEnv.adminPool.Exec(ctx, `UPDATE repositories SET policy_config = '{"burn_in_runs":3}'::jsonb WHERE id = $1`, resumeRepoID); err != nil {
		t.Fatalf("set resume repo burn_in_runs=3: %v", err)
	}
	_, resumeUserKey := seedAPIKey(t, resumeRes1.Primary.OrgID, nil, "resume-user", "user", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
		"repos:read",
	})
	// (a) Quarantine product-gallery.spec.ts, start a 3-iteration BURN_IN job, and commit iter-1.
	crResp, crBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", resumeUserKey, map[string]any{
		"repo_id": resumeRepoID,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/catalog/product-gallery.spec.ts",
			"test_title": "opens zoom lightbox on product gallery image click",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Interrupted seed run mid-Burn-In",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "locator.click: Timeout 10000ms on [data-testid='addr-option-0']",
		},
	})
	if crResp.StatusCode != http.StatusCreated {
		t.Fatalf("setup partial quarantine failed (%d): %s", crResp.StatusCode, string(crBody))
	}
	var partialQ struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(crBody, &partialQ); err != nil {
		t.Fatalf("unmarshal partial quarantine: %v", err)
	}
	rrCreateResp, rrCreateBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines/"+partialQ.ID.String()+"/reruns", resumeUserKey, map[string]any{
		"mode":              "BURN_IN",
		"ref":               "main",
		"target_iterations": 3,
		"trigger_reason":    "fix_pr_merged",
	})
	if rrCreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("create partial burn-in rerun failed (%d): %s", rrCreateResp.StatusCode, string(rrCreateBody))
	}
	var origRerun struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(rrCreateBody, &origRerun); err != nil {
		t.Fatalf("unmarshal partial rerun: %v", err)
	}
	iter1Resp, iter1Body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", resumeUserKey, map[string]any{
		"repo_id":             resumeRepoID,
		"run_type":            "burn_in",
		"branch":              "main",
		"commit_sha":          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"rerun_job_id":        origRerun.ID,
		"rerun_execution_key": "seed-burnin-tests/catalog/product-gallery.spec.ts-iter-1",
		"observations": []map[string]any{
			{
				"suite":       "web-e2e",
				"file_path":   "tests/catalog/product-gallery.spec.ts",
				"test_title":  "opens zoom lightbox on product gallery image click",
				"variant":     "chromium",
				"raw_outcome": "passed",
				"duration_ms": 750,
			},
		},
	})
	if iter1Resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest partial burn-in iter-1 failed (%d): %s", iter1Resp.StatusCode, string(iter1Body))
	}

	// (b) Pre-marker RETIRED spec (no seed.scenario.completed event).
	retCreateResp, retCreateBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", resumeUserKey, map[string]any{
		"repo_id": resumeRepoID,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/legacy/v1-checkout-redirect.spec.ts",
			"test_title": "redirects legacy v1 checkout URL to v2",
			"variant":    "chromium",
		},
		"enforcement_mode": "skip",
		"reason_summary":   "Pre-marker retired spec setup",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "404 Not Found on /v1/checkout",
		},
	})
	if retCreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("setup pre-marker retired quarantine failed (%d): %s", retCreateResp.StatusCode, string(retCreateBody))
	}
	var retQ struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(retCreateBody, &retQ); err != nil {
		t.Fatalf("unmarshal pre-marker retired quarantine: %v", err)
	}
	retPatchResp, retPatchBody := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+retQ.ID.String(), resumeUserKey, map[string]any{
		"target_state":   "RETIRED",
		"reason_summary": "Retired before completion marker existed",
	})
	if retPatchResp.StatusCode != http.StatusOK {
		t.Fatalf("retire pre-marker spec failed (%d): %s", retPatchResp.StatusCode, string(retPatchBody))
	}

	// Now run seed.Run(full) to resume mid-Burn-In AND recognize the pre-marker RETIRED spec.
	if _, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileFull,
		PrimaryClerkOrgID: resumeOrg,
		PrimaryOrgSlug:    "resume-" + suffix,
		IncludeSecondary:  false,
	}); err != nil {
		t.Fatalf("resuming partial full seed failed: %v", err)
	}

	// Verify the original Burn-In job was resumed (not duplicated) with exactly 3 distinct executions.
	resumedRerunsResp, resumedRerunsBody := doJSONRequest(t, http.MethodGet, "/api/v1/quarantines/"+partialQ.ID.String()+"/reruns", resumeUserKey, nil)
	if resumedRerunsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET resumed reruns failed (%d): %s", resumedRerunsResp.StatusCode, string(resumedRerunsBody))
	}
	var resumedReruns struct {
		Items []struct {
			ID               uuid.UUID `json:"id"`
			Mode             string    `json:"mode"`
			Status           string    `json:"status"`
			PassedIterations int32     `json:"passed_iterations"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resumedRerunsBody, &resumedReruns); err != nil {
		t.Fatalf("unmarshal resumed reruns: %v", err)
	}
	if len(resumedReruns.Items) != 1 || resumedReruns.Items[0].ID != origRerun.ID || resumedReruns.Items[0].PassedIterations != 3 || resumedReruns.Items[0].Status != string(quarantine.RerunStatusPassed) {
		t.Fatalf("expected original BURN_IN job %s to reach PASSED with 3 iterations without creating a duplicate job, got: %s", origRerun.ID, string(resumedRerunsBody))
	}
	var distinctExecCount int
	if err := sharedEnv.adminPool.QueryRow(ctx,
		`SELECT COUNT(DISTINCT rerun_execution_key) FROM test_runs WHERE org_id = $1 AND rerun_job_id = $2`,
		resumeRes1.Primary.OrgID, origRerun.ID,
	).Scan(&distinctExecCount); err != nil {
		t.Fatalf("count distinct rerun executions: %v", err)
	}
	if distinctExecCount != 3 {
		t.Fatalf("expected exactly 3 distinct executions on original BURN_IN job %s, got %d", origRerun.ID, distinctExecCount)
	}

	resumedSpecsResp, resumedSpecsBody := doJSONRequest(t, http.MethodGet, "/api/v1/specs?limit=200", resumeUserKey, nil)
	if resumedSpecsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET resumed specs failed: %d", resumedSpecsResp.StatusCode)
	}
	var resumedSpecs struct {
		Items []struct {
			FilePath     string `json:"file_path"`
			CurrentState string `json:"current_state"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resumedSpecsBody, &resumedSpecs); err != nil {
		t.Fatalf("unmarshal resumed specs: %v", err)
	}
	foundResumed, foundRetired := false, false
	for _, sp := range resumedSpecs.Items {
		if sp.FilePath == "tests/catalog/product-gallery.spec.ts" {
			foundResumed = true
			if sp.CurrentState != string(quarantine.StateProposedUnquarantine) {
				t.Fatalf("expected interrupted product-gallery.spec.ts to resume to PROPOSED_UNQUARANTINE, got %q", sp.CurrentState)
			}
		}
		if sp.FilePath == "tests/legacy/v1-checkout-redirect.spec.ts" {
			foundRetired = true
			if sp.CurrentState != string(quarantine.StateRetired) {
				t.Fatalf("expected pre-marker v1-checkout-redirect.spec.ts to remain RETIRED, got %q", sp.CurrentState)
			}
		}
	}
	if !foundResumed || !foundRetired {
		t.Fatalf("expected both resumed (%v) and pre-marker retired (%v) specs to be present", foundResumed, foundRetired)
	}
}

func TestSlice7D_Seeder_Profiles_OnboardingEmpty_ShadowTrial_HighDebt(t *testing.T) {
	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	// 1. onboarding-empty: clean org with 0 repos/specs/alerts.
	emptyRes, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileOnboardingEmpty,
		PrimaryClerkOrgID: "org_seed_empty_" + suffix,
		PrimaryOrgSlug:    "seed-empty-" + suffix,
		PrimaryOrgName:    "Empty Onboarding Org",
	})
	if err != nil {
		t.Fatalf("seed.Run(onboarding-empty) failed: %v", err)
	}
	_, emptyKey := seedAPIKey(t, emptyRes.Primary.OrgID, nil, "verify-empty", "user", []string{
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})
	reposResp, reposBody := doJSONRequest(t, http.MethodGet, "/api/v1/repos", emptyKey, nil)
	if reposResp.StatusCode != http.StatusOK {
		t.Fatalf("GET empty repos failed (%d): %s", reposResp.StatusCode, string(reposBody))
	}
	var emptyRepos struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(reposBody, &emptyRepos)
	if len(emptyRepos.Items) != 0 {
		t.Fatalf("expected 0 repos in onboarding-empty profile, got %d", len(emptyRepos.Items))
	}

	// 2. shadow-trial: shadow_mode=true repo + counterfactual shadow ROI rollups.
	shadowRes, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileShadowTrial,
		PrimaryClerkOrgID: "org_seed_shadow_" + suffix,
		PrimaryOrgSlug:    "seed-shadow-" + suffix,
		PrimaryOrgName:    "Shadow Trial Org",
	})
	if err != nil {
		t.Fatalf("seed.Run(shadow-trial) failed: %v", err)
	}
	_, shadowKey := seedAPIKey(t, shadowRes.Primary.OrgID, nil, "verify-shadow", "user", []string{
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})
	shResp, shBody := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/shadow-roi?days=30", shadowKey, nil)
	if shResp.StatusCode != http.StatusOK {
		t.Fatalf("GET shadow-roi failed (%d): %s", shResp.StatusCode, string(shBody))
	}
	var shPayload struct {
		Summary struct {
			ShadowRunsTotal        int64 `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock int64 `json:"shadow_runs_would_unblock"`
		} `json:"summary"`
		RepoRollups []struct {
			ShadowModeActive bool `json:"shadow_mode_active"`
		} `json:"repo_rollups"`
	}
	if err := json.Unmarshal(shBody, &shPayload); err != nil {
		t.Fatalf("unmarshal shadow payload: %v", err)
	}
	if shPayload.Summary.ShadowRunsTotal == 0 || shPayload.Summary.ShadowRunsWouldUnblock == 0 {
		t.Fatalf("expected counterfactual shadow runs in shadow-trial profile, got %+v", shPayload.Summary)
	}
	hasShadowRepo := false
	for _, r := range shPayload.RepoRollups {
		if r.ShadowModeActive {
			hasShadowRepo = true
		}
	}
	if !hasShadowRepo {
		t.Fatalf("expected at least one repo with shadow_mode_active=true in shadow-trial profile")
	}

	// 3. high-debt: near-ceiling quarantine budget, multiple SLA breaches, and critical waste alerts.
	debtRes, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileHighDebt,
		PrimaryClerkOrgID: "org_seed_debt_" + suffix,
		PrimaryOrgSlug:    "seed-debt-" + suffix,
		PrimaryOrgName:    "High Debt Org",
	})
	if err != nil {
		t.Fatalf("seed.Run(high-debt) failed: %v", err)
	}
	_, debtKey := seedAPIKey(t, debtRes.Primary.OrgID, nil, "verify-debt", "user", []string{
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})
	ovResp, ovBody := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?days=30", debtKey, nil)
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET high-debt overview failed (%d): %s", ovResp.StatusCode, string(ovBody))
	}
	var debtOv struct {
		Summary struct {
			ActiveQuarantined int64 `json:"active_quarantines"`
			SLABreachedCount  int64 `json:"sla_breached_active"`
		} `json:"summary"`
		Repos []struct {
			BudgetLimit  int `json:"max_quarantined_specs"`
			BudgetActive int `json:"active_quarantines"`
		} `json:"repo_budgets"`
	}
	if err := json.Unmarshal(ovBody, &debtOv); err != nil {
		t.Fatalf("unmarshal high-debt overview: %v", err)
	}
	if debtOv.Summary.SLABreachedCount < 2 {
		t.Fatalf("expected >= 2 SLA-breached quarantines in high-debt profile, got %d", debtOv.Summary.SLABreachedCount)
	}
	highUtil := false
	for _, r := range debtOv.Repos {
		if r.BudgetLimit > 0 && float64(r.BudgetActive)/float64(r.BudgetLimit) >= 0.70 {
			highUtil = true
		}
	}
	if !highUtil {
		t.Fatalf("expected >= 70%% budget utilization on at least one repo in high-debt profile, got %+v", debtOv.Repos)
	}

	waResp, waBody := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/ai-waste-alerts?status=OPEN&limit=50", debtKey, nil)
	if waResp.StatusCode != http.StatusOK {
		t.Fatalf("GET high-debt alerts failed (%d): %s", waResp.StatusCode, string(waBody))
	}
	if !strings.Contains(string(waBody), `"severity":"critical"`) {
		t.Fatalf("expected critical waste alerts in high-debt profile, got: %s", string(waBody))
	}
}

func TestSlice7D_Seeder_SecurityGuards_SuperuserRefusal_AndResetSafety(t *testing.T) {
	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	// 1. Invariant #2 guard: seeder MUST refuse to run on superuser/BYPASSRLS pool.
	_, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.adminPool,
		Profile:           seed.ProfileOnboardingEmpty,
		PrimaryClerkOrgID: "org_seed_super_" + suffix,
	})
	if err == nil {
		t.Fatalf("expected seed.Run to refuse superuser adminPool (Invariant #2)")
	}

	// 2. Invalid profile MUST fail closed.
	_, err = seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.Profile("nonexistent-profile"),
		PrimaryClerkOrgID: "org_seed_badprof_" + suffix,
	})
	if err == nil {
		t.Fatalf("expected seed.Run to reject invalid profile")
	}

	// 3. Reset DSN guard MUST reject non-loopback hosts and empty DSNs.
	for _, badDSN := range []string{
		"",
		"postgres://postgres:pw@prod-db.internal:5432/quarantine",
		"postgres://postgres:pw@10.0.1.50:5432/quarantine",
		"postgres://postgres:pw@rds.amazonaws.com:5432/quarantine?sslmode=require",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine?host=prod-db.internal",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine?host=127.0.0.1,prod-db.internal",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine?hostaddr=10.0.1.50",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine?service=prod&servicefile=/tmp/pg_service.conf",
	} {
		if err := seed.ValidateLocalDevResetDSN(badDSN); err == nil {
			t.Fatalf("expected ValidateLocalDevResetDSN to reject %q", badDSN)
		}
	}

	// Reset with invalid MigrationDSN MUST fail before provisioning any organization row.
	rejectedOrgExtID := "org_seed_rejected_reset_" + suffix
	_, err = seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		MigrationDSN:      "postgres://postgres:pw@127.0.0.1:5432/quarantine?host=prod-db.internal",
		Reset:             true,
		Profile:           seed.ProfileOnboardingEmpty,
		PrimaryClerkOrgID: rejectedOrgExtID,
	})
	if err == nil {
		t.Fatalf("expected seed.Run to reject parser-differential reset DSN")
	}
	var orphanCount int
	if err := sharedEnv.adminPool.QueryRow(ctx, `SELECT COUNT(*) FROM organizations WHERE external_auth_org_id = $1`, rejectedOrgExtID).Scan(&orphanCount); err != nil {
		t.Fatalf("query orphan org check: %v", err)
	}
	if orphanCount != 0 {
		t.Fatalf("expected 0 orphaned organizations after rejected reset DSN, got %d", orphanCount)
	}
	for _, okDSN := range []string{
		"postgres://postgres:pw@127.0.0.1:5434/quarantine_platform?sslmode=disable",
		"postgres://postgres:pw@localhost:5432/quarantine_platform?sslmode=disable",
		"postgres://postgres:pw@[::1]:5432/quarantine_platform?sslmode=disable",
	} {
		if err := seed.ValidateLocalDevResetDSN(okDSN); err != nil {
			t.Fatalf("expected ValidateLocalDevResetDSN to allow loopback %q, got %v", okDSN, err)
		}
	}

	// 4. Scoped reset test: seed Target Org (full) and Bystander Org (shadow-trial),
	//    then reset Target Org to onboarding-empty and verify Target is wiped while Bystander is untouched!
	targetClerkOrg := "org_seed_reset_target_" + suffix
	bystanderClerkOrg := "org_seed_reset_bystander_" + suffix

	targetFull, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileFull,
		PrimaryClerkOrgID: targetClerkOrg,
		PrimaryOrgSlug:    "reset-target-" + suffix,
		IncludeSecondary:  false,
	})
	if err != nil {
		t.Fatalf("initial seed of target org failed: %v", err)
	}
	bystanderRes, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		Profile:           seed.ProfileShadowTrial,
		PrimaryClerkOrgID: bystanderClerkOrg,
		PrimaryOrgSlug:    "reset-bystander-" + suffix,
		IncludeSecondary:  false,
	})
	if err != nil {
		t.Fatalf("initial seed of bystander org failed: %v", err)
	}

	_, bystanderKey := seedAPIKey(t, bystanderRes.Primary.OrgID, nil, "verify-reset-bystander", "user", []string{
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})

	// Capture bystander Shadow ROI BEFORE resetting target org.
	bShadowBeforeResp, bShadowBeforeBody := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/shadow-roi?days=30", bystanderKey, nil)
	if bShadowBeforeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET bystander shadow-roi before reset failed (%d): %s", bShadowBeforeResp.StatusCode, string(bShadowBeforeBody))
	}
	var bShadowBefore struct {
		Summary struct {
			ShadowRunsTotal        int64 `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock int64 `json:"shadow_runs_would_unblock"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(bShadowBeforeBody, &bShadowBefore); err != nil {
		t.Fatalf("unmarshal bystander shadow-roi before reset: %v", err)
	}
	if bShadowBefore.Summary.ShadowRunsTotal == 0 {
		t.Fatalf("expected non-zero bystander shadow_runs_total before reset")
	}

	// Reset target org to onboarding-empty.
	_, err = seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		MigrationDSN:      sharedEnv.adminDSN,
		Reset:             true,
		Profile:           seed.ProfileOnboardingEmpty,
		PrimaryClerkOrgID: targetClerkOrg,
		PrimaryOrgSlug:    "reset-target-" + suffix,
		IncludeSecondary:  false,
	})
	if err != nil {
		t.Fatalf("scoped reset to onboarding-empty failed: %v", err)
	}

	// Mint target verification key AFTER reset (since scoped reset wipes target org api_keys).
	_, targetKey := seedAPIKey(t, targetFull.Primary.OrgID, nil, "verify-reset-target", "user", []string{
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})

	// Target org MUST now have 0 repos and 0 waste alerts.
	tReposResp, tReposBody := doJSONRequest(t, http.MethodGet, "/api/v1/repos", targetKey, nil)
	if tReposResp.StatusCode != http.StatusOK {
		t.Fatalf("GET reset target repos failed: %d", tReposResp.StatusCode)
	}
	var tRepos struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(tReposBody, &tRepos)
	if len(tRepos.Items) != 0 {
		t.Fatalf("expected 0 repos in reset target org, got %d", len(tRepos.Items))
	}

	// Bystander org MUST still have its repos AND Shadow ROI analytics rollups completely untouched.
	bReposResp, bReposBody := doJSONRequest(t, http.MethodGet, "/api/v1/repos", bystanderKey, nil)
	if bReposResp.StatusCode != http.StatusOK {
		t.Fatalf("GET bystander repos failed: %d", bReposResp.StatusCode)
	}
	var bRepos struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(bReposBody, &bRepos); err != nil {
		t.Fatalf("unmarshal bystander repos: %v", err)
	}
	if len(bRepos.Items) == 0 {
		t.Fatalf("reset leaked across tenants: bystander org repos were wiped!")
	}
	bShadowAfterResp, bShadowAfterBody := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/shadow-roi?days=30", bystanderKey, nil)
	if bShadowAfterResp.StatusCode != http.StatusOK {
		t.Fatalf("GET bystander shadow-roi after reset failed (%d): %s", bShadowAfterResp.StatusCode, string(bShadowAfterBody))
	}
	var bShadowAfter struct {
		Summary struct {
			ShadowRunsTotal        int64 `json:"shadow_runs_total"`
			ShadowRunsWouldUnblock int64 `json:"shadow_runs_would_unblock"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(bShadowAfterBody, &bShadowAfter); err != nil {
		t.Fatalf("unmarshal bystander shadow-roi after reset: %v", err)
	}
	if bShadowAfter.Summary != bShadowBefore.Summary {
		t.Fatalf("reset altered bystander Shadow ROI: before=%+v after=%+v", bShadowBefore.Summary, bShadowAfter.Summary)
	}

	// Re-seeding target org with Reset=true and ProfileFull must also succeed cleanly.
	reSeeded, err := seed.Run(ctx, seed.Options{
		AppPool:           sharedEnv.appPool,
		MigrationDSN:      sharedEnv.adminDSN,
		Reset:             true,
		Profile:           seed.ProfileFull,
		PrimaryClerkOrgID: targetClerkOrg,
		PrimaryOrgSlug:    "reset-target-" + suffix,
		IncludeSecondary:  false,
	})
	if err != nil {
		t.Fatalf("reset + re-seed full failed: %v", err)
	}
	if reSeeded.Primary.SpecCount == 0 {
		t.Fatalf("expected non-zero specs after reset + re-seed full, got %+v", reSeeded.Primary)
	}
	_ = fmt.Sprintf("verified reset target org %s", reSeeded.Primary.OrgID)
}
