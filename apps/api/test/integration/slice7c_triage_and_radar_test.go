package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func TestSlice7C_FlakeRadar_RankingAndCrossTenantRLSIsolation(t *testing.T) {
	orgA := seedOrg(t, "radar-a")
	orgB := seedOrg(t, "radar-b")

	repoA := seedRepo(t, orgA.ID, "acme/radar-web")
	repoB := seedRepo(t, orgB.ID, "globex/radar-web")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "radar-a-user", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:read",
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "radar-b-user", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		"repos:read",
	})

	// Helper to ingest a CI run.
	ingest := func(token string, repoID uuid.UUID, pr int32, obs []map[string]any) {
		t.Helper()
		resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", token, map[string]any{
			"repo_id":      repoID,
			"run_type":     "ci",
			"branch":       "feat/test",
			"commit_sha":   "1111111111111111111111111111111111111111",
			"pr_number":    pr,
			"observations": obs,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("ingest failed (%d): %s", resp.StatusCode, string(body))
		}
	}

	// Org A:
	// 1. noisy-checkout: fails on PR #101 & #102, passes with retry_count=2 on PR #103, passes cleanly on PR #104.
	// 2. clean-login: passes cleanly on every PR.
	// 3. quarantined-spec: fails on PR #101 & #102, then gets quarantined (must be excluded from Flake Radar).
	ingest(keyA, repoA, 101, []map[string]any{
		{
			"suite":         "web-e2e",
			"file_path":     "tests/checkout.spec.ts",
			"test_title":    "completes payment",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "locator.click: Timeout 30000ms exceeded",
			"duration_ms":   30100,
			"retry_count":   1,
		},
		{
			"suite":       "web-e2e",
			"file_path":   "tests/login.spec.ts",
			"test_title":  "logs in cleanly",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 420,
		},
		{
			"suite":         "web-e2e",
			"file_path":     "tests/already-q.spec.ts",
			"test_title":    "already quarantined flake",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "AssertionError",
			"error_message": "expected true to be false",
			"duration_ms":   1500,
		},
	})
	ingest(keyA, repoA, 102, []map[string]any{
		{
			"suite":         "web-e2e",
			"file_path":     "tests/checkout.spec.ts",
			"test_title":    "completes payment",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "locator.click: Timeout 30000ms exceeded",
			"duration_ms":   30200,
			"retry_count":   1,
		},
		{
			"suite":       "web-e2e",
			"file_path":   "tests/login.spec.ts",
			"test_title":  "logs in cleanly",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 410,
		},
		{
			"suite":         "web-e2e",
			"file_path":     "tests/already-q.spec.ts",
			"test_title":    "already quarantined flake",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "AssertionError",
			"error_message": "expected true to be false",
			"duration_ms":   1550,
		},
	})
	ingest(keyA, repoA, 103, []map[string]any{
		{
			"suite":       "web-e2e",
			"file_path":   "tests/checkout.spec.ts",
			"test_title":  "completes payment",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 2200,
			"retry_count": 2,
		},
	})
	ingest(keyA, repoA, 104, []map[string]any{
		{
			"suite":       "web-e2e",
			"file_path":   "tests/checkout.spec.ts",
			"test_title":  "completes payment",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 800,
		},
	})

	// Quarantine already-q.spec.ts so it leaves HEALTHY state.
	qResp, qBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/already-q.spec.ts",
			"test_title": "already quarantined flake",
			"variant":    "chromium",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Already tracked in quarantine queue",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "expected true to be false",
		},
	})
	if qResp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine failed (%d): %s", qResp.StatusCode, string(qBody))
	}

	// Wildcard quarantine parity: create a wildcard ('*') quarantine for wildcard-q.spec.ts,
	// then ingest a failing chromium run -> concrete chromium test_spec stays HEALTHY while
	// being masked (QUARANTINED_KNOWN) and MUST NOT leak onto pre-quarantine Flake Radar.
	wqResp, wqBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/wildcard-q.spec.ts",
			"test_title": "wildcard quarantined flake",
			"variant":    "*",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Quarantined across all browser variants",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "wildcard flake timeout",
		},
	})
	if wqResp.StatusCode != http.StatusCreated {
		t.Fatalf("create wildcard quarantine failed (%d): %s", wqResp.StatusCode, string(wqBody))
	}
	ingest(keyA, repoA, 105, []map[string]any{
		{
			"suite":         "web-e2e",
			"file_path":     "tests/wildcard-q.spec.ts",
			"test_title":    "wildcard quarantined flake",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "TimeoutError",
			"error_message": "wildcard flake timeout",
			"duration_ms":   5000,
		},
	})

	// Interrupted outcome + 64-bit retry_count sum (> math.MaxInt32) must appear on Radar without overflow.
	ingest(keyA, repoA, 106, []map[string]any{
		{
			"suite":         "web-e2e",
			"file_path":     "tests/interrupted.spec.ts",
			"test_title":    "aborted worker run",
			"variant":       "chromium",
			"raw_outcome":   "interrupted",
			"error_type":    "InterruptedError",
			"error_message": "worker killed",
			"duration_ms":   1200,
			"retry_count":   2000000000,
		},
	})
	ingest(keyA, repoA, 107, []map[string]any{
		{
			"suite":       "web-e2e",
			"file_path":   "tests/interrupted.spec.ts",
			"test_title":  "aborted worker run",
			"variant":     "chromium",
			"raw_outcome": "passed",
			"duration_ms": 500,
			"retry_count": 1000000000,
		},
	})

	// Org B ingests a noisy spec that must NEVER appear in Org A's Flake Radar.
	ingest(keyB, repoB, 201, []map[string]any{
		{
			"suite":         "globex-e2e",
			"file_path":     "tests/secret-globex.spec.ts",
			"test_title":    "globex billing secret",
			"variant":       "chromium",
			"raw_outcome":   "failed",
			"error_type":    "SecretError",
			"error_message": "globex confidential error",
			"duration_ms":   500,
		},
	})

	// Query Flake Radar as Org A.
	resp, body := doJSONRequest(t, http.MethodGet, "/api/v1/specs/flake-radar?days=14&limit=25", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from flake-radar, got %d: %s", resp.StatusCode, string(body))
	}

	var radar struct {
		WindowDays int `json:"window_days"`
		Items      []struct {
			ID                 uuid.UUID `json:"id"`
			CanonicalName      string    `json:"canonical_name"`
			CurrentState       string    `json:"current_state"`
			TotalRuns          int32     `json:"total_runs"`
			FailedRuns         int32     `json:"failed_runs"`
			FlakyPasses        int32     `json:"flaky_passes"`
			TotalRetries       int64     `json:"total_retries"`
			DistinctFailingPRs int32     `json:"distinct_failing_prs"`
			FailRatePct        float64   `json:"fail_rate_pct"`
			FlakeRatePct       float64   `json:"flake_rate_pct"`
			LatestErrorType    string    `json:"latest_error_type"`
			LatestErrorMessage string    `json:"latest_error_message"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &radar); err != nil {
		t.Fatalf("unmarshal radar: %v", err)
	}
	if radar.WindowDays != 14 {
		t.Fatalf("expected window_days=14, got %d", radar.WindowDays)
	}
	if len(radar.Items) != 2 {
		t.Fatalf("expected 2 noisy HEALTHY specs (checkout + interrupted, excluding clean, quarantined, wildcard, and Org B), got %d: %s", len(radar.Items), string(body))
	}
	item := radar.Items[0]
	if item.CanonicalName != "completes payment" || item.CurrentState != "HEALTHY" {
		t.Fatalf("unexpected top radar item: %+v", item)
	}
	if item.TotalRuns != 4 || item.FailedRuns != 2 || item.FlakyPasses != 1 || item.TotalRetries != 4 || item.DistinctFailingPRs != 3 {
		t.Fatalf("unexpected radar counters: %+v", item)
	}
	if item.FailRatePct != 50 || item.FlakeRatePct != 75 {
		t.Fatalf("expected fail_rate_pct=50 and flake_rate_pct=75, got fail=%.1f flake=%.1f", item.FailRatePct, item.FlakeRatePct)
	}
	if item.LatestErrorType != "TimeoutError" {
		t.Fatalf("expected latest_error_type=TimeoutError, got %q", item.LatestErrorType)
	}

	interruptedItem := radar.Items[1]
	if interruptedItem.CanonicalName != "aborted worker run" || interruptedItem.FailedRuns != 1 || interruptedItem.FlakyPasses != 1 || interruptedItem.TotalRetries != 3000000000 || interruptedItem.DistinctFailingPRs != 2 {
		t.Fatalf("unexpected interrupted/bigint radar item: %+v", interruptedItem)
	}

	// Negative cross-tenant RLS test: Org B filtering by Org A's repo_id must see zero rows.
	crossResp, crossBody := doJSONRequest(t, http.MethodGet, "/api/v1/specs/flake-radar?repo_id="+repoA.String(), keyB, nil)
	if crossResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 empty for cross-tenant repo filter, got %d: %s", crossResp.StatusCode, string(crossBody))
	}
	var crossRadar struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(crossBody, &crossRadar); err != nil {
		t.Fatalf("unmarshal cross radar: %v", err)
	}
	if len(crossRadar.Items) != 0 {
		t.Fatalf("RLS violation: Org B saw %d Org A radar items", len(crossRadar.Items))
	}

	// Invalid days validation.
	badResp, _ := doJSONRequest(t, http.MethodGet, "/api/v1/specs/flake-radar?days=999", keyA, nil)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for days=999, got %d", badResp.StatusCode)
	}
}

func TestSlice7C_ArtifactContentPreview_AllowlistTruncationAndCrossTenantIsolation(t *testing.T) {
	orgA := seedOrg(t, "art-preview-a")
	orgB := seedOrg(t, "art-preview-b")
	repoA := seedRepo(t, orgA.ID, "acme/art-preview")
	_ = seedRepo(t, orgB.ID, "globex/art-preview")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "preview-a", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "preview-b", "user", []string{
		quarantine.ScopeQuarantineRead,
	})

	s3Stub := newStubS3Server(t, "quarantine-artifacts", "us-east-1", "test-access", "test-secret")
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

	uploadArtifact := func(name, filename, contentType string, payload []byte) uuid.UUID {
		t.Helper()
		reqBody, _ := json.Marshal(map[string]any{
			"repo_id":      repoA,
			"name":         name,
			"filename":     filename,
			"content_type": contentType,
			"size_bytes":   len(payload),
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/artifacts/presign", bytes.NewReader(reqBody))
		req.Header.Set("Authorization", "Bearer "+keyA)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("presign upload: %v", err)
		}
		defer resp.Body.Close()
		var presigned quarantine.PresignArtifactUploadResponse
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("presign status %d", resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&presigned); err != nil {
			t.Fatalf("decode presign: %v", err)
		}

		putReq, _ := http.NewRequest(http.MethodPut, presigned.Upload.URL, bytes.NewReader(payload))
		for k, v := range presigned.Upload.Headers {
			putReq.Header.Set(k, v)
		}
		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			t.Fatalf("put s3 object: %v", err)
		}
		putResp.Body.Close()
		if putResp.StatusCode != http.StatusOK {
			t.Fatalf("s3 put returned %d", putResp.StatusCode)
		}
		return presigned.ArtifactID
	}

	mdContent := "# Page snapshot\n\n```yaml\n- main:\n  - button \"Pay now\" [disabled]\n```\n"
	mdID := uploadArtifact("error-context", "error-context.md", "text/markdown", []byte(mdContent))
	largePayload := []byte(strings.Repeat("A", 140*1024))
	largeID := uploadArtifact("large-log", "console.txt", "text/plain", largePayload)
	// Invalid UTF-8 payload at exact 128 KiB boundary whose U+FFFD expansion would exceed 128 KiB.
	invalidUTF8Payload := bytes.Repeat([]byte{0xff, 'A'}, 64*1024)
	invalidUTF8ID := uploadArtifact("invalid-utf8", "invalid-utf8.txt", "text/plain", invalidUTF8Payload)
	pngID := uploadArtifact("screenshot", "failure.png", "image/png", []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a})

	// 1. Markdown preview succeeds in Org A.
	getContent := func(targetSrv *httptest.Server, token string, id uuid.UUID) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, targetSrv.URL+"/api/v1/artifacts/"+id.String()+"/content", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := targetSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("get artifact content: %v", err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	resp, body := getContent(srv, keyA, mdID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for error-context.md preview, got %d: %s", resp.StatusCode, string(body))
	}
	if varyVals := strings.Join(resp.Header.Values("Vary"), ", "); !strings.Contains(varyVals, "Authorization") {
		t.Fatalf("expected Vary header to include Authorization, got %q", varyVals)
	}
	var mdResp struct {
		ArtifactID  uuid.UUID `json:"artifact_id"`
		Filename    string    `json:"filename"`
		ContentType string    `json:"content_type"`
		Content     string    `json:"content"`
		Truncated   bool      `json:"truncated"`
	}
	if err := json.Unmarshal(body, &mdResp); err != nil {
		t.Fatalf("decode md content: %v", err)
	}
	if mdResp.Content != mdContent || mdResp.Truncated || mdResp.Filename != "error-context.md" {
		t.Fatalf("unexpected md preview response: %+v", mdResp)
	}

	// 2. Large text preview truncates cleanly at 128 KiB.
	largeResp, largeBody := getContent(srv, keyA, largeID)
	if largeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for large text preview, got %d: %s", largeResp.StatusCode, string(largeBody))
	}
	var largeOut struct {
		Content   string `json:"content"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(largeBody, &largeOut); err != nil {
		t.Fatalf("decode large content: %v", err)
	}
	if !largeOut.Truncated || len(largeOut.Content) != 128*1024 {
		t.Fatalf("expected truncated=true and len=131072, got truncated=%v len=%d", largeOut.Truncated, len(largeOut.Content))
	}

	// 2b. Invalid UTF-8 expansion must stay <= 128 KiB, valid UTF-8, and set truncated=true.
	invResp, invBody := getContent(srv, keyA, invalidUTF8ID)
	if invResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for invalid-utf8 preview, got %d: %s", invResp.StatusCode, string(invBody))
	}
	var invOut struct {
		Content   string `json:"content"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(invBody, &invOut); err != nil {
		t.Fatalf("decode invalid-utf8 content: %v", err)
	}
	if !invOut.Truncated || len(invOut.Content) > 128*1024 || !utf8.ValidString(invOut.Content) {
		t.Fatalf("expected truncated=true, valid UTF-8, len<=131072; got truncated=%v len=%d valid=%v",
			invOut.Truncated, len(invOut.Content), utf8.ValidString(invOut.Content))
	}

	// 3. Binary image MIME type is rejected with 415 Unsupported Media Type.
	pngResp, _ := getContent(srv, keyA, pngID)
	if pngResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for image/png text preview, got %d", pngResp.StatusCode)
	}

	// 4. Negative cross-tenant RLS test: Org B receives 404 for Org A's artifact.
	crossResp, _ := getContent(srv, keyB, mdID)
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("RLS violation: expected 404 for Org B reading Org A artifact content, got %d", crossResp.StatusCode)
	}

	// 5. Fail closed (503) when storage is unconfigured.
	unconfResp, _ := getContent(sharedEnv.server, keyA, mdID)
	if unconfResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when artifact storage unconfigured, got %d", unconfResp.StatusCode)
	}
}

func TestSlice7C_IngestRun_ReturnsPendingApprovalsCount(t *testing.T) {
	orgA := seedOrg(t, "ingest-pend-a")
	orgB := seedOrg(t, "ingest-pend-b")
	repoA := seedRepo(t, orgA.ID, "acme/pending-check")
	repoB := seedRepo(t, orgB.ID, "globex/pending-check")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "pend-a", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineRead,
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "pend-b", "user", []string{
		quarantine.ScopeQuarantinePropose,
	})

	ingestAndCount := func() int {
		t.Helper()
		resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
			"repo_id":    repoA,
			"run_type":   "ci",
			"branch":     "main",
			"commit_sha": "2222222222222222222222222222222222222222",
			"observations": []map[string]any{
				{
					"suite":       "web-e2e",
					"file_path":   "tests/smoke.spec.ts",
					"test_title":  "loads home",
					"variant":     "chromium",
					"raw_outcome": "passed",
					"duration_ms": 150,
				},
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("ingest failed (%d): %s", resp.StatusCode, string(body))
		}
		var out struct {
			PendingApprovalsCount int `json:"pending_approvals_count"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode ingest response: %v", err)
		}
		return out.PendingApprovalsCount
	}

	if got := ingestAndCount(); got != 0 {
		t.Fatalf("expected pending_approvals_count=0 initially, got %d", got)
	}

	// Create 1 pending proposal in Org A and 1 in Org B.
	propA, propABody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"action":  "propose",
		"repo_id": repoA,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/flaky.spec.ts",
			"test_title": "flaky submit",
			"variant":    "chromium",
		},
		"reason_summary": "Flaky submit proposal",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "timed out",
		},
	})
	if propA.StatusCode != http.StatusCreated {
		t.Fatalf("propose A failed (%d): %s", propA.StatusCode, string(propABody))
	}

	propB, propBBody := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", keyB, map[string]any{
		"action":  "propose",
		"repo_id": repoB,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/globex.spec.ts",
			"test_title": "globex flaky",
			"variant":    "chromium",
		},
		"reason_summary": "Globex proposal",
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "timed out",
		},
	})
	if propB.StatusCode != http.StatusCreated {
		t.Fatalf("propose B failed (%d): %s", propB.StatusCode, string(propBBody))
	}

	// Org A must see exactly 1 pending approval (strictly scoped to Org A + repoA).
	if got := ingestAndCount(); got != 1 {
		t.Fatalf("expected pending_approvals_count=1 for Org A repoA, got %d", got)
	}
}

// Keep unused context import check clean.
var _ = context.Background
