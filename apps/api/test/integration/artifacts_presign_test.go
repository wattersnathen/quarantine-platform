package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

type stubS3Object struct {
	Body        []byte
	ContentType string
}

type stubS3Server struct {
	server          *httptest.Server
	bucket          string
	region          string
	accessKeyID     string
	secretAccessKey string

	mu      sync.Mutex
	objects map[string]stubS3Object
}

func newStubS3Server(t *testing.T, bucket, region, accessKeyID, secretAccessKey string) *stubS3Server {
	t.Helper()
	s := &stubS3Server{
		bucket:          bucket,
		region:          region,
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		objects:         make(map[string]stubS3Object),
	}

	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fullURL := "http://" + r.Host + r.URL.RequestURI()
		verifyHeaders := r.Header.Clone()
		if verifyHeaders.Get("Content-Length") == "" && r.ContentLength >= 0 {
			verifyHeaders.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
		}
		if err := artifacts.VerifyPresignedURL(r.Method, fullURL, verifyHeaders, s.region, s.accessKeyID, s.secretAccessKey, time.Now().UTC()); err != nil {
			http.Error(w, "sigv4 verification failed: "+err.Error(), http.StatusForbidden)
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.SplitN(trimmed, "/", 2)
		if len(parts) != 2 || parts[0] != s.bucket || parts[1] == "" {
			http.Error(w, "invalid bucket/key path", http.StatusNotFound)
			return
		}
		key := parts[1]

		switch r.Method {
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read error", http.StatusInternalServerError)
				return
			}
			s.mu.Lock()
			s.objects[key] = stubS3Object{
				Body:        body,
				ContentType: r.Header.Get("Content-Type"),
			}
			s.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			s.mu.Lock()
			obj, ok := s.objects[key]
			s.mu.Unlock()
			if !ok {
				http.Error(w, "NoSuchKey", http.StatusNotFound)
				return
			}
			ct := obj.ContentType
			if overrideCT := r.URL.Query().Get("response-content-type"); overrideCT != "" {
				ct = overrideCT
			}
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			if disp := r.URL.Query().Get("response-content-disposition"); disp != "" {
				w.Header().Set("Content-Disposition", disp)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(obj.Body)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func newArtifactTestServer(t *testing.T, presigner artifacts.Presigner) *httptest.Server {
	t.Helper()
	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		ArtifactPresigner: presigner,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv
}

func TestArtifactsPresignFailClosedWhenUnconfigured(t *testing.T) {
	org := seedOrg(t, "art-unconf")
	repoID := seedRepo(t, org.ID, "acme/art-unconf")
	_, apiKey := seedAPIKey(t, org.ID, nil, "ci-key", "ci", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
	})

	// sharedEnv.server has no ArtifactPresigner configured -> must fail closed with 503.
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/artifacts/presign", apiKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   1024,
	})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when artifact storage is unconfigured, got %d: %s", resp.StatusCode, string(body))
	}
	var errResp struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &errResp); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if errResp.Code != "artifact_storage_unconfigured" {
		t.Fatalf("expected code artifact_storage_unconfigured, got %q", errResp.Code)
	}

	// Verify no orphaned DB row was inserted when storage is unconfigured.
	var count int
	if err := sharedEnv.adminPool.QueryRow(context.Background(), `SELECT COUNT(*) FROM artifacts WHERE org_id = $1`, org.ID).Scan(&count); err != nil {
		t.Fatalf("count artifacts: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 artifacts rows when unconfigured, got %d", count)
	}

	// Download URL endpoint must also fail closed with 503 when unconfigured.
	dlResp, dlBody := doJSONRequest(t, http.MethodGet, "/api/v1/artifacts/"+uuid.NewString()+"/download-url", apiKey, nil)
	if dlResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on download-url when unconfigured, got %d: %s", dlResp.StatusCode, string(dlBody))
	}
}

func TestArtifactsPresignUploadAttachAndDownloadLifecycle(t *testing.T) {
	stubS3 := newStubS3Server(t, "quarantine-test-bucket", "us-east-1", "AKIAQUARANTINETEST", "secret-key-for-sigv4-integration-test")
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              stubS3.server.URL,
		Bucket:                stubS3.bucket,
		Region:                stubS3.region,
		AccessKeyID:           stubS3.accessKeyID,
		SecretAccessKey:       stubS3.secretAccessKey,
		ForcePathStyle:        true,
		AllowInsecureLoopback: true,
		PutTTL:                10 * time.Minute,
		GetTTL:                5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}
	srv := newArtifactTestServer(t, presigner)

	org := seedOrg(t, "art-life")
	repoID := seedRepo(t, org.ID, "acme/checkout-web")
	_, ciKey := seedAPIKey(t, org.ID, nil, "pw-reporter", "ci", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
	})

	tracePayload := []byte("PK\x03\x04fake-playwright-trace-zip-content")
	traceSum := sha256.Sum256(tracePayload)
	traceHex := hex.EncodeToString(traceSum[:])

	// 1. Presign upload for trace.zip.
	presignResp, presignBody := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ciKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   len(tracePayload),
		"sha256_hex":   traceHex,
	})
	if presignResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on presign, got %d: %s", presignResp.StatusCode, string(presignBody))
	}

	var presigned struct {
		ArtifactID  uuid.UUID `json:"artifact_id"`
		RepoID      uuid.UUID `json:"repo_id"`
		ObjectKey   string    `json:"object_key"`
		Name        string    `json:"name"`
		Filename    string    `json:"filename"`
		ContentType string    `json:"content_type"`
		SizeBytes   int64     `json:"size_bytes"`
		Upload      struct {
			Method    string            `json:"method"`
			URL       string            `json:"url"`
			Headers   map[string]string `json:"headers"`
			ExpiresAt time.Time         `json:"expires_at"`
		} `json:"upload"`
	}
	if err := json.Unmarshal(presignBody, &presigned); err != nil {
		t.Fatalf("decode presign response: %v", err)
	}

	expectedPrefix := "orgs/" + org.ID.String() + "/repos/" + repoID.String() + "/runs/"
	if !strings.HasPrefix(presigned.ObjectKey, expectedPrefix) {
		t.Fatalf("object_key %q does not start with tenant/repo prefix %q", presigned.ObjectKey, expectedPrefix)
	}
	if presigned.Upload.Method != http.MethodPut {
		t.Fatalf("expected PUT method, got %q", presigned.Upload.Method)
	}
	if presigned.Upload.Headers["Content-Type"] != "application/zip" {
		t.Fatalf("expected signed Content-Type application/zip, got %q", presigned.Upload.Headers["Content-Type"])
	}

	// 2. Upload directly to stub S3 using the presigned PUT URL + signed headers.
	putReq, err := http.NewRequest(http.MethodPut, presigned.Upload.URL, bytes.NewReader(tracePayload))
	if err != nil {
		t.Fatalf("new PUT request: %v", err)
	}
	for k, v := range presigned.Upload.Headers {
		putReq.Header.Set(k, v)
	}
	putReq.ContentLength = int64(len(tracePayload))
	putResp, err := stubS3.server.Client().Do(putReq)
	if err != nil {
		t.Fatalf("PUT to stub S3 failed: %v", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from stub S3 PUT, got %d: %s", putResp.StatusCode, string(putBody))
	}

	// 3. Ingest a failed Playwright observation referencing artifact_id.
	ingestResp, ingestBody := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/ingest/runs", ciKey, map[string]any{
		"repo_id":    repoID,
		"run_type":   "ci",
		"branch":     "feat/checkout",
		"commit_sha": "abc1234",
		"observations": []report.TestObservation{
			{
				Suite:             "web-e2e",
				FilePath:          "tests/checkout.spec.ts",
				DescribeHierarchy: []string{"Checkout"},
				TestTitle:         "completes payment",
				Variant:           "chromium",
				RawOutcome:        report.OutcomeFailed,
				DurationMs:        4200,
				ErrorType:         "TimeoutError",
				ErrorMessage:      "Timeout 30000ms exceeded waiting for locator('[data-testid=\"pay-btn\"]')",
				FailedLocator:     `locator('[data-testid="pay-btn"]')`,
				Artifacts: []report.AttachmentRef{
					{
						ArtifactID:  presigned.ArtifactID.String(),
						Name:        "trace",
						ContentType: "application/zip",
					},
				},
				DiagnosticContext: map[string]any{
					"tags": []string{"@checkout"},
				},
			},
		},
	})
	if ingestResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on ingest, got %d: %s", ingestResp.StatusCode, string(ingestBody))
	}

	var ingested struct {
		RunID   uuid.UUID `json:"run_id"`
		Results []struct {
			TestSpecID uuid.UUID `json:"test_spec_id"`
		} `json:"results"`
	}
	if err := json.Unmarshal(ingestBody, &ingested); err != nil {
		t.Fatalf("decode ingest response: %v", err)
	}
	if len(ingested.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(ingested.Results))
	}

	// 4. Verify artifact row is now ATTACHED to the ingested run & result.
	var dbStatus string
	var dbRunID, dbResultID *uuid.UUID
	if err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`SELECT status, test_run_id, test_run_result_id FROM artifacts WHERE id = $1`,
		presigned.ArtifactID,
	).Scan(&dbStatus, &dbRunID, &dbResultID); err != nil {
		t.Fatalf("query artifact status: %v", err)
	}
	if dbStatus != "ATTACHED" || dbRunID == nil || *dbRunID != ingested.RunID || dbResultID == nil {
		t.Fatalf("expected ATTACHED artifact bound to run %s, got status=%q run=%v result=%v", ingested.RunID, dbStatus, dbRunID, dbResultID)
	}

	// 5. Verify GET /api/v1/specs/{id} projects server-verified artifact metadata on recent_results.
	specResp, specBody := doServerJSONRequest(t, srv, http.MethodGet, "/api/v1/specs/"+ingested.Results[0].TestSpecID.String(), ciKey, nil)
	if specResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on spec detail, got %d: %s", specResp.StatusCode, string(specBody))
	}
	var specDetail struct {
		RecentResults []struct {
			ArtifactURLs      []report.AttachmentRef `json:"artifact_urls"`
			DiagnosticContext map[string]any         `json:"diagnostic_context"`
		} `json:"recent_results"`
	}
	if err := json.Unmarshal(specBody, &specDetail); err != nil {
		t.Fatalf("decode spec detail: %v", err)
	}
	if len(specDetail.RecentResults) != 1 || len(specDetail.RecentResults[0].ArtifactURLs) != 1 {
		t.Fatalf("expected 1 recent result with 1 artifact, got %+v", specDetail.RecentResults)
	}
	att := specDetail.RecentResults[0].ArtifactURLs[0]
	if att.ArtifactID != presigned.ArtifactID.String() || att.Filename != "trace.zip" || att.SizeBytes != int64(len(tracePayload)) {
		t.Fatalf("unexpected attached artifact metadata: %+v", att)
	}

	// 6. Mint short-lived presigned GET download URL and fetch the exact bytes from stub S3.
	dlResp, dlBody := doServerJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+presigned.ArtifactID.String()+"/download-url", ciKey, nil)
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on download-url, got %d: %s", dlResp.StatusCode, string(dlBody))
	}
	var dlDirective struct {
		ArtifactID uuid.UUID `json:"artifact_id"`
		Filename   string    `json:"filename"`
		Download   struct {
			Method    string    `json:"method"`
			URL       string    `json:"url"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"download"`
	}
	if err := json.Unmarshal(dlBody, &dlDirective); err != nil {
		t.Fatalf("decode download-url: %v", err)
	}
	parsedDL, err := url.Parse(dlDirective.Download.URL)
	if err != nil {
		t.Fatalf("parse download URL: %v", err)
	}
	if !strings.Contains(parsedDL.Query().Get("response-content-disposition"), "attachment;") {
		t.Fatalf("expected attachment content-disposition for zip trace, got %q", parsedDL.Query().Get("response-content-disposition"))
	}

	getResp, err := stubS3.server.Client().Get(dlDirective.Download.URL)
	if err != nil {
		t.Fatalf("GET presigned artifact failed: %v", err)
	}
	downloaded, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 downloading artifact from stub S3, got %d: %s", getResp.StatusCode, string(downloaded))
	}
	if !bytes.Equal(downloaded, tracePayload) {
		t.Fatalf("downloaded bytes mismatch: got %q, want %q", downloaded, tracePayload)
	}
}

func TestArtifactsCrossTenantRLSIsolationAndScopeEnforcement(t *testing.T) {
	stubS3 := newStubS3Server(t, "quarantine-rls-bucket", "us-east-1", "AKIARLS", "secret-rls-key")
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              stubS3.server.URL,
		Bucket:                stubS3.bucket,
		Region:                stubS3.region,
		AccessKeyID:           stubS3.accessKeyID,
		SecretAccessKey:       stubS3.secretAccessKey,
		ForcePathStyle:        true,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}
	srv := newArtifactTestServer(t, presigner)

	orgA := seedOrg(t, "art-rls-a")
	orgB := seedOrg(t, "art-rls-b")
	repoA1 := seedRepo(t, orgA.ID, "orga/repo1")
	repoA2 := seedRepo(t, orgA.ID, "orga/repo2")
	repoB1 := seedRepo(t, orgB.ID, "orgb/repo1")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "a-all", "ci", []string{quarantine.ScopeRunsIngest, quarantine.ScopeQuarantineRead})
	_, keyARepo2 := seedAPIKey(t, orgA.ID, &repoA2, "a-repo2", "ci", []string{quarantine.ScopeRunsIngest, quarantine.ScopeQuarantineRead})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "b-all", "ci", []string{quarantine.ScopeRunsIngest, quarantine.ScopeQuarantineRead})

	// Org A presigns an artifact in Repo A1.
	resp, body := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", keyA, map[string]any{
		"repo_id":      repoA1,
		"name":         "screenshot",
		"filename":     "test-failed-1.png",
		"content_type": "image/png",
		"size_bytes":   2048,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Org A presign failed: %d %s", resp.StatusCode, string(body))
	}
	var artA struct {
		ArtifactID uuid.UUID `json:"artifact_id"`
	}
	if err := json.Unmarshal(body, &artA); err != nil {
		t.Fatalf("decode artA: %v", err)
	}

	// 1. Org B cannot presign against Org A's repo (404 under RLS).
	r1, b1 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", keyB, map[string]any{
		"repo_id":      repoA1,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   512,
	})
	if r1.StatusCode != http.StatusNotFound {
		t.Fatalf("expected Org B presign against Org A repo to return 404, got %d: %s", r1.StatusCode, string(b1))
	}

	// 2. Org B cannot mint a download URL for Org A's artifact (404 under RLS).
	r2, b2 := doServerJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+artA.ArtifactID.String()+"/download-url", keyB, nil)
	if r2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected Org B download-url on Org A artifact to return 404, got %d: %s", r2.StatusCode, string(b2))
	}

	// 3. Org B cannot hijack Org A's artifact_id during Org B run ingestion.
	r3, b3 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/ingest/runs", keyB, map[string]any{
		"repo_id": repoB1,
		"observations": []report.TestObservation{
			{
				Suite:      "e2e",
				FilePath:   "tests/b.spec.ts",
				TestTitle:  "cross tenant hijack attempt",
				RawOutcome: report.OutcomeFailed,
				Artifacts: []report.AttachmentRef{
					{ArtifactID: artA.ArtifactID.String(), Name: "screenshot"},
				},
			},
		},
	})
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected Org B cross-tenant artifact attach to fail with 400, got %d: %s", r3.StatusCode, string(b3))
	}

	// 4. Org A repo-scoped key (repoA2) cannot presign or download repoA1 artifacts (403).
	r4, b4 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", keyARepo2, map[string]any{
		"repo_id":      repoA1,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   512,
	})
	if r4.StatusCode != http.StatusForbidden {
		t.Fatalf("expected repo-scoped key presign mismatch to return 403, got %d: %s", r4.StatusCode, string(b4))
	}
	r5, b5 := doServerJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+artA.ArtifactID.String()+"/download-url", keyARepo2, nil)
	if r5.StatusCode != http.StatusForbidden {
		t.Fatalf("expected repo-scoped key download mismatch to return 403, got %d: %s", r5.StatusCode, string(b5))
	}

	// 5. Same-org cross-repo attach attempt (repoA1 artifact attached to repoA2 run) must fail with 400.
	r6, b6 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id": repoA2,
		"observations": []report.TestObservation{
			{
				Suite:      "e2e",
				FilePath:   "tests/a2.spec.ts",
				TestTitle:  "wrong repo attach",
				RawOutcome: report.OutcomeFailed,
				Artifacts: []report.AttachmentRef{
					{ArtifactID: artA.ArtifactID.String(), Name: "screenshot"},
				},
			},
		},
	})
	if r6.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected cross-repo artifact attach to fail with 400, got %d: %s", r6.StatusCode, string(b6))
	}

	// 6. Attach succeeds once in repoA1, then replay-attach to a second run fails with 400.
	attachPayload := map[string]any{
		"repo_id": repoA1,
		"observations": []report.TestObservation{
			{
				Suite:      "e2e",
				FilePath:   "tests/a1.spec.ts",
				TestTitle:  "first attach",
				RawOutcome: report.OutcomeFailed,
				Artifacts: []report.AttachmentRef{
					{ArtifactID: artA.ArtifactID.String(), Name: "screenshot"},
				},
			},
		},
	}
	r7, b7 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/ingest/runs", keyA, attachPayload)
	if r7.StatusCode != http.StatusCreated {
		t.Fatalf("expected first attach to succeed with 201, got %d: %s", r7.StatusCode, string(b7))
	}
	r8, b8 := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/ingest/runs", keyA, attachPayload)
	if r8.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected duplicate/replay artifact attach to fail with 400, got %d: %s", r8.StatusCode, string(b8))
	}

	// 7. Direct PostgreSQL FORCE ROW LEVEL SECURITY check via app_user without WHERE org_id.
	ctxB := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgB.ID, ActorID: "rls-test", ActorType: "user"})
	var visibleToOrgB int
	if err := tenant.WithTenantTx(ctxB, sharedEnv.appPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxB, `SELECT COUNT(*) FROM artifacts`).Scan(&visibleToOrgB)
	}); err != nil {
		t.Fatalf("RLS query as Org B failed: %v", err)
	}
	if visibleToOrgB != 0 {
		t.Fatalf("RLS violation: Org B saw %d artifacts belonging to Org A", visibleToOrgB)
	}

	// 8. Invariant #10 DB-level least privilege: app_user cannot DELETE from artifacts.
	ctxA := tenant.WithContext(context.Background(), tenant.Context{OrgID: orgA.ID, ActorID: "rls-test", ActorType: "user"})
	deleteErr := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctxA, `DELETE FROM artifacts WHERE id = $1`, artA.ArtifactID)
		return err
	})
	if deleteErr == nil {
		t.Fatalf("expected app_user DELETE on artifacts to be denied by PostgreSQL privileges")
	}
}

func TestArtifactsValidationHardening(t *testing.T) {
	stubS3 := newStubS3Server(t, "quarantine-val-bucket", "us-east-1", "AKIAVAL", "secret-val-key")
	presigner, err := artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              stubS3.server.URL,
		Bucket:                stubS3.bucket,
		Region:                stubS3.region,
		AccessKeyID:           stubS3.accessKeyID,
		SecretAccessKey:       stubS3.secretAccessKey,
		ForcePathStyle:        true,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}
	srv := newArtifactTestServer(t, presigner)

	org := seedOrg(t, "art-val")
	repoID := seedRepo(t, org.ID, "acme/val")
	_, ingestKey := seedAPIKey(t, org.ID, nil, "ingest-only", "ci", []string{quarantine.ScopeRunsIngest})
	_, readOnlyKey := seedAPIKey(t, org.ID, nil, "read-only", "ci", []string{quarantine.ScopeQuarantineRead})

	// Reject dangerous XSS-capable content types (text/html, image/svg+xml, application/javascript).
	for _, badCT := range []string{"text/html", "image/svg+xml", "application/javascript", ""} {
		r, b := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
			"repo_id":      repoID,
			"name":         "bad",
			"filename":     "evil.html",
			"content_type": badCT,
			"size_bytes":   100,
		})
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for disallowed content_type %q, got %d: %s", badCT, r.StatusCode, string(b))
		}
	}

	// Reject oversized or zero size_bytes.
	for _, badSize := range []int64{0, -10, 55 * 1024 * 1024} {
		r, b := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
			"repo_id":      repoID,
			"name":         "trace",
			"filename":     "trace.zip",
			"content_type": "application/zip",
			"size_bytes":   badSize,
		})
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid size_bytes %d, got %d: %s", badSize, r.StatusCode, string(b))
		}
	}

	// Reject invalid sha256_hex.
	rSha, bSha := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   100,
		"sha256_hex":   "not-a-valid-sha256",
	})
	if rSha.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sha256_hex, got %d: %s", rSha.StatusCode, string(bSha))
	}

	// Path-traversal filename must be sanitized to a safe basename under orgs/{org_id}/repos/{repo_id}/.
	rTrav, bTrav := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
		"repo_id":      repoID,
		"name":         "screenshot",
		"filename":     "../../etc/passwd.png",
		"content_type": "image/png",
		"size_bytes":   100,
	})
	if rTrav.StatusCode != http.StatusCreated {
		t.Fatalf("expected sanitized filename presign to succeed, got %d: %s", rTrav.StatusCode, string(bTrav))
	}
	var travOut struct {
		ArtifactID uuid.UUID `json:"artifact_id"`
		ObjectKey  string    `json:"object_key"`
		Filename   string    `json:"filename"`
	}
	if err := json.Unmarshal(bTrav, &travOut); err != nil {
		t.Fatalf("decode sanitized presign: %v", err)
	}
	if strings.Contains(travOut.ObjectKey, "..") || travOut.Filename != "passwd.png" {
		t.Fatalf("path traversal not properly sanitized: filename=%q key=%q", travOut.Filename, travOut.ObjectKey)
	}

	// Regression: >120-char filename with '.' right before truncation boundary must NOT re-introduce '..' (would cause 500).
	dottedLongName := strings.Repeat("a", 115) + "." + strings.Repeat("b", 10) + ".zip"
	rLong, bLong := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace",
		"filename":     dottedLongName,
		"content_type": "application/zip",
		"size_bytes":   100,
	})
	if rLong.StatusCode != http.StatusCreated {
		t.Fatalf("expected truncated dotted filename to succeed (201), got %d: %s", rLong.StatusCode, string(bLong))
	}
	var longOut struct {
		ObjectKey string `json:"object_key"`
		Filename  string `json:"filename"`
	}
	if err := json.Unmarshal(bLong, &longOut); err != nil {
		t.Fatalf("decode long filename presign: %v", err)
	}
	if strings.Contains(longOut.ObjectKey, "..") || strings.Contains(longOut.Filename, "..") {
		t.Fatalf("truncated filename re-introduced '..': filename=%q key=%q", longOut.Filename, longOut.ObjectKey)
	}

	// Regression: NUL byte in artifact name must fail with 400 (not Postgres SQLSTATE 22021 500).
	rNul, bNul := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", ingestKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace\x00evil",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   100,
	})
	if rNul.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for NUL byte in name, got %d: %s", rNul.StatusCode, string(bNul))
	}

	// Scope checks: read-only key cannot presign PUT (403); ingest-only key cannot mint download URL (403).
	rScope1, _ := doServerJSONRequest(t, srv, http.MethodPost, "/api/v1/artifacts/presign", readOnlyKey, map[string]any{
		"repo_id":      repoID,
		"name":         "trace",
		"filename":     "trace.zip",
		"content_type": "application/zip",
		"size_bytes":   100,
	})
	if rScope1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only key on presign, got %d", rScope1.StatusCode)
	}
	rScope2, _ := doServerJSONRequest(t, srv, http.MethodGet, "/api/v1/artifacts/"+travOut.ArtifactID.String()+"/download-url", ingestKey, nil)
	if rScope2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ingest-only key on download-url, got %d", rScope2.StatusCode)
	}
}
