package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func TestSlice8C_MultiRunnerTier1_VitestAndPytestLifecycleAndRLSIsolation(t *testing.T) {
	stubS3 := newStubS3Server(
		t,
		"quarantine-tier1-bucket",
		"us-east-1",
		"AKIAQUARANTINETEST",
		"secret-key-for-slice8c-tier1-integration",
	)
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
		t.Fatalf("new s3 presigner: %v", err)
	}
	qSvc := quarantine.NewService(sharedEnv.appPool)
	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: false,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		ArtifactPresigner: presigner,
		JobInserter:       rc,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	orgA := seedOrg(t, "tier1-org-a")
	orgB := seedOrg(t, "tier1-org-b")
	repoA := seedRepo(t, orgA.ID, "acme/multi-runner-app")
	repoB := seedRepo(t, orgB.ID, "globex/other-app")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "orgA-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "orgB-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
	})

	presignAndUpload := func(apiKey string, repoID uuid.UUID, name, filename, contentType string, content []byte) string {
		t.Helper()
		sum := sha256.Sum256(content)
		resp, body := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/artifacts/presign", apiKey, map[string]any{
			"repo_id":      repoID,
			"name":         name,
			"filename":     filename,
			"content_type": contentType,
			"size_bytes":   len(content),
			"sha256_hex":   hex.EncodeToString(sum[:]),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("presign %s failed (%d): %s", filename, resp.StatusCode, string(body))
		}
		var pre quarantine.PresignArtifactUploadResponse
		if err := json.Unmarshal(body, &pre); err != nil {
			t.Fatalf("decode presign: %v", err)
		}
		putReq, err := http.NewRequest(pre.Upload.Method, pre.Upload.URL, bytes.NewReader(content))
		if err != nil {
			t.Fatalf("new put req: %v", err)
		}
		for k, v := range pre.Upload.Headers {
			putReq.Header.Set(k, v)
		}
		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			t.Fatalf("put s3: %v", err)
		}
		putResp.Body.Close()
		if putResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on presigned PUT, got %d", putResp.StatusCode)
		}
		return pre.ArtifactID.String()
	}

	// 1. Vitest Tier 1 initial failing run (with presigned failure log artifact).
	vitestLogBytes := []byte("vitest failure dump: expected 200 received 503\n")
	vitestArtID := presignAndUpload(keyA, repoA, "vitest-failure-log", "vitest-failure.log", "text/plain", vitestLogBytes)

	ingestVitest1Resp, ingestVitest1Body := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "aaa1111111111111111111111111111111111111",
		"observations": []map[string]any{
			{
				"suite":              "vitest-unit",
				"file_path":          "src/checkout.test.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "submits payment",
				"variant":            "jsdom",
				"raw_outcome":        "failed",
				"duration_ms":        120,
				"retry_count":        1,
				"error_type":         "AssertionError",
				"error_message":      "AssertionError: expected 503 to be 200 for order-44211",
				"stack_trace":        "AssertionError: expected 503 to be 200\n    at runTest (/home/runner/work/app/vitest/dist/chunks/runner.js:88:4)\n    at submitPayment (/home/runner/work/app/src/checkout.test.ts:44:12)",
				"artifacts": []map[string]any{
					{
						"artifact_id":  vitestArtID,
						"name":         "vitest-failure-log",
						"filename":     "vitest-failure.log",
						"content_type": "text/plain",
						"size_bytes":   len(vitestLogBytes),
					},
				},
			},
			{
				"suite":              "vitest-unit",
				"file_path":          "src/checkout.test.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders receipt",
				"variant":            "jsdom",
				"raw_outcome":        "passed",
				"duration_ms":        25,
				"retry_count":        0,
			},
		},
	})
	if ingestVitest1Resp.StatusCode != http.StatusCreated {
		t.Fatalf("vitest ingest 1 failed (%d): %s", ingestVitest1Resp.StatusCode, string(ingestVitest1Body))
	}
	var vRun1 quarantine.IngestRunResponse
	if err := json.Unmarshal(ingestVitest1Body, &vRun1); err != nil {
		t.Fatalf("decode vRun1: %v", err)
	}
	if vRun1.CIVerdict != "fail" {
		t.Fatalf("expected initial unquarantined vitest run to fail, got %q", vRun1.CIVerdict)
	}

	var vitestFailSpecID, vitestSkipSpecID uuid.UUID
	for _, r := range vRun1.Results {
		if r.CanonicalName == "Checkout > submits payment" {
			vitestFailSpecID = r.TestSpecID
		}
		if r.CanonicalName == "Checkout > renders receipt" {
			vitestSkipSpecID = r.TestSpecID
		}
	}
	if vitestFailSpecID == uuid.Nil || vitestSkipSpecID == uuid.Nil {
		t.Fatalf("missing vitest spec IDs in vRun1: %+v", vRun1.Results)
	}

	// Quarantine submits payment (soft_fail, with baseline Vitest failure signature) and renders receipt (skip, jsdom variant).
	qResp1, qBody1 := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     vitestFailSpecID,
		"variant_key":      "jsdom",
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Known flaky payment gateway mock in Vitest",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "AssertionError: expected 503 to be 200 for order-44211",
			"stack_trace":   "AssertionError: expected 503 to be 200\n    at runTest (/home/runner/work/app/vitest/dist/chunks/runner.js:88:4)\n    at submitPayment (/home/runner/work/app/src/checkout.test.ts:44:12)",
		},
	})
	if qResp1.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine vitest soft_fail failed (%d): %s", qResp1.StatusCode, string(qBody1))
	}
	qResp2, qBody2 := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     vitestSkipSpecID,
		"variant_key":      "jsdom",
		"enforcement_mode": "skip",
		"reason_summary":   "Skip slow jsdom receipt test while stabilizing",
	})
	if qResp2.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine vitest skip failed (%d): %s", qResp2.StatusCode, string(qBody2))
	}

	// 2. Pytest Tier 1 initial failing run (with standard Python traceback + presigned log artifact).
	pytestLogBytes := []byte("pytest captured stderr: ConnectionResetError during charge\n")
	pytestArtID := presignAndUpload(keyA, repoA, "pytest-stderr", "pytest-stderr.txt", "text/plain", pytestLogBytes)

	ingestPy1Resp, ingestPy1Body := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "bbb2222222222222222222222222222222222222",
		"observations": []map[string]any{
			{
				"suite":              "pytest-backend",
				"file_path":          "tests/test_billing.py",
				"describe_hierarchy": []string{"TestCheckout"},
				"test_title":         "test_charge[usd]",
				"variant":            "py312",
				"raw_outcome":        "failed",
				"duration_ms":        340,
				"retry_count":        0,
				"error_type":         "AssertionError",
				"error_message":      "E       AssertionError: charge failed for order-99214 at 2027-01-01T12:00:00Z",
				"stack_trace":        "Traceback (most recent call last):\n  File \"/usr/local/lib/python3.12/site-packages/_pytest/runner.py\", line 341, in from_call\n    result = func()\n  File \"/home/runner/work/acme/tests/test_billing.py\", line 42, in test_charge\n    assert resp.status_code == 200\n",
				"artifacts": []map[string]any{
					{
						"artifact_id":  pytestArtID,
						"name":         "pytest-stderr",
						"filename":     "pytest-stderr.txt",
						"content_type": "text/plain",
						"size_bytes":   len(pytestLogBytes),
					},
				},
			},
			{
				"suite":              "pytest-backend",
				"file_path":          "tests/test_billing.py",
				"describe_hierarchy": []string{"TestCheckout"},
				"test_title":         "test_refund[usd]",
				"variant":            "py312",
				"raw_outcome":        "passed",
				"duration_ms":        40,
				"retry_count":        0,
			},
		},
	})
	if ingestPy1Resp.StatusCode != http.StatusCreated {
		t.Fatalf("pytest ingest 1 failed (%d): %s", ingestPy1Resp.StatusCode, string(ingestPy1Body))
	}
	var pRun1 quarantine.IngestRunResponse
	if err := json.Unmarshal(ingestPy1Body, &pRun1); err != nil {
		t.Fatalf("decode pRun1: %v", err)
	}
	var pyFailSpecID, pySkipSpecID uuid.UUID
	for _, r := range pRun1.Results {
		if r.CanonicalName == "TestCheckout > test_charge[usd]" {
			pyFailSpecID = r.TestSpecID
		}
		if r.CanonicalName == "TestCheckout > test_refund[usd]" {
			pySkipSpecID = r.TestSpecID
		}
	}
	if pyFailSpecID == uuid.Nil || pySkipSpecID == uuid.Nil {
		t.Fatalf("missing pytest spec IDs in pRun1: %+v", pRun1.Results)
	}

	// Quarantine pytest specs (one soft_fail with Python baseline signature, one skip).
	qResp3, qBody3 := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     pyFailSpecID,
		"variant_key":      "py312",
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Known flaky charge test in Pytest",
		"failure": map[string]any{
			"error_type":    "AssertionError",
			"error_message": "E       AssertionError: charge failed for order-99214 at 2027-01-01T12:00:00Z",
			"stack_trace":   "Traceback (most recent call last):\n  File \"/usr/local/lib/python3.12/site-packages/_pytest/runner.py\", line 341, in from_call\n    result = func()\n  File \"/home/runner/work/acme/tests/test_billing.py\", line 42, in test_charge\n    assert resp.status_code == 200\n",
		},
	})
	if qResp3.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine pytest soft_fail failed (%d): %s", qResp3.StatusCode, string(qBody3))
	}
	qResp4, qBody4 := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     pySkipSpecID,
		"variant_key":      "py312",
		"enforcement_mode": "skip",
		"reason_summary":   "Skip flaky refund spec in Pytest collection",
	})
	if qResp4.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine pytest skip failed (%d): %s", qResp4.StatusCode, string(qBody4))
	}

	// 3. Fetch skip manifest for Org A and verify both Vitest and Pytest skip items are returned.
	manResp, manBody := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/repos/"+repoA.String()+"/quarantine-manifest?mode=skip", keyA, nil)
	if manResp.StatusCode != http.StatusOK {
		t.Fatalf("fetch skip manifest failed (%d): %s", manResp.StatusCode, string(manBody))
	}
	var manifest quarantine.ManifestResponse
	if err := json.Unmarshal(manBody, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.ManifestVersion == "" || len(manifest.Items) != 2 {
		t.Fatalf("expected non-empty manifest_version and 2 skip items (vitest+pytest), got %+v", manifest)
	}

	// 4. Re-ingest Pytest from a different machine path & short traceback format with volatile IDs:
	// Stage 1 hash MUST match baseline -> QUARANTINED_KNOWN, skipped_by_manifest -> SKIPPED_BY_MANIFEST, ci_verdict=pass!
	ingestPy2Resp, ingestPy2Body := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":          repoA,
		"run_type":         "ci",
		"branch":           "feature/checkout",
		"commit_sha":       "ccc3333333333333333333333333333333333333",
		"manifest_version": manifest.ManifestVersion,
		"observations": []map[string]any{
			{
				"suite":              "pytest-backend",
				"file_path":          "tests/test_billing.py",
				"describe_hierarchy": []string{"TestCheckout"},
				"test_title":         "test_charge[usd]",
				"variant":            "py312",
				"raw_outcome":        "failed",
				"duration_ms":        310,
				"retry_count":        0,
				"error_type":         "AssertionError",
				"error_message":      "E       AssertionError: charge failed for order-10422 at 2027-01-02T09:15:30Z",
				"stack_trace":        "tests/test_billing.py:59: in test_charge\n    assert resp.status_code == 200\n",
			},
			{
				"suite":              "pytest-backend",
				"file_path":          "tests/test_billing.py",
				"describe_hierarchy": []string{"TestCheckout"},
				"test_title":         "test_refund[usd]",
				"variant":            "py312",
				"raw_outcome":        "skipped_by_manifest",
				"duration_ms":        0,
				"retry_count":        0,
			},
		},
	})
	if ingestPy2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("pytest ingest 2 failed (%d): %s", ingestPy2Resp.StatusCode, string(ingestPy2Body))
	}
	var pRun2 quarantine.IngestRunResponse
	if err := json.Unmarshal(ingestPy2Body, &pRun2); err != nil {
		t.Fatalf("decode pRun2: %v", err)
	}
	if pRun2.CIVerdict != "pass" {
		t.Fatalf("expected quarantined pytest run to pass, got verdict=%q summary=%+v results=%+v", pRun2.CIVerdict, pRun2.Summary, pRun2.Results)
	}
	if pRun2.Summary.QuarantinedKnown != 1 || pRun2.Summary.SkippedByManifest != 1 {
		t.Fatalf("expected 1 QUARANTINED_KNOWN and 1 SKIPPED_BY_MANIFEST, got %+v", pRun2.Summary)
	}

	// 5. Re-ingest Vitest with a genuinely DIFFERENT failure signature -> MUST flag QUARANTINED_DRIFT!
	ingestVitestDriftResp, ingestVitestDriftBody := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":          repoA,
		"run_type":         "ci",
		"branch":           "feature/checkout",
		"commit_sha":       "ddd4444444444444444444444444444444444444",
		"manifest_version": manifest.ManifestVersion,
		"observations": []map[string]any{
			{
				"suite":              "vitest-unit",
				"file_path":          "src/checkout.test.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "submits payment",
				"variant":            "jsdom",
				"raw_outcome":        "failed",
				"duration_ms":        95,
				"retry_count":        0,
				"error_type":         "TypeError",
				"error_message":      "TypeError: Cannot read properties of undefined (reading 'stripeToken')",
				"stack_trace":        "TypeError: Cannot read properties of undefined\n    at buildStripePayload (/home/runner/work/app/src/stripe.ts:19:7)",
			},
			{
				"suite":              "vitest-unit",
				"file_path":          "src/checkout.test.ts",
				"describe_hierarchy": []string{"Checkout"},
				"test_title":         "renders receipt",
				"variant":            "jsdom",
				"raw_outcome":        "skipped_by_manifest",
				"duration_ms":        0,
				"retry_count":        0,
			},
		},
	})
	if ingestVitestDriftResp.StatusCode != http.StatusCreated {
		t.Fatalf("vitest drift ingest failed (%d): %s", ingestVitestDriftResp.StatusCode, string(ingestVitestDriftBody))
	}
	var vRunDrift quarantine.IngestRunResponse
	if err := json.Unmarshal(ingestVitestDriftBody, &vRunDrift); err != nil {
		t.Fatalf("decode vRunDrift: %v", err)
	}
	if vRunDrift.Summary.QuarantinedDrift != 1 || vRunDrift.Summary.SkippedByManifest != 1 {
		t.Fatalf("expected 1 QUARANTINED_DRIFT and 1 SKIPPED_BY_MANIFEST, got %+v", vRunDrift.Summary)
	}

	// 6. Cross-Tenant Negative RLS Isolation Tests (Invariant #1 & #21):
	// 6a. Org B MUST NOT read Org A's skip manifest.
	crossManResp, _ := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/repos/"+repoA.String()+"/quarantine-manifest?mode=skip", keyB, nil)
	if crossManResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Org B fetches Org A skip manifest, got %d", crossManResp.StatusCode)
	}

	// 6b. Org B MUST NOT presign artifacts for Org A's repo.
	crossPreResp, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/artifacts/presign", keyB, map[string]any{
		"repo_id":      repoA,
		"name":         "stolen",
		"filename":     "stolen.log",
		"content_type": "text/plain",
		"size_bytes":   10,
	})
	if crossPreResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Org B presigns artifact for Org A repo, got %d", crossPreResp.StatusCode)
	}

	// 6c. Org B MUST NOT attach Org A's artifact_id onto Org B's run observations (silently rejected / 400).
	crossAttachResp, _ := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyB, map[string]any{
		"repo_id":  repoB,
		"run_type": "ci",
		"observations": []map[string]any{
			{
				"suite":       "pytest-backend",
				"file_path":   "tests/test_other.py",
				"test_title":  "test_cross_tenant_artifact",
				"raw_outcome": "failed",
				"duration_ms": 10,
				"artifacts": []map[string]any{
					{
						"artifact_id":  pytestArtID,
						"name":         "pytest-stderr",
						"filename":     "pytest-stderr.txt",
						"content_type": "text/plain",
						"size_bytes":   len(pytestLogBytes),
					},
				},
			},
		},
	})
	if crossAttachResp.StatusCode != http.StatusBadRequest && crossAttachResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 400/404 when Org B attempts to attach Org A's artifact_id, got %d", crossAttachResp.StatusCode)
	}

	// 7. Shadow Mode Invariant #27 check: enabling shadow_mode MUST return an empty skip manifest
	// and mirror native failure verdict on Vitest/Pytest runs.
	polResp, polBody := doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA.String()+"/policy", keyA, map[string]any{
		"shadow_mode": true,
	})
	if polResp.StatusCode != http.StatusOK {
		t.Fatalf("enable shadow_mode failed (%d): %s", polResp.StatusCode, string(polBody))
	}
	shadowManResp, shadowManBody := doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/repos/"+repoA.String()+"/quarantine-manifest?mode=skip", keyA, nil)
	if shadowManResp.StatusCode != http.StatusOK {
		t.Fatalf("shadow manifest fetch failed (%d): %s", shadowManResp.StatusCode, string(shadowManBody))
	}
	var shadowMan quarantine.ManifestResponse
	if err := json.Unmarshal(shadowManBody, &shadowMan); err != nil {
		t.Fatalf("decode shadowMan: %v", err)
	}
	if len(shadowMan.Items) != 0 {
		t.Fatalf("expected 0 skip manifest items under shadow_mode=true (Invariant #27), got %d", len(shadowMan.Items))
	}
	// Ingesting a known quarantined failure under shadow_mode=true MUST preserve native ci_verdict=fail
	// and report shadow_mode=true (Invariant #27).
	shadowIngestResp, shadowIngestBody := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA,
		"run_type":   "ci",
		"branch":     "feature/shadow-check",
		"commit_sha": "eee5555555555555555555555555555555555555",
		"observations": []map[string]any{
			{
				"suite":              "pytest-backend",
				"file_path":          "tests/test_billing.py",
				"describe_hierarchy": []string{"TestCheckout"},
				"test_title":         "test_charge[usd]",
				"variant":            "py312",
				"raw_outcome":        "failed",
				"duration_ms":        250,
				"retry_count":        0,
				"error_type":         "AssertionError",
				"error_message":      "E       AssertionError: charge failed for order-55555 at 2027-01-03T10:00:00Z",
				"stack_trace":        "tests/test_billing.py:59: in test_charge\n",
			},
		},
	})
	if shadowIngestResp.StatusCode != http.StatusCreated {
		t.Fatalf("shadow ingest failed (%d): %s", shadowIngestResp.StatusCode, string(shadowIngestBody))
	}
	var shadowRun quarantine.IngestRunResponse
	if err := json.Unmarshal(shadowIngestBody, &shadowRun); err != nil {
		t.Fatalf("decode shadowRun: %v", err)
	}
	if !shadowRun.ShadowMode || shadowRun.CIVerdict != "fail" {
		t.Fatalf("expected shadow_mode=true and ci_verdict=fail, got shadow_mode=%v verdict=%q", shadowRun.ShadowMode, shadowRun.CIVerdict)
	}
}
