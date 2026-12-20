package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func seedOrgWithLimits(t *testing.T, prefix string, planLimitsJSON string) seededOrg {
	t.Helper()
	org := seedOrg(t, prefix)
	if planLimitsJSON != "" {
		_, err := sharedEnv.adminPool.Exec(
			context.Background(),
			`UPDATE organizations SET plan_limits = $2::jsonb WHERE id = $1`,
			org.ID, planLimitsJSON,
		)
		if err != nil {
			t.Fatalf("update org plan_limits: %v", err)
		}
	}
	return org
}

func seedRepoWithPolicy(t *testing.T, orgID uuid.UUID, fullName, policyJSON string) uuid.UUID {
	t.Helper()
	if policyJSON == "" {
		policyJSON = "{}"
	}
	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`INSERT INTO repositories (org_id, github_full_name, policy_config)
		 VALUES ($1, $2, $3::jsonb)
		 RETURNING id`,
		orgID, fullName, policyJSON,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed repo %s: %v", fullName, err)
	}
	return id
}

func TestQuarantineDomain_EffectivePolicyAndCrossTenantIsolation(t *testing.T) {
	orgA := seedOrgWithLimits(t, "pol-a", `{"burn_in_runs": 7, "hard_max_sla_days": 30}`)
	orgB := seedOrg(t, "pol-b")

	repoA := seedRepoWithPolicy(t, orgA.ID, "acme/web-e2e", `{
		"config_revision": "quarantine.yaml@a1b2c3d",
		"sla_days": 60,
		"drift_blocks_ci": true,
		"agents_cannot_self_approve": false
	}`)

	_, tokenA := seedAPIKey(t, orgA.ID, nil, "a-reader", tenant.ActorTypeUser, []string{"repos:read"})
	_, tokenB := seedAPIKey(t, orgB.ID, nil, "b-reader", tenant.ActorTypeUser, []string{"repos:read"})

	// 1. Org A inspects effective policy: verifies precedence + org/platform hard clamping + provenance.
	resp, body := doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), tokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for effective-policy, got %d: %s", resp.StatusCode, string(body))
	}
	var snap policy.ResolvedPolicySnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatalf("unmarshal policy snapshot: %v", err)
	}
	if snap.Effective.SLADays != 30 || snap.Provenance["sla_days"].ClampedBy != "org_hard_limit" {
		t.Fatalf("expected sla_days clamped to 30 by org_hard_limit, got %d (%+v)", snap.Effective.SLADays, snap.Provenance["sla_days"])
	}
	if snap.Effective.BurnInRuns != 7 || snap.Provenance["burn_in_runs"].Source != policy.SourceOrgPolicy {
		t.Fatalf("expected burn_in_runs=7 from org_policy, got %d (%+v)", snap.Effective.BurnInRuns, snap.Provenance["burn_in_runs"])
	}
	if !snap.Effective.DriftBlocksCI || snap.Provenance["drift_blocks_ci"].Source != policy.SourceRepoConfig {
		t.Fatalf("expected drift_blocks_ci=true from repo_config, got %+v", snap.Provenance["drift_blocks_ci"])
	}
	if !snap.Effective.AgentsCannotSelfApprove {
		t.Fatalf("INVARIANT VIOLATION: agents_cannot_self_approve was overridden to false")
	}
	if snap.ConfigRevision != "quarantine.yaml@a1b2c3d" {
		t.Fatalf("expected config_revision=quarantine.yaml@a1b2c3d, got %q", snap.ConfigRevision)
	}

	// 2. Negative cross-tenant test: Org B cannot inspect Org A's effective policy.
	resp, _ = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/effective-policy", repoA), tokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant effective-policy, got %d", resp.StatusCode)
	}
}

func TestQuarantineDomain_LifecycleStateMachineAgentGovernanceAndCrossTenantIsolation(t *testing.T) {
	orgA := seedOrg(t, "life-a")
	orgB := seedOrg(t, "life-b")

	repoA := seedRepo(t, orgA.ID, "acme/checkout")

	_, agentTokenA := seedAPIKey(t, orgA.ID, nil, "agent-a", tenant.ActorTypeAgent, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
	})
	_, humanTokenA := seedAPIKey(t, orgA.ID, nil, "human-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
	})
	_, humanTokenB := seedAPIKey(t, orgB.ID, nil, "human-b", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
	})

	identity := map[string]any{
		"suite":              "web-e2e",
		"file_path":          "tests/checkout.spec.ts",
		"describe_hierarchy": []string{"Checkout"},
		"test_title":         "submits card payment",
		"variant":            "chromium",
	}

	// 1. Agent CANNOT directly activate a quarantine (Invariant #15).
	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", agentTokenA, map[string]any{
		"action":         "quarantine",
		"repo_id":        repoA,
		"identity":       identity,
		"reason_summary": "Flaky payment modal timeout",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("INVARIANT VIOLATION: expected 403 when agent attempts direct quarantine, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Agent CAN submit a quarantine proposal -> PROPOSED_QUARANTINE.
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", agentTokenA, map[string]any{
		"action":         "propose",
		"repo_id":        repoA,
		"identity":       identity,
		"reason_summary": "Repeated cross-PR timeout on checkout modal",
		"failure": map[string]any{
			"error_message": "TimeoutError: locator.click: Timeout 30000ms exceeded waiting for locator('[data-testid=\"pay\"]')",
			"stack_trace":   "TimeoutError: timeout\n    at submit (/workspace/tests/checkout.spec.ts:42:10)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for agent proposal, got %d: %s", resp.StatusCode, string(body))
	}
	var created quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal proposal: %v", err)
	}
	if created.Status != quarantine.StateProposedQuarantine || created.SpecCurrentState != quarantine.StateProposedQuarantine {
		t.Fatalf("expected PROPOSED_QUARANTINE, got record=%s spec=%s", created.Status, created.SpecCurrentState)
	}
	if created.ApprovedByUser != nil {
		t.Fatalf("expected nil approved_by_user for proposal, got %v", *created.ApprovedByUser)
	}
	if len(created.Signatures) != 1 || !created.Signatures[0].IsPrimary {
		t.Fatalf("expected 1 primary signature computed server-side, got %+v", created.Signatures)
	}

	// 3. Agent CANNOT self-approve its own proposal (PROPOSED_QUARANTINE -> QUARANTINED -> 403).
	resp, body = doJSONRequest(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), agentTokenA, map[string]any{
		"target_state": "QUARANTINED",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("INVARIANT VIOLATION: expected 403 when agent attempts self-approval, got %d: %s", resp.StatusCode, string(body))
	}

	// 4. Human approver approves proposal -> QUARANTINED.
	resp, body = doJSONRequest(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenA, map[string]any{
		"target_state": "QUARANTINED",
		"owner_handle": "@payments-team",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for human approval, got %d: %s", resp.StatusCode, string(body))
	}
	var approved quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatalf("unmarshal approved: %v", err)
	}
	if approved.Status != quarantine.StateQuarantined || approved.ApprovedByUser == nil || approved.QuarantinedAt == nil || approved.SLADueAt == nil {
		t.Fatalf("expected active QUARANTINED record with approval/timestamps, got %+v", approved)
	}

	// 5. Invalid state transition: QUARANTINED -> HEALTHY directly (skipping Burn-In) MUST fail with 409 Conflict!
	resp, body = doJSONRequest(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenA, map[string]any{
		"target_state": "HEALTHY",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for invalid transition QUARANTINED -> HEALTHY, got %d: %s", resp.StatusCode, string(body))
	}

	// 6. Negative cross-tenant test: Org B cannot GET, LIST, or PATCH Org A's quarantine record.
	resp, _ = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant GET quarantine, got %d", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenB, map[string]any{
		"target_state": "CANDIDATE_RECOVERY",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant PATCH quarantine, got %d", resp.StatusCode)
	}
	resp, body = doJSONRequest(t, http.MethodGet, "/api/v1/quarantines", humanTokenB, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Org B list quarantines, got %d", resp.StatusCode)
	}
	var listB struct {
		Items []quarantine.QuarantineDetailDTO `json:"items"`
	}
	if err := json.Unmarshal(body, &listB); err != nil {
		t.Fatalf("unmarshal Org B list: %v", err)
	}
	if len(listB.Items) != 0 {
		t.Fatalf("CROSS-TENANT LEAK: Org B saw %d quarantine records from Org A", len(listB.Items))
	}

	// 7. Valid Burn-In recovery path: QUARANTINED -> CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE -> HEALTHY.
	for _, nextState := range []quarantine.State{
		quarantine.StateCandidateRecovery,
		quarantine.StateProposedUnquarantine,
		quarantine.StateHealthy,
	} {
		resp, body = doJSONRequest(t, http.MethodPatch, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenA, map[string]any{
			"target_state": string(nextState),
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 transitioning to %s, got %d: %s", nextState, resp.StatusCode, string(body))
		}
	}

	// Confirm resolved_at is populated and audit events were recorded atomically.
	resp, body = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", created.ID), humanTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 fetching resolved quarantine, got %d: %s", resp.StatusCode, string(body))
	}
	var finalRec quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &finalRec); err != nil {
		t.Fatalf("unmarshal final record: %v", err)
	}
	if finalRec.Status != quarantine.StateHealthy || finalRec.ResolvedAt == nil {
		t.Fatalf("expected resolved HEALTHY record, got status=%s resolved_at=%v", finalRec.Status, finalRec.ResolvedAt)
	}
	if len(finalRec.Events) < 5 {
		t.Fatalf("expected at least 5 audit events across lifecycle transitions, got %d", len(finalRec.Events))
	}
}

func TestQuarantineDomain_IngestPlaywrightJUnitManifestVerdictsAndRLS(t *testing.T) {
	orgA := seedOrg(t, "ing-a")
	orgB := seedOrg(t, "ing-b")

	repoA := seedRepo(t, orgA.ID, "acme/storefront")
	repoADriftBlocks := seedRepoWithPolicy(t, orgA.ID, "acme/payments-strict", `{"drift_blocks_ci": true, "config_revision": "quarantine.yaml@deadbeef"}`)
	repoASibling := seedRepo(t, orgA.ID, "acme/sibling")

	_, adminTokenA := seedAPIKey(t, orgA.ID, nil, "admin-a", tenant.ActorTypeUser, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, scopedCITokenA := seedAPIKey(t, orgA.ID, &repoA, "ci-repoA-only", tenant.ActorTypeCI, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeRunsIngest,
	})
	_, tokenB := seedAPIKey(t, orgB.ID, nil, "ci-b", tenant.ActorTypeCI, []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeRunsIngest,
	})

	// 1. Ingest raw Playwright JSON report with 1 passed + 1 failing spec -> authoritative ci_verdict = "fail".
	pwReport := `{
		"suites": [{
			"title": "tests/cart.spec.ts",
			"file": "tests/cart.spec.ts",
			"suites": [{
				"title": "Shopping Cart",
				"file": "tests/cart.spec.ts",
				"specs": [
					{
						"title": "adds item to cart",
						"file": "tests/cart.spec.ts",
						"tests": [{
							"projectName": "chromium",
							"status": "expected",
							"results": [{"status": "passed", "duration": 420}]
						}]
					},
					{
						"title": "applies coupon code",
						"file": "tests/cart.spec.ts",
						"tests": [{
							"projectName": "chromium",
							"status": "unexpected",
							"results": [{
								"status": "timedOut",
								"duration": 30010,
								"error": {
									"message": "\u001b[31mTimeoutError: Request http://localhost:51001/coupon/550e8400-e29b-41d4-a716-446655440000 at 2026-12-20T10:00:00Z exceeded 30000ms waiting for locator('[data-testid=\"apply-coupon\"]')\u001b[39m",
									"stack": "TimeoutError: timeout\n    at applyCoupon (/home/runner/work/storefront/tests/cart.spec.ts:55:14)"
								}
							}]
						}]
					}
				]
			}]
		}]
	}`

	resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", scopedCITokenA, map[string]any{
		"repo_id":       repoA,
		"branch":        "feature/cart",
		"commit_sha":    "1111aaaa",
		"suite":         "web-e2e",
		"report_format": "playwright-json",
		"raw_report":    pwReport,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for playwright ingest, got %d: %s", resp.StatusCode, string(body))
	}
	var run1 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &run1); err != nil {
		t.Fatalf("unmarshal run1: %v", err)
	}
	if run1.CIVerdict != quarantine.VerdictFail {
		t.Fatalf("expected ci_verdict=fail for unquarantined failure, got %q", run1.CIVerdict)
	}
	if run1.Summary.Passed != 1 || run1.Summary.UnquarantinedFailures != 1 {
		t.Fatalf("unexpected run1 summary: %+v", run1.Summary)
	}
	failingSpecID := run1.Results[1].TestSpecID
	if run1.Results[1].StructuralHash == nil || *run1.Results[1].StructuralHash == "" {
		t.Fatalf("expected server-computed structural_hash on failing result")
	}

	// 2. Human 1-click quarantines the failing spec (mode=skip) with its error signature.
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"action":           "quarantine",
		"test_spec_id":     failingSpecID,
		"enforcement_mode": "skip",
		"reason_summary":   "Coupon service cold-start timeout in CI",
		"owner_handle":     "@checkout-team",
		"failure": map[string]any{
			"error_message": "TimeoutError: Request http://localhost:51001/coupon/550e8400-e29b-41d4-a716-446655440000 at 2026-12-20T10:00:00Z exceeded 30000ms waiting for locator('[data-testid=\"apply-coupon\"]')",
			"stack_trace":   "TimeoutError: timeout\n    at applyCoupon (/home/runner/work/storefront/tests/cart.spec.ts:55:14)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for 1-click quarantine, got %d: %s", resp.StatusCode, string(body))
	}
	var qRec quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qRec); err != nil {
		t.Fatalf("unmarshal quarantine: %v", err)
	}

	// 3. Fetch server-issued quarantine manifest (with ETag / 304 check & cross-tenant 404).
	resp, body = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/quarantine-manifest?mode=skip", repoA), scopedCITokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for manifest, got %d: %s", resp.StatusCode, string(body))
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatalf("expected ETag header on quarantine-manifest")
	}
	var manifest quarantine.ManifestResponse
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if len(manifest.Items) != 1 || manifest.Items[0].TestSpecID != failingSpecID || manifest.ManifestVersion == "" {
		t.Fatalf("unexpected manifest payload: %+v", manifest)
	}

	// Conditional GET with matching ETag returns 304 Not Modified.
	req304, _ := http.NewRequest(http.MethodGet, sharedEnv.server.URL+fmt.Sprintf("/api/v1/repos/%s/quarantine-manifest?mode=skip", repoA), nil)
	req304.Header.Set("Authorization", "Bearer "+scopedCITokenA)
	req304.Header.Set("If-None-Match", etag)
	resp304, err := sharedEnv.server.Client().Do(req304)
	if err != nil {
		t.Fatalf("conditional manifest request failed: %v", err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified for matching ETag, got %d", resp304.StatusCode)
	}

	// Cross-tenant manifest fetch MUST return 404.
	resp, _ = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/repos/%s/quarantine-manifest", repoA), tokenB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant manifest fetch, got %d", resp.StatusCode)
	}

	// 4. Re-ingest SAME failure with different volatile UUID/timestamp/port/line-numbers
	// + a skipped_by_manifest observation echoing manifest_version -> ci_verdict = "pass", QUARANTINED_KNOWN!
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", scopedCITokenA, map[string]any{
		"repo_id":          repoA,
		"branch":           "feature/unrelated-pr",
		"commit_sha":       "2222bbbb",
		"manifest_version": manifest.ManifestVersion,
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/cart.spec.ts",
				"describe_hierarchy": []string{"Shopping Cart"},
				"test_title":         "adds item to cart",
				"variant":            "chromium",
				"raw_outcome":        "skipped_by_manifest",
				"duration_ms":        0,
			},
			{
				"suite":              "web-e2e",
				"file_path":          "tests/cart.spec.ts",
				"describe_hierarchy": []string{"Shopping Cart"},
				"test_title":         "applies coupon code",
				"variant":            "chromium",
				"raw_outcome":        "timed_out",
				"duration_ms":        30099,
				"error_message":      "TimeoutError: Request http://localhost:62999/coupon/123e4567-e89b-12d3-a456-426614174000 at 2026-12-21T23:59:59Z exceeded 30099ms waiting for locator('[data-testid=\"apply-coupon\"]')",
				"stack_trace":        "TimeoutError: timeout\n    at applyCoupon (/Users/dev/storefront/tests/cart.spec.ts:71:9)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for known-failure ingest, got %d: %s", resp.StatusCode, string(body))
	}
	var run2 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &run2); err != nil {
		t.Fatalf("unmarshal run2: %v", err)
	}
	if run2.CIVerdict != quarantine.VerdictPass {
		t.Fatalf("expected ci_verdict=pass when failure matches known quarantine signature, got %q (results=%+v)", run2.CIVerdict, run2.Results)
	}
	if run2.Summary.QuarantinedKnown != 1 || run2.Summary.SkippedByManifest != 1 {
		t.Fatalf("expected 1 quarantined_known + 1 skipped_by_manifest, got %+v", run2.Summary)
	}
	if run2.ManifestVersion == nil || *run2.ManifestVersion != manifest.ManifestVersion {
		t.Fatalf("expected manifest_version echoed and persisted, got %v", run2.ManifestVersion)
	}

	// Verify masked_ci_hits incremented to 1 on the quarantine record.
	resp, body = doJSONRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/quarantines/%s", qRec.ID), adminTokenA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 fetching updated quarantine, got %d", resp.StatusCode)
	}
	var qAfter quarantine.QuarantineDetailDTO
	_ = json.Unmarshal(body, &qAfter)
	if qAfter.MaskedCIHits != 1 {
		t.Fatalf("expected masked_ci_hits=1, got %d", qAfter.MaskedCIHits)
	}

	// 5. Drift detection (default drift_blocks_ci=false): different error on quarantined spec -> QUARANTINED_DRIFT, ci_verdict=pass!
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", scopedCITokenA, map[string]any{
		"repo_id": repoA,
		"observations": []map[string]any{
			{
				"suite":              "web-e2e",
				"file_path":          "tests/cart.spec.ts",
				"describe_hierarchy": []string{"Shopping Cart"},
				"test_title":         "applies coupon code",
				"variant":            "chromium",
				"raw_outcome":        "failed",
				"duration_ms":        1200,
				"error_message":      "ExpectError: expect(locator('[data-testid=\"total\"]')).toHaveText('$10') failed: received 500 Internal Server Error",
				"stack_trace":        "ExpectError: assertion failed\n    at verifyTotal (/home/runner/work/storefront/tests/cart.spec.ts:99:5)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for drift ingest, got %d: %s", resp.StatusCode, string(body))
	}
	var run3 quarantine.IngestRunResponse
	_ = json.Unmarshal(body, &run3)
	if run3.CIVerdict != quarantine.VerdictPass || run3.Summary.QuarantinedDrift != 1 {
		t.Fatalf("expected non-blocking drift (pass, drift=1) under default policy, got verdict=%s summary=%+v", run3.CIVerdict, run3.Summary)
	}

	// 6. Policy override drift_blocks_ci=true: drifted failure MUST fail CI and report policy_overrides_active!
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", adminTokenA, map[string]any{
		"action":  "quarantine",
		"repo_id": repoADriftBlocks,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/pay.spec.ts",
			"test_title": "charges card",
			"variant":    "chromium",
		},
		"reason_summary": "Known stripe sandbox timeout",
		"failure": map[string]any{
			"error_message": "TimeoutError: stripe iframe timed out",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 quarantining strict-repo spec, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", adminTokenA, map[string]any{
		"repo_id": repoADriftBlocks,
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/pay.spec.ts",
				"test_title":    "charges card",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_message": "TypeError: Cannot read properties of undefined (reading 'amount')",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for strict-repo drift ingest, got %d: %s", resp.StatusCode, string(body))
	}
	var runStrict quarantine.IngestRunResponse
	_ = json.Unmarshal(body, &runStrict)
	if runStrict.CIVerdict != quarantine.VerdictFail || runStrict.Summary.QuarantinedDrift != 1 {
		t.Fatalf("expected ci_verdict=fail when drift_blocks_ci=true, got verdict=%s summary=%+v", runStrict.CIVerdict, runStrict.Summary)
	}
	if len(runStrict.PolicyOverridesActive.NonDefaultKeys) != 1 || runStrict.PolicyOverridesActive.NonDefaultKeys[0] != "drift_blocks_ci" {
		t.Fatalf("expected policy_overrides_active=[drift_blocks_ci], got %+v", runStrict.PolicyOverridesActive)
	}

	// 7. Raw JUnit XML ingestion works & repo-scoped API key cannot touch sibling repo (403).
	junitXML := `<testsuite name="unit" tests="1"><testcase classname="pkg/calc" name="TestAdd" time="0.1"/></testsuite>`
	resp, body = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", scopedCITokenA, map[string]any{
		"repo_id":       repoA,
		"suite":         "go-unit",
		"report_format": "junit",
		"raw_report":    junitXML,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for junit ingest, got %d: %s", resp.StatusCode, string(body))
	}

	resp, _ = doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", scopedCITokenA, map[string]any{
		"repo_id":       repoASibling,
		"suite":         "go-unit",
		"report_format": "junit",
		"raw_report":    junitXML,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when repo-scoped CI key targets sibling repo, got %d", resp.StatusCode)
	}

	// 8. Negative RLS check across ALL 6 new Slice 1B tables: Org B sees ZERO of Org A's rows without WHERE clauses!
	ctxB := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgB.ID,
		ActorID:   "rls-check-b",
		ActorType: tenant.ActorTypeUser,
	})
	err = tenant.WithTenantTx(ctxB, sharedEnv.appPool, func(tx pgx.Tx) error {
		tables := []string{
			"test_specs",
			"quarantine_records",
			"failure_signatures",
			"test_runs",
			"test_run_results",
			"domain_events",
		}
		for _, tbl := range tables {
			var count int
			if err := tx.QueryRow(ctxB, "SELECT COUNT(*) FROM "+tbl).Scan(&count); err != nil {
				return fmt.Errorf("count %s: %w", tbl, err)
			}
			if count != 0 {
				t.Errorf("CRITICAL RLS LEAK: Org B saw %d rows in %s belonging to Org A", count, tbl)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Org B RLS audit failed: %v", err)
	}
}
