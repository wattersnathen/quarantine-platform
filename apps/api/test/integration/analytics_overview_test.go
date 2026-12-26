package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type analyticsOverviewResp struct {
	WindowDays int        `json:"window_days"`
	FromDate   string     `json:"from_date"`
	ToDate     string     `json:"to_date"`
	RepoID     *uuid.UUID `json:"repo_id"`
	Summary    struct {
		CIRunsTotal                int64    `json:"ci_runs_total"`
		CIRunsUnblocked            int64    `json:"ci_runs_unblocked"`
		CIUnblockedRatePct         float64  `json:"ci_unblocked_rate_pct"`
		MaskedKnownFailures        int64    `json:"masked_known_failures"`
		SkippedByManifestCount     int64    `json:"skipped_by_manifest_count"`
		TotalNoiseEventsSaved      int64    `json:"total_noise_events_saved"`
		DriftDetectedCount         int64    `json:"drift_detected_count"`
		UnquarantinedFailuresCount int64    `json:"unquarantined_failures_count"`
		ActiveQuarantines          int64    `json:"active_quarantines"`
		TotalBudgetCapacity        int64    `json:"total_budget_capacity"`
		BudgetUtilizationPct       float64  `json:"budget_utilization_pct"`
		SLABreachedActive          int64    `json:"sla_breached_active"`
		QuarantinesActivated       int64    `json:"quarantines_activated"`
		QuarantinesUnquarantined   int64    `json:"quarantines_unquarantined"`
		QuarantinesRetired         int64    `json:"quarantines_retired"`
		MTTUMeanHours              *float64 `json:"mttu_mean_hours"`
		MTTUMedianHours            *float64 `json:"mttu_median_hours"`
		MTTUSampleSize             int64    `json:"mttu_sample_size"`
	} `json:"summary"`
	DailySeries []struct {
		Date                     string `json:"date"`
		CIRunsTotal              int64  `json:"ci_runs_total"`
		CIRunsUnblocked          int64  `json:"ci_runs_unblocked"`
		MaskedKnownFailures      int64  `json:"masked_known_failures"`
		SkippedByManifestCount   int64  `json:"skipped_by_manifest_count"`
		DriftDetectedCount       int64  `json:"drift_detected_count"`
		QuarantinesActivated     int64  `json:"quarantines_activated"`
		QuarantinesUnquarantined int64  `json:"quarantines_unquarantined"`
		QuarantinesRetired       int64  `json:"quarantines_retired"`
	} `json:"daily_series"`
	RepoBudgets []struct {
		RepoID                 uuid.UUID `json:"repo_id"`
		GithubFullName         string    `json:"github_full_name"`
		ActiveQuarantines      int64     `json:"active_quarantines"`
		MaxQuarantinedSpecs    int       `json:"max_quarantined_specs"`
		UtilizationPct         float64   `json:"utilization_pct"`
		SLABreachedCount       int64     `json:"sla_breached_count"`
		CIRunsUnblocked        int64     `json:"ci_runs_unblocked"`
		MaskedKnownFailures    int64     `json:"masked_known_failures"`
		SkippedByManifestCount int64     `json:"skipped_by_manifest_count"`
		MTTUMeanHours          *float64  `json:"mttu_mean_hours"`
	} `json:"repo_budgets"`
	TeamSLAHeatmap []struct {
		Team               string   `json:"team"`
		ActiveTotal        int64    `json:"active_total"`
		WithinSLA          int64    `json:"within_sla"`
		BreachedTier1      int64    `json:"breached_tier_1"`
		BreachedTier2      int64    `json:"breached_tier_2"`
		BreachedTier3      int64    `json:"breached_tier_3"`
		BreachedTotal      int64    `json:"breached_total"`
		MaskedCIHits       int64    `json:"masked_ci_hits"`
		OldestOverdueHours *float64 `json:"oldest_overdue_hours"`
	} `json:"team_sla_heatmap"`
	StateBreakdown []struct {
		Status string `json:"status"`
		Count  int64  `json:"count"`
	} `json:"state_breakdown"`
}

func TestAnalyticsOverview_CINoiseSaved_MTTU_Budgets_And_TeamHeatmap(t *testing.T) {
	ctx := context.Background()
	orgA := seedOrg(t, "analytics-a")
	orgB := seedOrg(t, "analytics-b")

	// Org A repos:
	// - webRepo has max_quarantined_specs = 4, burn_in_runs = 1
	// - apiRepo uses platform defaults (max_quarantined_specs = 25), burn_in_runs = 1
	seedGitHubInstallation(t, orgA.ID, 33001, "acme", []string{"acme/web-e2e", "acme/payments-api"})
	webRepo := seedBoundRepoWithPolicy(t, orgA.ID, 33001, "acme/web-e2e", `{"max_quarantined_specs": 4, "burn_in_runs": 1, "sla_days": 7}`)
	apiRepo := seedBoundRepoWithPolicy(t, orgA.ID, 33001, "acme/payments-api", `{"burn_in_runs": 1}`)

	// Org B repo with competing traffic (must never leak into Org A analytics).
	repoB := seedRepo(t, orgB.ID, "globex/secret-app")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "org-a-full", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "org-b-full", "user", []string{
		"repos:read", "repos:write",
		quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove,
		quarantine.ScopeRunsIngest,
	})

	// Seed Org B noise so any RLS leak is immediately caught.
	createQ(t, keyB, map[string]any{
		"repo_id":          repoB,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Globex private flake",
		"owner_handle":     "@globex-secret-team",
		"identity": map[string]any{
			"suite":      "e2e",
			"file_path":  "tests/secret.spec.ts",
			"test_title": "leaks nothing",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "globex timeout",
			"stack_trace":   "at tests/secret.spec.ts:10:1",
		},
	})
	respB, bodyB := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyB, map[string]any{
		"repo_id": repoB,
		"branch":  "main",
		"observations": []map[string]any{
			{
				"suite":         "e2e",
				"file_path":     "tests/secret.spec.ts",
				"test_title":    "leaks nothing",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "globex timeout",
				"stack_trace":   "at tests/secret.spec.ts:10:1",
			},
		},
	})
	if respB.StatusCode != http.StatusCreated {
		t.Fatalf("org B ingest: status=%d body=%s", respB.StatusCode, string(bodyB))
	}

	// --- Org A webRepo setup ---
	// 1. Activate soft_fail quarantine on specA (@alice) and skip quarantine on specB (@bob, team @acme/checkout).
	recA := createQ(t, keyA, map[string]any{
		"repo_id":          webRepo,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Stripe iframe flake",
		"owner_handle":     "@alice",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/checkout.spec.ts",
			"test_title": "completes checkout",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "locator click timeout",
			"stack_trace":   "at tests/checkout.spec.ts:24:11",
		},
	})
	recB := createQ(t, keyA, map[string]any{
		"repo_id":          webRepo,
		"enforcement_mode": "skip",
		"reason_summary":   "Legacy search carousel flake",
		"owner_handle":     "@bob",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/search.spec.ts",
			"test_title": "filters results",
			"variant":    "chromium",
		},
		"failure": map[string]any{
			"error_type":    "TimeoutError",
			"error_message": "search timeout",
			"stack_trace":   "at tests/search.spec.ts:15:3",
		},
	})
	// Assign owner_team on specB so team heatmap groups by owner_team over owner_handle.
	if _, err := sharedEnv.adminPool.Exec(ctx,
		`UPDATE test_specs SET owner_team = '@acme/checkout' WHERE org_id = $1 AND id = $2`,
		orgA.ID, recB.TestSpecID,
	); err != nil {
		t.Fatalf("set owner_team on specB: %v", err)
	}

	// 2. Propose and REJECT specC (PROPOSED_QUARANTINE -> HEALTHY).
	// Must NOT increment quarantines_activated, quarantines_unquarantined, or MTTU!
	recProposed := createQ(t, keyA, map[string]any{
		"action":           "propose",
		"repo_id":          webRepo,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "False positive proposal",
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/profile.spec.ts",
			"test_title": "loads profile",
			"variant":    "chromium",
		},
	})
	respReject, bodyReject := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+recProposed.ID.String(), keyA, map[string]any{
		"target_state": "HEALTHY",
	})
	if respReject.StatusCode != http.StatusOK {
		t.Fatalf("reject proposal: status=%d body=%s", respReject.StatusCode, string(bodyReject))
	}

	// 3. Fetch skip manifest for webRepo so Run #2 can legitimately report skipped_by_manifest.
	respMan, bodyMan := doJSONRequest(t, http.MethodGet, "/api/v1/repos/"+webRepo.String()+"/quarantine-manifest?mode=skip", keyA, nil)
	if respMan.StatusCode != http.StatusOK {
		t.Fatalf("get manifest: status=%d body=%s", respMan.StatusCode, string(bodyMan))
	}
	var manifest struct {
		ManifestVersion string `json:"manifest_version"`
	}
	if err := json.Unmarshal(bodyMan, &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	// CI Run #1 (webRepo): Unblocked by quarantine! (1 QUARANTINED_KNOWN + 1 SKIPPED_BY_MANIFEST + 1 PASSED -> ci_verdict: pass)
	respRun1, bodyRun1 := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":          webRepo,
		"run_type":         "ci",
		"branch":           "feat/checkout-ui",
		"manifest_version": manifest.ManifestVersion,
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/checkout.spec.ts",
				"test_title":    "completes checkout",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "locator click timeout",
				"stack_trace":   "at tests/checkout.spec.ts:24:11",
			},
			{
				"suite":       "web-e2e",
				"file_path":   "tests/search.spec.ts",
				"test_title":  "filters results",
				"variant":     "chromium",
				"raw_outcome": "skipped_by_manifest",
			},
			{
				"suite":       "web-e2e",
				"file_path":   "tests/login.spec.ts",
				"test_title":  "signs in",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if respRun1.StatusCode != http.StatusCreated {
		t.Fatalf("run 1: status=%d body=%s", respRun1.StatusCode, string(bodyRun1))
	}

	// CI Run #2 (webRepo): Clean pass (0 quarantined hits -> NOT unblocked).
	respRun2, bodyRun2 := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":  webRepo,
		"run_type": "ci",
		"branch":   "main",
		"observations": []map[string]any{
			{
				"suite":       "web-e2e",
				"file_path":   "tests/login.spec.ts",
				"test_title":  "signs in",
				"variant":     "chromium",
				"raw_outcome": "passed",
			},
		},
	})
	if respRun2.StatusCode != http.StatusCreated {
		t.Fatalf("run 2: status=%d body=%s", respRun2.StatusCode, string(bodyRun2))
	}

	// CI Run #3 (webRepo): 1 QUARANTINED_KNOWN + 1 UNQUARANTINED_FAILURE -> ci_verdict: fail (NOT unblocked).
	respRun3, bodyRun3 := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":  webRepo,
		"run_type": "ci",
		"branch":   "feat/broken",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/checkout.spec.ts",
				"test_title":    "completes checkout",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "locator click timeout",
				"stack_trace":   "at tests/checkout.spec.ts:24:11",
			},
			{
				"suite":         "web-e2e",
				"file_path":     "tests/cart.spec.ts",
				"test_title":    "adds item",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "AssertionError",
				"error_message": "expected 1 got 0",
				"stack_trace":   "at tests/cart.spec.ts:9:5",
			},
		},
	})
	if respRun3.StatusCode != http.StatusCreated {
		t.Fatalf("run 3: status=%d body=%s", respRun3.StatusCode, string(bodyRun3))
	}

	// Non-CI rerun (run_type = quarantine_rerun): MUST NOT inflate ci_runs_total or ci_runs_unblocked!
	respRerunIngest, bodyRerunIngest := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":  webRepo,
		"run_type": "quarantine_rerun",
		"branch":   "main",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/checkout.spec.ts",
				"test_title":    "completes checkout",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "locator click timeout",
				"stack_trace":   "at tests/checkout.spec.ts:24:11",
			},
		},
	})
	if respRerunIngest.StatusCode != http.StatusCreated {
		t.Fatalf("non-ci run: status=%d body=%s", respRerunIngest.StatusCode, string(bodyRerunIngest))
	}

	// Bound rerun omitting run_type (defaults to "ci" on wire) MUST ALSO NOT inflate CI noise rollups!
	var boundJobID uuid.UUID
	if err := sharedEnv.adminPool.QueryRow(ctx,
		`INSERT INTO rerun_jobs (org_id, repo_id, test_spec_id, quarantine_record_id, mode, status, target_iterations, passed_iterations, failed_iterations, recovery_cycle, ref)
		 VALUES ($1, $2, $3, $4, 'HEARTBEAT', 'RUNNING', 1, 0, 0, 0, 'main')
		 RETURNING id`,
		orgA.ID, webRepo, recA.TestSpecID, recA.ID,
	).Scan(&boundJobID); err != nil {
		t.Fatalf("seed bound heartbeat rerun job: %v", err)
	}
	respBoundDefault, bodyBoundDefault := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":             webRepo,
		"branch":              "main",
		"rerun_job_id":        boundJobID,
		"rerun_execution_key": "hb-exec-1",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/checkout.spec.ts",
				"test_title":    "completes checkout",
				"variant":       "chromium",
				"raw_outcome":   "failed",
				"error_type":    "TimeoutError",
				"error_message": "locator click timeout",
				"stack_trace":   "at tests/checkout.spec.ts:24:11",
			},
		},
	})
	if respBoundDefault.StatusCode != http.StatusCreated {
		t.Fatalf("bound rerun omitting run_type: status=%d body=%s", respBoundDefault.StatusCode, string(bodyBoundDefault))
	}

	// Configure SLA breach tiers on webRepo's active quarantines:
	// - recA (@alice): overdue 5h, tier 1
	// - recB (@acme/checkout): overdue 130h (> platform default 120h EM threshold), sla_notified_tier = 0 (un-swept! Must still classify live as Tier 3 EM!)
	// And add a 3rd active spec (recHealthySLA) in apiRepo owned by @acme/checkout that is within SLA.
	now := time.Now().UTC()
	if _, err := sharedEnv.adminPool.Exec(ctx,
		`UPDATE quarantine_records SET sla_due_at = $2, sla_notified_tier = 1 WHERE org_id = $1 AND id = $3`,
		orgA.ID, now.Add(-5*time.Hour), recA.ID,
	); err != nil {
		t.Fatalf("backdate recA sla: %v", err)
	}
	if _, err := sharedEnv.adminPool.Exec(ctx,
		`UPDATE quarantine_records SET sla_due_at = $2, sla_notified_tier = 0 WHERE org_id = $1 AND id = $3`,
		orgA.ID, now.Add(-130*time.Hour), recB.ID,
	); err != nil {
		t.Fatalf("backdate recB sla: %v", err)
	}

	recWithinSLA := createQ(t, keyA, map[string]any{
		"repo_id":          apiRepo,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Recent api flake",
		"owner_handle":     "@carol",
		"identity": map[string]any{
			"suite":      "go-unit",
			"file_path":  "pkg/payments",
			"test_title": "TestRefundRetry",
		},
	})
	if _, err := sharedEnv.adminPool.Exec(ctx,
		`UPDATE test_specs SET owner_team = '@acme/checkout' WHERE org_id = $1 AND id = $2`,
		orgA.ID, recWithinSLA.TestSpecID,
	); err != nil {
		t.Fatalf("set owner_team on recWithinSLA: %v", err)
	}

	// --- Org A apiRepo MTTU + RETIRED separation ---
	// Create 3 quarantined specs with backdated quarantined_at (10h, 20h, 90h ago) and unquarantine them
	// via verified Burn-In -> PROPOSED_UNQUARANTINE -> HEALTHY.
	// Expected Mean MTTU = (10 + 20 + 90) / 3 = 40.0h, Median MTTU = 20.0h.
	durationsHours := []int{10, 20, 90}
	for i, hrs := range durationsHours {
		rec := createQ(t, keyA, map[string]any{
			"repo_id":          apiRepo,
			"enforcement_mode": "soft_fail",
			"reason_summary":   fmt.Sprintf("MTTU sample %d", i+1),
			"identity": map[string]any{
				"suite":      "go-unit",
				"file_path":  fmt.Sprintf("pkg/mttu/sample_%d_test.go", i+1),
				"test_title": fmt.Sprintf("TestMTTU_%d", i+1),
			},
		})
		// Backdate quarantined_at BEFORE transitioning to HEALTHY so live rollup records exact duration!
		if _, err := sharedEnv.adminPool.Exec(ctx,
			`UPDATE quarantine_records SET quarantined_at = $2 WHERE org_id = $1 AND id = $3`,
			orgA.ID, now.Add(-time.Duration(hrs)*time.Hour), rec.ID,
		); err != nil {
			t.Fatalf("backdate quarantined_at sample %d: %v", i, err)
		}

		// Transition QUARANTINED -> CANDIDATE_RECOVERY
		respCR, bodyCR := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+rec.ID.String(), keyA, map[string]any{
			"target_state": "CANDIDATE_RECOVERY",
		})
		if respCR.StatusCode != http.StatusOK {
			t.Fatalf("sample %d -> CANDIDATE_RECOVERY: status=%d body=%s", i, respCR.StatusCode, string(bodyCR))
		}

		// Seed verified BURN_IN rerun_jobs row in recovery_cycle = 1 (passed_iterations = 1 >= burn_in_runs = 1).
		if _, err := sharedEnv.adminPool.Exec(ctx,
			`INSERT INTO rerun_jobs (org_id, repo_id, test_spec_id, quarantine_record_id, mode, status, target_iterations, passed_iterations, failed_iterations, recovery_cycle, ref, completed_at)
			 VALUES ($1, $2, $3, $4, 'BURN_IN', 'PASSED', 1, 1, 0, 1, 'main', now())`,
			orgA.ID, apiRepo, rec.TestSpecID, rec.ID,
		); err != nil {
			t.Fatalf("seed verified burn-in sample %d: %v", i, err)
		}

		// Transition CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE -> HEALTHY
		respPU, bodyPU := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+rec.ID.String(), keyA, map[string]any{
			"target_state": "PROPOSED_UNQUARANTINE",
		})
		if respPU.StatusCode != http.StatusOK {
			t.Fatalf("sample %d -> PROPOSED_UNQUARANTINE: status=%d body=%s", i, respPU.StatusCode, string(bodyPU))
		}
		respH, bodyH := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+rec.ID.String(), keyA, map[string]any{
			"target_state": "HEALTHY",
		})
		if respH.StatusCode != http.StatusOK {
			t.Fatalf("sample %d -> HEALTHY: status=%d body=%s", i, respH.StatusCode, string(bodyH))
		}
	}

	// Retire a 4th spec (QUARANTINED -> RETIRED): must count in quarantines_retired=1, preserve DB history,
	// and NEVER dilute MTTU!
	recRetire := createQ(t, keyA, map[string]any{
		"repo_id":          apiRepo,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Deleted feature spec",
		"identity": map[string]any{
			"suite":      "go-unit",
			"file_path":  "pkg/legacy/old_test.go",
			"test_title": "TestRemovedFeature",
		},
	})
	respRet, bodyRet := doJSONRequest(t, http.MethodPatch, "/api/v1/quarantines/"+recRetire.ID.String(), keyA, map[string]any{
		"target_state": "RETIRED",
	})
	if respRet.StatusCode != http.StatusOK {
		t.Fatalf("retire spec: status=%d body=%s", respRet.StatusCode, string(bodyRet))
	}

	// --- Query Org A Analytics Overview (window = 7 days) ---
	respOv, bodyOv := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?days=7", keyA, nil)
	if respOv.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/overview: status=%d body=%s", respOv.StatusCode, string(bodyOv))
	}

	var ov analyticsOverviewResp
	if err := json.Unmarshal(bodyOv, &ov); err != nil {
		t.Fatalf("unmarshal overview: %v (body=%s)", err, string(bodyOv))
	}

	// 1. Window & dense daily series
	if ov.WindowDays != 7 {
		t.Errorf("window_days = %d, want 7", ov.WindowDays)
	}
	if len(ov.DailySeries) != 7 {
		t.Errorf("len(daily_series) = %d, want 7 dense UTC days", len(ov.DailySeries))
	}

	// 2. CI Noise Saved assertions (strictly Org A, strictly run_type='ci')
	if ov.Summary.CIRunsTotal != 3 {
		t.Errorf("ci_runs_total = %d, want 3", ov.Summary.CIRunsTotal)
	}
	if ov.Summary.CIRunsUnblocked != 1 {
		t.Errorf("ci_runs_unblocked = %d, want 1", ov.Summary.CIRunsUnblocked)
	}
	if ov.Summary.MaskedKnownFailures != 2 {
		t.Errorf("masked_known_failures = %d, want 2 (1 in run 1 + 1 in run 3)", ov.Summary.MaskedKnownFailures)
	}
	if ov.Summary.SkippedByManifestCount != 1 {
		t.Errorf("skipped_by_manifest_count = %d, want 1", ov.Summary.SkippedByManifestCount)
	}
	if ov.Summary.TotalNoiseEventsSaved != 3 {
		t.Errorf("total_noise_events_saved = %d, want 3", ov.Summary.TotalNoiseEventsSaved)
	}
	if ov.Summary.UnquarantinedFailuresCount != 1 {
		t.Errorf("unquarantined_failures_count = %d, want 1", ov.Summary.UnquarantinedFailuresCount)
	}

	// 3. Active Debt, Budgets & Lifecycle assertions
	// Active: recA (webRepo), recB (webRepo), recWithinSLA (apiRepo) = 3
	// Total budget: webRepo(4) + apiRepo(platform default 25) = 29
	expectedBudgetCap := int64(4 + policy.PlatformDefaults().MaxQuarantinedSpecs)
	if ov.Summary.ActiveQuarantines != 3 {
		t.Errorf("active_quarantines = %d, want 3", ov.Summary.ActiveQuarantines)
	}
	if ov.Summary.TotalBudgetCapacity != expectedBudgetCap {
		t.Errorf("total_budget_capacity = %d, want %d", ov.Summary.TotalBudgetCapacity, expectedBudgetCap)
	}
	// Invariant #2 & #10: verify the retired spec's quarantine_records row was preserved (never deleted)
	// via non-superuser app_user inside WithTenantTx under Org A's RLS context.
	ctxA := tenant.WithContext(ctx, tenant.Context{OrgID: orgA.ID, ActorID: "user:org-a", ActorType: tenant.ActorTypeUser})
	var retiredRowStatus string
	if err := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxA,
			`SELECT status FROM quarantine_records WHERE org_id = $1 AND id = $2`,
			orgA.ID, recRetire.ID,
		).Scan(&retiredRowStatus)
	}); err != nil || retiredRowStatus != "RETIRED" {
		t.Errorf("expected preserved RETIRED quarantine_records row under app_user RLS, got status=%q err=%v", retiredRowStatus, err)
	}
	if len(ov.StateBreakdown) != 1 || ov.StateBreakdown[0].Status != "QUARANTINED" || ov.StateBreakdown[0].Count != 3 {
		t.Errorf("state_breakdown = %+v, want [{Status:QUARANTINED Count:3}]", ov.StateBreakdown)
	}
	if ov.Summary.SLABreachedActive != 2 {
		t.Errorf("sla_breached_active = %d, want 2", ov.Summary.SLABreachedActive)
	}
	// Activated: recA, recB, recWithinSLA, 3 MTTU samples, recRetire = 7 (recProposed rejected -> excluded!)
	if ov.Summary.QuarantinesActivated != 7 {
		t.Errorf("quarantines_activated = %d, want 7 (rejected proposal excluded)", ov.Summary.QuarantinesActivated)
	}
	if ov.Summary.QuarantinesUnquarantined != 3 {
		t.Errorf("quarantines_unquarantined = %d, want 3", ov.Summary.QuarantinesUnquarantined)
	}
	if ov.Summary.QuarantinesRetired != 1 {
		t.Errorf("quarantines_retired = %d, want 1", ov.Summary.QuarantinesRetired)
	}

	// 4. MTTU Mean (40.0h) & Median (20.0h) — RETIRED record and rejected proposal must not affect MTTU!
	if ov.Summary.MTTUSampleSize != 3 {
		t.Errorf("mttu_sample_size = %d, want 3", ov.Summary.MTTUSampleSize)
	}
	if ov.Summary.MTTUMeanHours == nil || math.Abs(*ov.Summary.MTTUMeanHours-40.0) > 0.25 {
		t.Errorf("mttu_mean_hours = %v, want ~40.0", ov.Summary.MTTUMeanHours)
	}
	if ov.Summary.MTTUMedianHours == nil || math.Abs(*ov.Summary.MTTUMedianHours-20.0) > 0.25 {
		t.Errorf("mttu_median_hours = %v, want ~20.0", ov.Summary.MTTUMedianHours)
	}

	// 5. Repo budgets breakdown (2 Org A repos only; webRepo should be 2/4 = 50.0% utilization)
	if len(ov.RepoBudgets) != 2 {
		t.Fatalf("len(repo_budgets) = %d, want 2", len(ov.RepoBudgets))
	}
	if ov.RepoBudgets[0].RepoID != webRepo {
		t.Errorf("expected highest-utilization repo first (%s), got %s", webRepo, ov.RepoBudgets[0].RepoID)
	}
	if ov.RepoBudgets[0].ActiveQuarantines != 2 || ov.RepoBudgets[0].MaxQuarantinedSpecs != 4 || ov.RepoBudgets[0].UtilizationPct != 50.0 {
		t.Errorf("webRepo budget = %+v, want active=2 max=4 util=50.0", ov.RepoBudgets[0])
	}
	if ov.RepoBudgets[0].SLABreachedCount != 2 || ov.RepoBudgets[0].CIRunsUnblocked != 1 {
		t.Errorf("webRepo SLA/unblocked = %+v, want breached=2 unblocked=1", ov.RepoBudgets[0])
	}
	if ov.RepoBudgets[1].RepoID != apiRepo || ov.RepoBudgets[1].MTTUMeanHours == nil || math.Abs(*ov.RepoBudgets[1].MTTUMeanHours-40.0) > 0.25 {
		t.Errorf("apiRepo metrics = %+v, want mttu_mean_hours ~40.0", ov.RepoBudgets[1])
	}

	// 6. Team SLA breach heatmap (@acme/checkout has 2 active: 1 within SLA + 1 tier-3 breach; @alice has 1 active: tier-1 breach)
	if len(ov.TeamSLAHeatmap) != 2 {
		t.Fatalf("len(team_sla_heatmap) = %d, want 2 (got %+v)", len(ov.TeamSLAHeatmap), ov.TeamSLAHeatmap)
	}
	teamMap := map[string]int{}
	for idx, row := range ov.TeamSLAHeatmap {
		if row.Team == "@globex-secret-team" {
			t.Fatalf("CROSS-TENANT LEAK: saw Org B team in Org A heatmap")
		}
		teamMap[row.Team] = idx
	}
	checkoutIdx, ok := teamMap["@acme/checkout"]
	if !ok {
		t.Fatalf("expected @acme/checkout in team_sla_heatmap, got %+v", ov.TeamSLAHeatmap)
	}
	checkoutRow := ov.TeamSLAHeatmap[checkoutIdx]
	if checkoutRow.ActiveTotal != 2 || checkoutRow.WithinSLA != 1 || checkoutRow.BreachedTier3 != 1 || checkoutRow.BreachedTotal != 1 {
		t.Errorf("@acme/checkout heatmap row = %+v, want active=2 within=1 tier3=1 breached=1", checkoutRow)
	}
	if checkoutRow.OldestOverdueHours == nil || math.Abs(*checkoutRow.OldestOverdueHours-130.0) > 0.5 {
		t.Errorf("@acme/checkout oldest_overdue_hours = %v, want ~130.0", checkoutRow.OldestOverdueHours)
	}
	aliceIdx, ok := teamMap["@alice"]
	if !ok {
		t.Fatalf("expected @alice in team_sla_heatmap, got %+v", ov.TeamSLAHeatmap)
	}
	aliceRow := ov.TeamSLAHeatmap[aliceIdx]
	if aliceRow.ActiveTotal != 1 || aliceRow.WithinSLA != 0 || aliceRow.BreachedTier1 != 1 || aliceRow.BreachedTotal != 1 {
		t.Errorf("@alice heatmap row = %+v, want active=1 within=0 tier1=1 breached=1", aliceRow)
	}
	if aliceRow.OldestOverdueHours == nil || math.Abs(*aliceRow.OldestOverdueHours-5.0) > 0.5 {
		t.Errorf("@alice oldest_overdue_hours = %v, want ~5.0", aliceRow.OldestOverdueHours)
	}

	// 7. Repo filter (?repo_id=webRepo) narrows every section strictly to webRepo
	respWeb, bodyWeb := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?days=7&repo_id="+webRepo.String(), keyA, nil)
	if respWeb.StatusCode != http.StatusOK {
		t.Fatalf("GET analytics filtered by webRepo: status=%d body=%s", respWeb.StatusCode, string(bodyWeb))
	}
	var ovWeb analyticsOverviewResp
	if err := json.Unmarshal(bodyWeb, &ovWeb); err != nil {
		t.Fatalf("unmarshal webRepo overview: %v", err)
	}
	if ovWeb.Summary.ActiveQuarantines != 2 || ovWeb.Summary.TotalBudgetCapacity != 4 || ovWeb.Summary.QuarantinesUnquarantined != 0 || ovWeb.Summary.MTTUMeanHours != nil {
		t.Errorf("webRepo filtered summary = %+v, want active=2 cap=4 unquarantined=0 mttu=nil", ovWeb.Summary)
	}
	if len(ovWeb.RepoBudgets) != 1 || ovWeb.RepoBudgets[0].RepoID != webRepo {
		t.Errorf("webRepo filtered repo_budgets = %+v, want single webRepo entry", ovWeb.RepoBudgets)
	}
}

func TestAnalyticsOverview_CrossTenantRLSAndRepoKeyIsolation(t *testing.T) {
	ctx := context.Background()
	orgA := seedOrg(t, "analytics-rls-a")
	orgB := seedOrg(t, "analytics-rls-b")

	repoA1 := seedRepo(t, orgA.ID, "acme/alpha")
	repoA2 := seedRepo(t, orgA.ID, "acme/beta")
	repoB1 := seedRepo(t, orgB.ID, "globex/omega")

	_, keyAOrg := seedAPIKey(t, orgA.ID, nil, "org-a-read", "user", []string{quarantine.ScopeQuarantineRead, quarantine.ScopeRunsIngest})
	_, keyARepo1 := seedAPIKey(t, orgA.ID, &repoA1, "org-a-repo1-read", "ci", []string{quarantine.ScopeQuarantineRead, quarantine.ScopeRunsIngest})
	_, keyANoScope := seedAPIKey(t, orgA.ID, nil, "org-a-noscope", "ci", []string{"repos:read"})
	_, keyBOrg := seedAPIKey(t, orgB.ID, nil, "org-b-full", "user", []string{quarantine.ScopeQuarantineRead, quarantine.ScopeRunsIngest})

	// Ingest CI runs in repoA1, repoA2, and repoB1 to populate analytics_daily_repo_metrics across both orgs.
	for _, item := range []struct {
		key    string
		repoID uuid.UUID
	}{
		{keyAOrg, repoA1},
		{keyAOrg, repoA2},
		{keyBOrg, repoB1},
	} {
		resp, body := doJSONRequest(t, http.MethodPost, "/api/v1/ingest/runs", item.key, map[string]any{
			"repo_id":  item.repoID,
			"run_type": "ci",
			"branch":   "main",
			"observations": []map[string]any{
				{
					"suite":       "unit",
					"file_path":   "tests/smoke.spec.ts",
					"test_title":  "passes",
					"raw_outcome": "passed",
				},
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("seed run for %s: status=%d body=%s", item.repoID, resp.StatusCode, string(body))
		}
	}

	// 1. Direct RLS proof on analytics_daily_repo_metrics without WHERE org_id clause.
	ctxA := tenant.WithContext(ctx, tenant.Context{OrgID: orgA.ID, ActorID: "user:a", ActorType: tenant.ActorTypeUser})
	if err := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctxA, `SELECT org_id, repo_id FROM analytics_daily_repo_metrics`)
		if err != nil {
			return err
		}
		defer rows.Close()
		seen := map[uuid.UUID]bool{}
		for rows.Next() {
			var rowOrgID, rowRepoID uuid.UUID
			if err := rows.Scan(&rowOrgID, &rowRepoID); err != nil {
				return err
			}
			if rowOrgID != orgA.ID {
				t.Errorf("RLS LEAK on analytics_daily_repo_metrics: got org %s inside org %s tx", rowOrgID, orgA.ID)
			}
			seen[rowRepoID] = true
		}
		if len(seen) != 2 || !seen[repoA1] || !seen[repoA2] || seen[repoB1] {
			t.Errorf("expected exactly Org A repos (%s, %s), got %v", repoA1, repoA2, seen)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("WithTenantTx RLS check: %v", err)
	}

	// 2. Org A requesting Org B's repo_id fails closed with 404.
	respCross, _ := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?repo_id="+repoB1.String(), keyAOrg, nil)
	if respCross.StatusCode != http.StatusNotFound {
		t.Errorf("cross-tenant repo_id status = %d, want 404", respCross.StatusCode)
	}

	// 3. Repo-scoped API key (repoA1) automatically pins analytics strictly to repoA1.
	respScoped, bodyScoped := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview", keyARepo1, nil)
	if respScoped.StatusCode != http.StatusOK {
		t.Fatalf("repo-scoped analytics status = %d body=%s", respScoped.StatusCode, string(bodyScoped))
	}
	var ovScoped analyticsOverviewResp
	if err := json.Unmarshal(bodyScoped, &ovScoped); err != nil {
		t.Fatalf("unmarshal scoped overview: %v", err)
	}
	if ovScoped.Summary.CIRunsTotal != 1 || len(ovScoped.RepoBudgets) != 1 || ovScoped.RepoBudgets[0].RepoID != repoA1 {
		t.Errorf("repo-scoped analytics leaked sibling repo: summary=%+v budgets=%+v", ovScoped.Summary, ovScoped.RepoBudgets)
	}

	// 4. Repo-scoped API key requesting sibling repoA2 fails closed with 403.
	respSibling, _ := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?repo_id="+repoA2.String(), keyARepo1, nil)
	if respSibling.StatusCode != http.StatusForbidden {
		t.Errorf("repo-scoped key requesting sibling repo status = %d, want 403", respSibling.StatusCode)
	}

	// 5. Missing quarantine:read scope returns 403.
	respNoScope, _ := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview", keyANoScope, nil)
	if respNoScope.StatusCode != http.StatusForbidden {
		t.Errorf("missing quarantine:read scope status = %d, want 403", respNoScope.StatusCode)
	}

	// 6. Invalid query params return 400.
	for _, badQuery := range []string{"?days=0", "?days=366", "?days=abc", "?repo_id=not-a-uuid"} {
		respBad, _ := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview"+badQuery, keyAOrg, nil)
		if respBad.StatusCode != http.StatusBadRequest {
			t.Errorf("GET /api/v1/analytics/overview%s status = %d, want 400", badQuery, respBad.StatusCode)
		}
	}
}

func TestAnalyticsRollupReconcile_IdempotentAndRequiresBypassRLS(t *testing.T) {
	ctx := context.Background()
	org := seedOrg(t, "analytics-reconcile")
	repo := seedRepo(t, org.ID, "acme/reconcile-app")
	_, key := seedAPIKey(t, org.ID, nil, "reconcile-read", "user", []string{quarantine.ScopeQuarantineRead})

	// 1. Non-superuser app_user MUST NOT be allowed to execute reconcile_analytics_daily_repo_metrics.
	ctxOrg := tenant.WithContext(ctx, tenant.Context{OrgID: org.ID, ActorID: "user:reconcile", ActorType: tenant.ActorTypeUser})
	err := tenant.WithTenantTx(ctxOrg, sharedEnv.appPool, func(tx pgx.Tx) error {
		var rows int64
		return tx.QueryRow(ctxOrg, `SELECT reconcile_analytics_daily_repo_metrics(NULL, NULL)`).Scan(&rows)
	})
	if err == nil {
		t.Fatalf("expected app_user to be denied EXECUTE on reconcile_analytics_daily_repo_metrics")
	}

	// 2. Simulate a pre-3C rolling-deploy writer committing a raw organic CI run without updating
	// analytics_daily_repo_metrics, then reconcile idempotently as admin role (with BYPASSRLS).
	if _, err := sharedEnv.adminPool.Exec(ctx,
		`INSERT INTO test_runs (org_id, repo_id, run_type, branch, ci_verdict, resolved_policy)
		 VALUES ($1, $2, 'ci', 'main', 'pass', '{}'::jsonb)`,
		org.ID, repo,
	); err != nil {
		t.Fatalf("seed raw pre-3C test_run: %v", err)
	}

	today := time.Now().UTC().Format("2006-01-02")
	for pass := 1; pass <= 2; pass++ {
		var reconciled int64
		if err := sharedEnv.adminPool.QueryRow(ctx,
			`SELECT reconcile_analytics_daily_repo_metrics($1::date, $1::date)`,
			today,
		).Scan(&reconciled); err != nil {
			t.Fatalf("reconcile pass %d failed: %v", pass, err)
		}
	}

	resp, body := doJSONRequest(t, http.MethodGet, "/api/v1/analytics/overview?days=7&repo_id="+repo.String(), key, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET analytics after reconcile: status=%d body=%s", resp.StatusCode, string(body))
	}
	var ov analyticsOverviewResp
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	// Running reconcile twice must produce exact count 1 (zero double-counting).
	if ov.Summary.CIRunsTotal != 1 {
		t.Errorf("ci_runs_total after 2x reconcile = %d, want 1", ov.Summary.CIRunsTotal)
	}
}

func createQ(t *testing.T, bearer string, body map[string]any) struct {
	ID         uuid.UUID `json:"id"`
	TestSpecID uuid.UUID `json:"test_spec_id"`
} {
	t.Helper()
	resp, raw := doJSONRequest(t, http.MethodPost, "/api/v1/quarantines", bearer, body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/quarantines status=%d body=%s", resp.StatusCode, string(raw))
	}
	var out struct {
		ID         uuid.UUID `json:"id"`
		TestSpecID uuid.UUID `json:"test_spec_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal quarantine create: %v", err)
	}
	return out
}
