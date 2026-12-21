package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

func TestBuildCheckRunPayload_SeparatesBlockingAndCollapsedMaskedFlakes(t *testing.T) {
	mv := "mv1_abcdef123456"
	hash := "sha256_abc"
	resp := &IngestRunResponse{
		RunID:           uuid.New(),
		RepoID:          uuid.New(),
		CIVerdict:       VerdictFail,
		ManifestVersion: &mv,
		PolicyOverridesActive: PolicyOverridesSummary{
			NonDefaultKeys: []string{"burn_in_runs", "drift_blocks_ci"},
			ConfigRevision: "repo:acme/web",
		},
		Summary: IngestRunSummary{
			Total:                 4,
			Passed:                1,
			SkippedByManifest:     1,
			QuarantinedKnown:      1,
			UnquarantinedFailures: 1,
		},
		Results: []IngestResultItem{
			{
				FilePath:         "tests/home.spec.ts",
				CanonicalName:    "Home > loads",
				VariantKey:       "chromium",
				RawOutcome:       "passed",
				EffectiveOutcome: EffectivePassed,
				SpecState:        "HEALTHY",
			},
			{
				FilePath:         "tests/checkout.spec.ts",
				CanonicalName:    "Checkout > flaky modal",
				VariantKey:       "chromium",
				RawOutcome:       "failed",
				EffectiveOutcome: EffectiveQuarKnown,
				StructuralHash:   &hash,
				SpecState:        "QUARANTINED",
			},
			{
				FilePath:         "tests/billing.spec.ts",
				CanonicalName:    "Billing > charges card",
				VariantKey:       "chromium",
				RawOutcome:       "failed",
				EffectiveOutcome: EffectiveUnquarFail,
				StructuralHash:   &hash,
				SpecState:        "HEALTHY",
			},
			{
				FilePath:         "tests/legacy.spec.ts",
				CanonicalName:    "Legacy > slow export",
				VariantKey:       "*",
				RawOutcome:       "skipped_by_manifest",
				EffectiveOutcome: EffectiveSkippedMan,
				SpecState:        "QUARANTINED",
			},
		},
	}

	observations := []report.TestObservation{
		{FilePath: "tests/home.spec.ts", TestTitle: "loads", RawOutcome: report.OutcomePassed},
		{
			FilePath:     "tests/checkout.spec.ts",
			TestTitle:    "flaky modal",
			RawOutcome:   report.OutcomeFailed,
			ErrorMessage: "TimeoutError: locator('.modal') timed out",
		},
		{
			FilePath:     "tests/billing.spec.ts",
			TestTitle:    "charges card",
			RawOutcome:   report.OutcomeFailed,
			ErrorMessage: "ExpectError: expected 200 received 500",
			StackTrace:   "Error: expected 200\n    at tests/billing.spec.ts:42:13",
		},
		{FilePath: "tests/legacy.spec.ts", TestTitle: "slow export", RawOutcome: report.OutcomeSkippedByManifest},
	}

	payload := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "deadbeef1234567890",
		CheckName:    "Quarantine Guard",
		DashboardURL: "https://app.quarantine.dev",
	}, resp, observations)

	if payload.Conclusion != "failure" {
		t.Fatalf("conclusion = %q, want failure", payload.Conclusion)
	}
	if payload.Status != "completed" {
		t.Fatalf("status = %q, want completed", payload.Status)
	}
	// Blocking failures MUST appear as failure annotations with line extracted from stack trace.
	if len(payload.Output.Annotations) != 1 {
		t.Fatalf("expected exactly 1 annotation (blocking failure only, no noisy masked flake annotations), got %d: %#v",
			len(payload.Output.Annotations), payload.Output.Annotations)
	}
	ann := payload.Output.Annotations[0]
	if ann.AnnotationLevel != "failure" || ann.Path != "tests/billing.spec.ts" || ann.StartLine != 42 {
		t.Fatalf("unexpected blocking annotation: %#v", ann)
	}
	// Masked flakes MUST be inside a collapsible <details> section in Output.Text.
	if !strings.Contains(payload.Output.Text, "<details>") || !strings.Contains(payload.Output.Text, "Checkout > flaky modal") {
		t.Fatalf("expected collapsed <details> masked-flake section in output.text, got:\n%s", payload.Output.Text)
	}
	// Active policy overrides MUST be surfaced in the summary.
	if !strings.Contains(payload.Output.Summary, "burn_in_runs") || !strings.Contains(payload.Output.Summary, "drift_blocks_ci") {
		t.Fatalf("expected active policy overrides in summary, got:\n%s", payload.Output.Summary)
	}
	// Skipped-by-manifest manifest_version MUST be surfaced.
	if !strings.Contains(payload.Output.Text, "mv1_abcdef123456") {
		t.Fatalf("expected manifest_version in output.text, got:\n%s", payload.Output.Text)
	}
}

func TestPublishCheckRun_PostsToGitHubAndReturnsID(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody CheckRunPayload

	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode check run body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 987654})
	}))
	defer ghStub.Close()

	resp := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictPass,
		Summary:   IngestRunSummary{Total: 2, Passed: 1, QuarantinedKnown: 1},
		Results: []IngestResultItem{
			{FilePath: "tests/a.spec.ts", CanonicalName: "A > passes", EffectiveOutcome: EffectivePassed},
			{FilePath: "tests/b.spec.ts", CanonicalName: "B > known flake", EffectiveOutcome: EffectiveQuarKnown},
		},
	}

	id, err := PublishCheckRun(context.Background(), ghStub.Client(), GitHubChecksConfig{
		Enabled:    true,
		APIURL:     ghStub.URL,
		Token:      "ghs_test_token",
		Repository: "acme/web",
		HeadSHA:    "abc1234",
		CheckName:  "Quarantine Guard",
	}, resp, nil)
	if err != nil {
		t.Fatalf("PublishCheckRun returned error: %v", err)
	}
	if id != 987654 {
		t.Fatalf("check run id = %d, want 987654", id)
	}
	if gotAuth != "Bearer ghs_test_token" {
		t.Fatalf("auth header = %q, want Bearer ghs_test_token", gotAuth)
	}
	if gotPath != "/repos/acme/web/check-runs" {
		t.Fatalf("path = %q, want /repos/acme/web/check-runs", gotPath)
	}
	if gotBody.Conclusion != "success" {
		t.Fatalf("conclusion = %q, want success", gotBody.Conclusion)
	}
}
