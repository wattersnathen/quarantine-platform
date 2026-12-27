package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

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
	if len(payload.Output.Annotations) != 1 {
		t.Fatalf("expected exactly 1 annotation (blocking failure only), got %d: %#v",
			len(payload.Output.Annotations), payload.Output.Annotations)
	}
	ann := payload.Output.Annotations[0]
	if ann.AnnotationLevel != "failure" || ann.Path != "tests/billing.spec.ts" || ann.StartLine != 42 {
		t.Fatalf("unexpected blocking annotation: %#v", ann)
	}
	if !strings.Contains(payload.Output.Text, "<details>") || !strings.Contains(payload.Output.Text, "Checkout > flaky modal") {
		t.Fatalf("expected collapsed <details> masked-flake section in output.text, got:\n%s", payload.Output.Text)
	}
	if !strings.Contains(payload.Output.Summary, "burn_in_runs") || !strings.Contains(payload.Output.Summary, "drift_blocks_ci") {
		t.Fatalf("expected active policy overrides in summary, got:\n%s", payload.Output.Summary)
	}
	if !strings.Contains(payload.Output.Text, "mv1_abcdef123456") {
		t.Fatalf("expected manifest_version in output.text, got:\n%s", payload.Output.Text)
	}
}

func TestBuildCheckRunPayload_BoundsSummaryAndTextToGitHubLimit(t *testing.T) {
	results := make([]IngestResultItem, 0, 1200)
	obs := make([]report.TestObservation, 0, 1200)
	for i := 0; i < 600; i++ {
		results = append(results, IngestResultItem{
			FilePath:         fmt.Sprintf("tests/suite/blocking_%04d.spec.ts", i),
			CanonicalName:    fmt.Sprintf("Blocking Suite %04d > fails with a very long descriptive title %s", i, strings.Repeat("x", 80)),
			VariantKey:       "chromium",
			EffectiveOutcome: EffectiveUnquarFail,
		})
		obs = append(obs, report.TestObservation{
			FilePath:     fmt.Sprintf("tests/suite/blocking_%04d.spec.ts", i),
			TestTitle:    fmt.Sprintf("fails %04d", i),
			ErrorMessage: strings.Repeat("E", 160),
		})
		results = append(results, IngestResultItem{
			FilePath:         fmt.Sprintf("tests/suite/masked_%04d.spec.ts", i),
			CanonicalName:    fmt.Sprintf("Masked Suite %04d > known flake with long descriptive title %s", i, strings.Repeat("y", 80)),
			VariantKey:       "chromium",
			EffectiveOutcome: EffectiveQuarKnown,
		})
		obs = append(obs, report.TestObservation{
			FilePath:     fmt.Sprintf("tests/suite/masked_%04d.spec.ts", i),
			TestTitle:    fmt.Sprintf("masked %04d", i),
			ErrorMessage: strings.Repeat("M", 160),
		})
	}

	resp := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictFail,
		Summary:   IngestRunSummary{Total: 1200, UnquarantinedFailures: 600, QuarantinedKnown: 600},
		Results:   results,
	}

	payload := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "abc123",
		DashboardURL: "https://app.quarantine.dev",
	}, resp, obs)

	if utf8.RuneCountInString(payload.Output.Summary) > maxGitHubCheckFieldChars {
		t.Fatalf("summary length %d exceeds GitHub limit %d", utf8.RuneCountInString(payload.Output.Summary), maxGitHubCheckFieldChars)
	}
	if utf8.RuneCountInString(payload.Output.Text) > maxGitHubCheckFieldChars {
		t.Fatalf("text length %d exceeds GitHub limit %d", utf8.RuneCountInString(payload.Output.Text), maxGitHubCheckFieldChars)
	}
	if !strings.Contains(payload.Output.Summary, "Truncated") || !strings.Contains(payload.Output.Text, "Truncated") {
		t.Fatalf("expected truncation notice in both bounded fields")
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

func TestPublishCheckRun_RejectsMissingOrInvalidIDAndPlaintextRemote(t *testing.T) {
	resp := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictPass,
		Summary:   IngestRunSummary{Total: 1, Passed: 1},
	}

	// Plaintext non-loopback GitHub URL must be rejected.
	if _, err := PublishCheckRun(context.Background(), nil, GitHubChecksConfig{
		Enabled:    true,
		APIURL:     "http://api.github.com",
		Token:      "ghs_secret",
		Repository: "acme/web",
		HeadSHA:    "abc",
	}, resp, nil); err == nil {
		t.Fatalf("expected plaintext non-loopback GitHub API URL to be rejected")
	}

	// HTTP 201 with {} or invalid JSON must return an error.
	for _, body := range []string{`{}`, `{"id":0}`, `not-json`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(body))
		}))
		_, err := PublishCheckRun(context.Background(), srv.Client(), GitHubChecksConfig{
			Enabled:    true,
			APIURL:     srv.URL,
			Token:      "ghs_secret",
			Repository: "acme/web",
			HeadSHA:    "abc",
		}, resp, nil)
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for invalid check-run response %q", body)
		}
	}
}

func TestPublishCheckRun_MultiBatchCreatesInProgressAndCompletesOnFinalPatch(t *testing.T) {
	type recordedReq struct {
		Method     string
		Path       string
		Status     string
		Conclusion string
		AnnCount   int
	}
	var mu sync.Mutex
	var reqs []recordedReq

	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Status     string         `json:"status"`
			Conclusion string         `json:"conclusion"`
			Output     CheckRunOutput `json:"output"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		reqs = append(reqs, recordedReq{
			Method:     r.Method,
			Path:       r.URL.Path,
			Status:     body.Status,
			Conclusion: body.Conclusion,
			AnnCount:   len(body.Output.Annotations),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 777})
	}))
	defer ghStub.Close()

	results := make([]IngestResultItem, 0, 65)
	for i := 0; i < 65; i++ {
		results = append(results, IngestResultItem{
			FilePath:         "tests/many.spec.ts",
			CanonicalName:    fmt.Sprintf("Many > failure %02d", i),
			EffectiveOutcome: EffectiveUnquarFail,
		})
	}
	resp := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictFail,
		Summary:   IngestRunSummary{Total: 65, UnquarantinedFailures: 65},
		Results:   results,
	}

	id, err := PublishCheckRun(context.Background(), ghStub.Client(), GitHubChecksConfig{
		Enabled:    true,
		APIURL:     ghStub.URL,
		Token:      "ghs_stub",
		Repository: "acme/web",
		HeadSHA:    "abc123",
	}, resp, nil)
	if err != nil {
		t.Fatalf("PublishCheckRun failed: %v", err)
	}
	if id != 777 {
		t.Fatalf("id = %d, want 777", id)
	}
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests (POST + PATCH), got %d: %#v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodPost || reqs[0].Status != "in_progress" || reqs[0].Conclusion != "" || reqs[0].AnnCount != 50 {
		t.Fatalf("unexpected initial POST: %#v", reqs[0])
	}
	if reqs[1].Method != http.MethodPatch || reqs[1].Path != "/repos/acme/web/check-runs/777" || reqs[1].Status != "completed" || reqs[1].Conclusion != "failure" || reqs[1].AnnCount != 15 {
		t.Fatalf("unexpected final PATCH: %#v", reqs[1])
	}
}

func TestBuildCheckRunPayload_DashboardDeepLinksUseRealWebRoutes(t *testing.T) {
	specID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	driftSpecID := uuid.MustParse("66666666-7777-8888-9999-aaaaaaaaaaaa")

	// 1. Single blocking failure -> /specs/{spec_id} + per-spec inspect link (never /runs/).
	singleBlocking := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictFail,
		Summary:   IngestRunSummary{Total: 1, UnquarantinedFailures: 1},
		Results: []IngestResultItem{
			{
				TestSpecID:       specID,
				FilePath:         "tests/flaky.spec.ts",
				CanonicalName:    "Checkout > flaky submit",
				EffectiveOutcome: EffectiveUnquarFail,
			},
		},
	}
	p1 := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "abc123",
		DashboardURL: "https://app.quarantine.dev/",
	}, singleBlocking, nil)

	wantSingleURL := "https://app.quarantine.dev/specs/" + specID.String()
	if p1.DetailsURL != wantSingleURL {
		t.Fatalf("single blocking DetailsURL = %q, want %q", p1.DetailsURL, wantSingleURL)
	}
	if strings.Contains(p1.Output.Summary, "/runs/") {
		t.Fatalf("summary must not link to non-existent /runs/ route:\n%s", p1.Output.Summary)
	}
	if !strings.Contains(p1.Output.Summary, wantSingleURL) {
		t.Fatalf("summary missing spec deep link %q:\n%s", wantSingleURL, p1.Output.Summary)
	}

	// 2. Drift warnings with zero blocking failures -> /drift + per-spec inspect link in details.
	driftOnly := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictPass,
		Summary:   IngestRunSummary{Total: 1, QuarantinedDrift: 1},
		Results: []IngestResultItem{
			{
				TestSpecID:       driftSpecID,
				FilePath:         "tests/flaky.spec.ts",
				CanonicalName:    "Checkout > drifted",
				EffectiveOutcome: EffectiveQuarDrift,
			},
		},
	}
	p2 := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "abc123",
		DashboardURL: "https://app.quarantine.dev",
	}, driftOnly, nil)
	if p2.DetailsURL != "https://app.quarantine.dev/drift" {
		t.Fatalf("drift-only DetailsURL = %q, want https://app.quarantine.dev/drift", p2.DetailsURL)
	}
	if !strings.Contains(p2.Output.Text, "https://app.quarantine.dev/specs/"+driftSpecID.String()) {
		t.Fatalf("drift details missing per-spec link:\n%s", p2.Output.Text)
	}

	// 3. Clean pass -> /specs; unsafe/non-HTTPS remote dashboard URL is omitted.
	cleanPass := &IngestRunResponse{
		RunID:     uuid.New(),
		RepoID:    uuid.New(),
		CIVerdict: VerdictPass,
		Summary:   IngestRunSummary{Total: 1, Passed: 1},
		Results:   []IngestResultItem{{FilePath: "tests/ok.spec.ts", CanonicalName: "ok", EffectiveOutcome: EffectivePassed}},
	}
	p3 := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "abc123",
		DashboardURL: "http://localhost:3000",
	}, cleanPass, nil)
	if p3.DetailsURL != "http://localhost:3000/specs" {
		t.Fatalf("clean pass DetailsURL = %q, want http://localhost:3000/specs", p3.DetailsURL)
	}

	for _, badURL := range []string{
		"javascript:alert(1)",
		"http://app.quarantine.dev",
		"https://:443",
		"https://app.quarantine.dev?",
		"https://app.quarantine.dev#",
		"https://app.quarantine.dev/<script>",
		"https://app.quarantine.dev/path[1]",
	} {
		pUnsafe := BuildCheckRunPayload(GitHubChecksConfig{
			Enabled:      true,
			Repository:   "acme/web",
			HeadSHA:      "abc123",
			DashboardURL: badURL,
		}, cleanPass, nil)
		if pUnsafe.DetailsURL != "" {
			t.Fatalf("unsafe dashboard URL %q must be rejected, got %q", badURL, pUnsafe.DetailsURL)
		}
	}
}
