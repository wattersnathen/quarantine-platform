package runner

import (
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

func TestSplitCanonicalName(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantDesc  []string
		wantTitle string
	}{
		{
			name:      "top-level spec without describe",
			input:     "loads homepage",
			wantDesc:  nil,
			wantTitle: "loads homepage",
		},
		{
			name:      "single describe block",
			input:     "Checkout > completes payment",
			wantDesc:  []string{"Checkout"},
			wantTitle: "completes payment",
		},
		{
			name:      "nested describe blocks",
			input:     "Checkout > Coupon > applies [beta] ($10) discount",
			wantDesc:  []string{"Checkout", "Coupon"},
			wantTitle: "applies [beta] ($10) discount",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desc, title := SplitCanonicalName(tc.input)
			if title != tc.wantTitle {
				t.Fatalf("title = %q, want %q", title, tc.wantTitle)
			}
			if len(desc) != len(tc.wantDesc) {
				t.Fatalf("desc = %#v, want %#v", desc, tc.wantDesc)
			}
			for i := range desc {
				if desc[i] != tc.wantDesc[i] {
					t.Fatalf("desc[%d] = %q, want %q", i, desc[i], tc.wantDesc[i])
				}
			}
		})
	}
}

func TestPlanPlaywrightDiscoverySkip_EscapesAndMatchesExactPathOnly(t *testing.T) {
	items := []ManifestItem{
		{
			QuarantineRecordID: uuid.New(),
			TestSpecID:         uuid.New(),
			Suite:              "web-e2e",
			FilePath:           "tests/a/checkout.spec.ts",
			DescribeHierarchy:  []string{"Checkout"},
			TestTitle:          "applies [beta] ($10+) coupon",
			CanonicalName:      "Checkout > applies [beta] ($10+) coupon",
			VariantKey:         "*",
			EnforcementMode:    "skip",
		},
		{
			// Different suite must be ignored.
			QuarantineRecordID: uuid.New(),
			TestSpecID:         uuid.New(),
			Suite:              "api-e2e",
			FilePath:           "tests/api.spec.ts",
			DescribeHierarchy:  []string{"API"},
			TestTitle:          "health",
			CanonicalName:      "API > health",
			VariantKey:         "*",
			EnforcementMode:    "skip",
		},
		{
			// soft_fail items must NEVER be excluded at discovery time.
			QuarantineRecordID: uuid.New(),
			TestSpecID:         uuid.New(),
			Suite:              "web-e2e",
			FilePath:           "tests/login.spec.ts",
			DescribeHierarchy:  []string{"Auth"},
			TestTitle:          "retries login",
			CanonicalName:      "Auth > retries login",
			VariantKey:         "*",
			EnforcementMode:    "soft_fail",
		},
	}

	cmd := []string{"npx", "playwright", "test", "--reporter=json"}
	plan := PlanPlaywrightDiscoverySkip(cmd, "web-e2e", items)

	if len(plan.ExcludedItems) != 1 {
		t.Fatalf("expected 1 excluded item, got %d (%#v)", len(plan.ExcludedItems), plan.ExcludedItems)
	}
	if plan.GrepInvertExpr == "" {
		t.Fatalf("expected non-empty GrepInvertExpr")
	}

	re, err := regexp.Compile(plan.GrepInvertExpr)
	if err != nil {
		t.Fatalf("compiled grep-invert regex is invalid: %v (expr=%q)", err, plan.GrepInvertExpr)
	}
	// Exact path + untagged, describe-tagged, and test-tagged variants MUST match.
	if !re.MatchString("tests/a/checkout.spec.ts Checkout applies [beta] ($10+) coupon") {
		t.Fatalf("grep-invert regex %q did not match exact Playwright title path", plan.GrepInvertExpr)
	}
	if !re.MatchString("tests/a/checkout.spec.ts Checkout @smoke applies [beta] ($10+) coupon @checkout") {
		t.Fatalf("grep-invert regex %q did not match describe-level and test-level @tags", plan.GrepInvertExpr)
	}
	// Another file sharing the same basename MUST NOT be excluded!
	if re.MatchString("tests/b/checkout.spec.ts Checkout applies [beta] ($10+) coupon") {
		t.Fatalf("grep-invert regex %q accidentally matched distinct file tests/b/checkout.spec.ts", plan.GrepInvertExpr)
	}
	if re.MatchString("checkout.spec.ts Checkout applies [beta] ($10+) coupon") {
		t.Fatalf("grep-invert regex %q accidentally matched bare basename checkout.spec.ts", plan.GrepInvertExpr)
	}
	if re.MatchString("tests/a/checkout.spec.ts Checkout completes normal payment") {
		t.Fatalf("grep-invert regex %q unexpectedly matched an unrelated test", plan.GrepInvertExpr)
	}
}

func TestPlanPlaywrightDiscoverySkip_StructuredIdentityWithDelimiterInTitle(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/math.spec.ts",
			DescribeHierarchy: []string{},
			TestTitle:         "A > B",
			CanonicalName:     "A > B",
			VariantKey:        "*",
			EnforcementMode:   "skip",
		},
	}

	cmd := []string{"npx", "playwright", "test", "--reporter=json"}
	plan := PlanPlaywrightDiscoverySkip(cmd, "web-e2e", items)
	if len(plan.ExcludedItems) != 1 {
		t.Fatalf("expected 1 excluded item, got %d", len(plan.ExcludedItems))
	}

	re, err := regexp.Compile(plan.GrepInvertExpr)
	if err != nil {
		t.Fatalf("invalid regex: %v", err)
	}
	if !re.MatchString("tests/math.spec.ts A > B") {
		t.Fatalf("regex %q failed to match top-level title literally containing ' > '", plan.GrepInvertExpr)
	}
	if re.MatchString("tests/math.spec.ts A B") {
		t.Fatalf("regex %q erroneously matched nested describe 'A' / test 'B'", plan.GrepInvertExpr)
	}

	synth := SynthesizeSkippedObservations(plan.ExcludedItems, nil)
	if len(synth) != 1 || len(synth[0].DescribeHierarchy) != 0 || synth[0].TestTitle != "A > B" {
		t.Fatalf("synthesized observation corrupted structured identity: %#v", synth)
	}
}

func TestPlanPlaywrightDiscoverySkip_MergesExistingGrepInvert(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/checkout.spec.ts",
			DescribeHierarchy: []string{"Checkout"},
			TestTitle:         "flaky payment",
			CanonicalName:     "Checkout > flaky payment",
			VariantKey:        "*",
			EnforcementMode:   "skip",
		},
	}

	cmd := []string{"npx", "playwright", "test", "--grep-invert", "@manual", "--reporter=json"}
	plan := PlanPlaywrightDiscoverySkip(cmd, "web-e2e", items)

	if len(plan.ExcludedItems) != 1 {
		t.Fatalf("expected 1 excluded item, got %d", len(plan.ExcludedItems))
	}

	count := 0
	var expr string
	for i := 0; i < len(plan.Command); i++ {
		if plan.Command[i] == "--grep-invert" && i+1 < len(plan.Command) {
			count++
			expr = plan.Command[i+1]
		} else if strings.HasPrefix(plan.Command[i], "--grep-invert=") {
			count++
			expr = strings.TrimPrefix(plan.Command[i], "--grep-invert=")
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 merged --grep-invert flag, got %d in %#v", count, plan.Command)
	}

	re, err := regexp.Compile(expr)
	if err != nil {
		t.Fatalf("invalid merged regex %q: %v", expr, err)
	}
	if !re.MatchString("tests/admin.spec.ts @manual check") {
		t.Fatalf("merged regex %q dropped existing @manual pattern", expr)
	}
	if !re.MatchString("tests/checkout.spec.ts Checkout flaky payment") {
		t.Fatalf("merged regex %q missed quarantined spec pattern", expr)
	}
}

func TestPlanPlaywrightDiscoverySkip_ProjectScopingAndVariadicProjects(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/checkout.spec.ts",
			DescribeHierarchy: []string{"Checkout"},
			TestTitle:         "webkit only flake",
			CanonicalName:     "Checkout > webkit only flake",
			VariantKey:        "webkit",
			EnforcementMode:   "skip",
		},
	}

	// Multi-project command (no --project flag): must NOT over-exclude chromium/firefox.
	multiPlan := PlanPlaywrightDiscoverySkip([]string{"npx", "playwright", "test", "--reporter=json"}, "web-e2e", items)
	if len(multiPlan.ExcludedItems) != 0 || len(multiPlan.DeferredItems) != 1 {
		t.Fatalf("expected 0 excluded / 1 deferred for default multi-project run, got %d/%d",
			len(multiPlan.ExcludedItems), len(multiPlan.DeferredItems))
	}

	// Variadic "--project webkit chromium" MUST be recognized as multi-project and deferred!
	variadicPlan := PlanPlaywrightDiscoverySkip([]string{"npx", "playwright", "test", "--project", "webkit", "chromium", "--reporter=json"}, "web-e2e", items)
	if len(variadicPlan.ExcludedItems) != 0 || len(variadicPlan.DeferredItems) != 1 {
		t.Fatalf("expected 0 excluded / 1 deferred for variadic --project webkit chromium, got %d/%d",
			len(variadicPlan.ExcludedItems), len(variadicPlan.DeferredItems))
	}

	// Single-project command targeting webkit: safe to exclude at discovery time!
	singlePlan := PlanPlaywrightDiscoverySkip([]string{"npx", "playwright", "test", "--project=webkit", "--reporter=json"}, "web-e2e", items)
	if len(singlePlan.ExcludedItems) != 1 || len(singlePlan.DeferredItems) != 0 {
		t.Fatalf("expected 1 excluded / 0 deferred for --project=webkit, got %d/%d",
			len(singlePlan.ExcludedItems), len(singlePlan.DeferredItems))
	}
}

func TestPlanPlaywrightDiscoverySkip_DefersOnFilteredOrShardedRuns(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/export.spec.ts",
			DescribeHierarchy: []string{"Export"},
			TestTitle:         "slow pdf",
			CanonicalName:     "Export > slow pdf",
			VariantKey:        "*",
			EnforcementMode:   "skip",
		},
	}

	filteredCmds := [][]string{
		{"npx", "playwright", "test", "tests/search.spec.ts", "--reporter=json"},
		{"npx", "playwright", "test", "--project", "webkit", "tests/search.spec.ts", "--reporter=json"},
		{"npx", "playwright", "test", "--project", "webkit", "search.spec.ts:12", "--reporter=json"},
		{"npx", "playwright", "test", "--shard=1/4", "--reporter=json"},
		{"npx", "playwright", "test", "--grep", "@smoke", "--reporter=json"},
		{"npx", "playwright", "test", "--last-failed", "--reporter=json"},
	}

	for _, cmd := range filteredCmds {
		plan := PlanPlaywrightDiscoverySkip(cmd, "web-e2e", items)
		if !plan.SkippedBecauseFiltered || len(plan.ExcludedItems) != 0 || len(plan.DeferredItems) != 1 {
			t.Fatalf("cmd %v: expected SkippedBecauseFiltered=true, 0 excluded, 1 deferred; got %#v", cmd, plan)
		}
	}
}

func TestSynthesizeSkippedObservations_AvoidsDuplicates(t *testing.T) {
	excluded := []ManifestItem{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/checkout.spec.ts",
			DescribeHierarchy: []string{"Checkout"},
			TestTitle:         "flaky payment",
			CanonicalName:     "Checkout > flaky payment",
			VariantKey:        "*",
			EnforcementMode:   "skip",
		},
		{
			Suite:             "web-e2e",
			FilePath:          "tests/search.spec.ts",
			DescribeHierarchy: []string{"Search"},
			TestTitle:         "renders suggestions",
			CanonicalName:     "Search > renders suggestions",
			VariantKey:        "chromium",
			EnforcementMode:   "skip",
		},
	}

	observed := []report.TestObservation{
		{
			Suite:             "web-e2e",
			FilePath:          "tests/search.spec.ts",
			DescribeHierarchy: []string{"Search"},
			TestTitle:         "renders suggestions",
			Variant:           "chromium",
			RawOutcome:        report.OutcomePassed,
		},
	}

	synth := SynthesizeSkippedObservations(excluded, observed)
	if len(synth) != 1 {
		t.Fatalf("expected 1 synthesized observation (skipping already-observed spec), got %d: %#v", len(synth), synth)
	}
	got := synth[0]
	if got.RawOutcome != report.OutcomeSkippedByManifest {
		t.Fatalf("raw_outcome = %q, want %q", got.RawOutcome, report.OutcomeSkippedByManifest)
	}
	if got.FilePath != "tests/checkout.spec.ts" || got.TestTitle != "flaky payment" || got.Variant != "*" {
		t.Fatalf("unexpected synthesized observation: %#v", got)
	}
	if len(got.DescribeHierarchy) != 1 || got.DescribeHierarchy[0] != "Checkout" {
		t.Fatalf("unexpected describe hierarchy: %#v", got.DescribeHierarchy)
	}
}
