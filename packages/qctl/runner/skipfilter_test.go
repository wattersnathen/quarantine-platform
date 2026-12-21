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

func TestPlanPlaywrightDiscoverySkip_EscapesAndMatches(t *testing.T) {
	items := []ManifestItem{
		{
			QuarantineRecordID: uuid.New(),
			TestSpecID:         uuid.New(),
			Suite:              "web-e2e",
			FilePath:           "tests/checkout.spec.ts",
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
	if plan.ExcludedItems[0].CanonicalName != "Checkout > applies [beta] ($10+) coupon" {
		t.Fatalf("unexpected excluded item: %#v", plan.ExcludedItems[0])
	}
	if plan.GrepInvertExpr == "" {
		t.Fatalf("expected non-empty GrepInvertExpr")
	}

	re, err := regexp.Compile(plan.GrepInvertExpr)
	if err != nil {
		t.Fatalf("compiled grep-invert regex is invalid: %v (expr=%q)", err, plan.GrepInvertExpr)
	}
	// Playwright matches --grep-invert against "<file> <describe...> <title>".
	if !re.MatchString("tests/checkout.spec.ts Checkout applies [beta] ($10+) coupon") {
		t.Fatalf("grep-invert regex %q did not match full Playwright title path", plan.GrepInvertExpr)
	}
	if !re.MatchString("checkout.spec.ts Checkout applies [beta] ($10+) coupon") {
		t.Fatalf("grep-invert regex %q did not match basename Playwright title path", plan.GrepInvertExpr)
	}
	if !re.MatchString("checkout.spec.ts Checkout applies [beta] ($10+) coupon @smoke @checkout") {
		t.Fatalf("grep-invert regex %q did not match Playwright title path with trailing @tags", plan.GrepInvertExpr)
	}
	if re.MatchString("tests/checkout.spec.ts Checkout completes normal payment") {
		t.Fatalf("grep-invert regex %q unexpectedly matched an unrelated test", plan.GrepInvertExpr)
	}

	joined := strings.Join(plan.Command, " ")
	if !strings.Contains(joined, "--grep-invert") {
		t.Fatalf("expected --grep-invert in planned command, got %q", joined)
	}
}

func TestPlanPlaywrightDiscoverySkip_MergesExistingGrepInvert(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:           "web-e2e",
			FilePath:        "tests/checkout.spec.ts",
			CanonicalName:   "Checkout > flaky payment",
			VariantKey:      "*",
			EnforcementMode: "skip",
		},
	}

	cmd := []string{"npx", "playwright", "test", "--grep-invert", "@manual", "--reporter=json"}
	plan := PlanPlaywrightDiscoverySkip(cmd, "web-e2e", items)

	if len(plan.ExcludedItems) != 1 {
		t.Fatalf("expected 1 excluded item, got %d", len(plan.ExcludedItems))
	}

	// Count --grep-invert flags: should be merged into a single flag, not duplicated.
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

func TestPlanPlaywrightDiscoverySkip_ProjectScoping(t *testing.T) {
	items := []ManifestItem{
		{
			Suite:           "web-e2e",
			FilePath:        "tests/checkout.spec.ts",
			CanonicalName:   "Checkout > webkit only flake",
			VariantKey:      "webkit",
			EnforcementMode: "skip",
		},
	}

	// Multi-project command (no --project flag): must NOT over-exclude chromium/firefox.
	multiCmd := []string{"npx", "playwright", "test", "--reporter=json"}
	multiPlan := PlanPlaywrightDiscoverySkip(multiCmd, "web-e2e", items)
	if len(multiPlan.ExcludedItems) != 0 {
		t.Fatalf("expected 0 excluded items for multi-project command, got %d", len(multiPlan.ExcludedItems))
	}
	if len(multiPlan.DeferredItems) != 1 {
		t.Fatalf("expected 1 deferred single-project skip item, got %d", len(multiPlan.DeferredItems))
	}

	// Single-project command targeting webkit: safe to exclude at discovery time!
	singleCmd := []string{"npx", "playwright", "test", "--project=webkit", "--reporter=json"}
	singlePlan := PlanPlaywrightDiscoverySkip(singleCmd, "web-e2e", items)
	if len(singlePlan.ExcludedItems) != 1 {
		t.Fatalf("expected 1 excluded item when --project=webkit matches variant, got %d", len(singlePlan.ExcludedItems))
	}
	if len(singlePlan.DeferredItems) != 0 {
		t.Fatalf("expected 0 deferred items, got %d", len(singlePlan.DeferredItems))
	}
}

func TestSynthesizeSkippedObservations_AvoidsDuplicates(t *testing.T) {
	excluded := []ManifestItem{
		{
			Suite:           "web-e2e",
			FilePath:        "tests/checkout.spec.ts",
			CanonicalName:   "Checkout > flaky payment",
			VariantKey:      "*",
			EnforcementMode: "skip",
		},
		{
			Suite:           "web-e2e",
			FilePath:        "tests/search.spec.ts",
			CanonicalName:   "Search > renders suggestions",
			VariantKey:      "chromium",
			EnforcementMode: "skip",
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
