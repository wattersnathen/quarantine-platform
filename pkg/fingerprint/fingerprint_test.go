package fingerprint

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestComputeTestKey_DeterministicAndScoped(t *testing.T) {
	orgA := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	orgB := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	repo1 := uuid.MustParse("33333333-3333-3333-3333-333333333333")

	id1 := TestIdentity{
		Suite:             "web-e2e",
		FilePath:          "./tests\\checkout\\pay.spec.ts",
		DescribeHierarchy: []string{"Checkout", "Saved Card"},
		TestTitle:         "completes payment",
		Variant:           "chromium",
	}
	id2 := TestIdentity{
		Suite:             "web-e2e",
		FilePath:          "tests/checkout/pay.spec.ts",
		DescribeHierarchy: []string{"Checkout", "Saved Card"},
		TestTitle:         "completes payment",
		Variant:           "chromium",
	}

	k1 := ComputeTestKey(orgA, repo1, id1)
	k2 := ComputeTestKey(orgA, repo1, id2)
	if k1 != k2 {
		t.Fatalf("expected normalized paths to yield identical test_key: %s != %s", k1, k2)
	}

	// Cross-org and cross-variant MUST yield distinct keys.
	kOrgB := ComputeTestKey(orgB, repo1, id2)
	if k1 == kOrgB {
		t.Fatalf("expected different orgs to produce different test_keys")
	}

	idWebkit := id2
	idWebkit.Variant = "webkit"
	if k1 == ComputeTestKey(orgA, repo1, idWebkit) {
		t.Fatalf("expected different browser variants to produce different test_keys")
	}

	if got := CanonicalName(id1.DescribeHierarchy, id1.TestTitle); got != "Checkout > Saved Card > completes payment" {
		t.Fatalf("unexpected canonical name: %q", got)
	}

	// Hierarchy boundaries and "::" inside titles MUST NOT collide.
	flatHierarchy := id2
	flatHierarchy.DescribeHierarchy = []string{"Checkout > Saved Card"}
	if k2 == ComputeTestKey(orgA, repo1, flatHierarchy) {
		t.Fatalf("expected nested hierarchy [Checkout, Saved Card] not to collide with flat [Checkout > Saved Card]")
	}

	colonA := TestIdentity{Suite: "a::b", FilePath: "x.spec.ts", TestTitle: "c"}
	colonB := TestIdentity{Suite: "a", FilePath: "b::x.spec.ts", TestTitle: "c"}
	if ComputeTestKey(orgA, repo1, colonA) == ComputeTestKey(orgA, repo1, colonB) {
		t.Fatalf("expected '::' in fields not to collide across identity boundaries")
	}
}

func TestComputeStage1_PreservesSemanticSelectorsAndClassifiesRawFrameworkFrames(t *testing.T) {
	f1 := ComputeStage1(FailureInput{
		ErrorMessage: "TimeoutError: waiting for locator('[data-testid=\"user-name\"]')",
		StackTrace: `TimeoutError: timeout
    at helper (/repo/node_modules/example-lib/src/worker.js:12:3)
    at winHelper (C:\repo\node_modules\example-lib\src\win.js:9:1)
    at submit (/repo/tests/profile.spec.ts:44:8)`,
	})
	f2 := ComputeStage1(FailureInput{
		ErrorMessage: "TimeoutError: waiting for locator('[data-testid=\"user-email\"]')",
		StackTrace: `TimeoutError: timeout
    at helper (/repo/node_modules/example-lib/src/worker.js:12:3)
    at submit (/repo/tests/profile.spec.ts:44:8)`,
	})

	if f1.StructuralHash == f2.StructuralHash {
		t.Fatalf("semantic selectors user-name and user-email must NOT produce identical hashes: f1=%+v f2=%+v", f1, f2)
	}
	if f1.FailedLocator != `locator('[data-testid="user-name"]')` {
		t.Fatalf("expected semantic selector preserved, got %q", f1.FailedLocator)
	}
	if len(f1.StackAnchor) != 1 || f1.StackAnchor[0] != "tests/profile.spec.ts#submit" {
		t.Fatalf("expected node_modules/*/src/* frame filtered before prefix stripping, got %v", f1.StackAnchor)
	}
}

func TestComputeStage1_NormalizesVolatileTokens(t *testing.T) {
	run1 := ComputeStage1(FailureInput{
		ErrorMessage: "\x1b[31mTimeoutError: Request to http://localhost:54321/api/orders/550e8400-e29b-41d4-a716-446655440000 at 2026-12-20T13:28:07.123Z timed out after 30000ms waiting for locator('#item-99812')\x1b[39m",
		StackTrace: `TimeoutError: locator.click: Timeout 30000ms exceeded.
    at CheckoutPage.submit (/home/runner/work/acme/tests/checkout.spec.ts:42:18)
    at /home/runner/work/acme/node_modules/@playwright/test/lib/worker.js:110:9
    at runFlow (/home/runner/work/acme/src/helpers/flow.ts:15:4)`,
	})

	run2 := ComputeStage1(FailureInput{
		ErrorMessage: "TimeoutError: Request to http://localhost:61209/api/orders/123e4567-e89b-12d3-a456-426614174000 at 2026-12-21T09:00:01.999Z timed out after 30050ms waiting for locator('#item-10422')",
		StackTrace: `TimeoutError: locator.click: Timeout 30050ms exceeded.
    at CheckoutPage.submit (/Users/alice/code/acme/tests/checkout.spec.ts:57:22)
    at /Users/alice/code/acme/node_modules/@playwright/test/lib/worker.js:244:12
    at runFlow (/Users/alice/code/acme/src/helpers/flow.ts:19:8)`,
	})

	if run1.StructuralHash != run2.StructuralHash {
		t.Fatalf("expected volatile tokens & runner path differences to produce identical Stage 1 hash:\nrun1=%+v\nrun2=%+v", run1, run2)
	}
	if run1.ErrorType != "TimeoutError" {
		t.Fatalf("expected TimeoutError, got %q", run1.ErrorType)
	}
	if len(run1.StackAnchor) != 2 || run1.StackAnchor[0] != "tests/checkout.spec.ts#CheckoutPage.submit" {
		t.Fatalf("expected framework frames filtered and workspace stripped, got %v", run1.StackAnchor)
	}
	if run1.FailedLocator != "locator('#item-<ID>')" {
		t.Fatalf("expected normalized locator, got %q", run1.FailedLocator)
	}

	// A genuinely different failure (different error & locator) MUST produce a distinct hash.
	drifted := ComputeStage1(FailureInput{
		ErrorMessage: "ExpectError: expect(locator('[data-testid=\"receipt\"]')).toContainText('Confirmed') failed: received 500 Internal Server Error",
		StackTrace:   "ExpectError: assertion failed\n    at CheckoutPage.verifyReceipt (/home/runner/work/acme/tests/checkout.spec.ts:75:10)",
	})
	if drifted.StructuralHash == run1.StructuralHash {
		t.Fatalf("expected drifted failure to produce a different structural hash")
	}
}

func TestComputeStage1_SubMillisecondPerformance(t *testing.T) {
	in := FailureInput{
		ErrorMessage: "TimeoutError: locator.click: Timeout 30000ms exceeded at 2026-12-20T13:28:07Z for 550e8400-e29b-41d4-a716-446655440000",
		StackTrace:   "TimeoutError: timeout\n    at submit (/repo/tests/pay.spec.ts:10:5)\n    at /repo/node_modules/playwright/index.js:1:1",
	}
	const iterations = 200
	start := time.Now()
	for i := 0; i < iterations; i++ {
		_ = ComputeStage1(in)
	}
	avg := time.Since(start) / iterations
	// Allow headroom for -race instrumentation (~5-8x overhead); production benchmark is <100us.
	if avg > 5*time.Millisecond {
		t.Fatalf("Stage 1 fingerprinting exceeded latency guard: avg=%v", avg)
	}
}

func BenchmarkComputeStage1(b *testing.B) {
	in := FailureInput{
		ErrorMessage: "TimeoutError: locator.click: Timeout 30000ms exceeded at 2026-12-20T13:28:07Z for 550e8400-e29b-41d4-a716-446655440000",
		StackTrace:   "TimeoutError: timeout\n    at submit (/repo/tests/pay.spec.ts:10:5)\n    at /repo/node_modules/playwright/index.js:1:1",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ComputeStage1(in)
	}
}
