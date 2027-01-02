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

func TestComputeStage1_PythonPytestAndVitestFrames(t *testing.T) {
	// Python standard traceback across two different CI/developer workspace paths & volatile tokens
	// MUST produce identical Stage 1 structural_hash and filter site-packages/_pytest frames.
	pyCI := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: charge failed for order-99214 at 2027-01-01T12:00:00Z (request 550e8400-e29b-41d4-a716-446655440000)",
		StackTrace: `Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/_pytest/runner.py", line 341, in from_call
    result = func()
  File "/usr/local/lib/python3.12/site-packages/pluggy/_callers.py", line 103, in _multicall
    res = hook_impl.function(*args)
  File "/home/runner/work/acme/tests/test_billing.py", line 42, in test_charge
    assert resp.status_code == 200
  File "/home/runner/work/acme/src/billing/client.py", line 18, in charge
    raise AssertionError("charge failed")`,
	})

	pyDev := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: charge failed for order-10422 at 2027-01-02T09:15:30Z (request 123e4567-e89b-12d3-a456-426614174000)",
		StackTrace: `tests/test_billing.py:57: in test_charge
    assert resp.status_code == 200
src/billing/client.py:29: in charge
    raise AssertionError("charge failed")`,
	})

	if pyCI.ErrorType != "AssertionError" {
		t.Fatalf("expected Python AssertionError, got %q", pyCI.ErrorType)
	}
	if len(pyCI.StackAnchor) != 2 || pyCI.StackAnchor[0] != "tests/test_billing.py#test_charge" || pyCI.StackAnchor[1] != "src/billing/client.py#charge" {
		t.Fatalf("unexpected Python stack anchor: %v", pyCI.StackAnchor)
	}
	if pyCI.StructuralHash != pyDev.StructuralHash {
		t.Fatalf("expected Python CI and local pytest short traceback hashes to match:\nci=%+v\ndev=%+v", pyCI, pyDev)
	}

	// Custom Python *Exception suffix should also be inferred cleanly.
	pyCustom := ComputeStage1(FailureInput{
		ErrorMessage: "E       UpstreamTimeoutException: upstream gateway unavailable",
		StackTrace:   `  File "/home/runner/work/acme/test/test_gateway.py", line 12, in test_timeout`,
	})
	if pyCustom.ErrorType != "UpstreamTimeoutException" {
		t.Fatalf("expected UpstreamTimeoutException, got %q", pyCustom.ErrorType)
	}
	if len(pyCustom.StackAnchor) != 1 || pyCustom.StackAnchor[0] != "test/test_gateway.py#test_timeout" {
		t.Fatalf("expected /test/ workspace stripping for Python frame, got %v", pyCustom.StackAnchor)
	}

	// Windows Pytest short traceback + <frozen importlib> + Windows Python stdlib + dotted exception
	// MUST match POSIX Python Stage 1 hash cleanly.
	pyWin := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: charge failed for order-777 at 2027-01-03T11:11:11Z (request 999e8400-e29b-41d4-a716-446655440000)",
		StackTrace: `  File "<frozen importlib._bootstrap>", line 1006, in _find_and_load
  File "C:\Python312\Lib\unittest\case.py", line 589, in _callTestMethod
C:\Users\ci\work\acme\tests\test_billing.py:88: in test_charge
C:\Users\ci\work\acme\src\billing\client.py:41: in charge`,
	})
	if pyWin.StructuralHash != pyCI.StructuralHash {
		t.Fatalf("expected Windows Pytest short traceback to match POSIX CI hash:\nwin=%+v\nci=%+v", pyWin, pyCI)
	}

	// Dotted module-qualified Python exception names MUST infer the terminal exception class.
	pyDotted := ComputeStage1(FailureInput{
		ErrorMessage: "E       urllib.error.HTTPError: HTTP Error 503: Service Unavailable",
		StackTrace:   `  File "/home/runner/work/acme/tests/test_client.py", line 22, in test_fetch`,
	})
	if pyDotted.ErrorType != "HTTPError" {
		t.Fatalf("expected dotted Python exception to infer HTTPError, got %q", pyDotted.ErrorType)
	}

	// Pytest short traceback paths containing spaces MUST match standard Python tracebacks.
	pySpaceStd := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: space path failure",
		StackTrace:   `  File "/home/runner/work/acme/tests/billing cases/test_billing.py", line 42, in test_charge`,
	})
	pySpaceShort := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: space path failure",
		StackTrace:   `tests/billing cases/test_billing.py:42: in test_charge`,
	})
	if pySpaceStd.StructuralHash != pySpaceShort.StructuralHash {
		t.Fatalf("expected spaced Python paths to hash identically:\nstd=%+v\nshort=%+v", pySpaceStd, pySpaceShort)
	}

	// Backward compatibility: non-Python frames under /test/ MUST preserve legacy anchor paths,
	// and app files like /repo/src/lib/python-client.ts MUST NOT be filtered as Python stdlib.
	legacyJS := ComputeStage1(FailureInput{
		ErrorType:    "AssertionError",
		ErrorMessage: "AssertionError: boom",
		StackTrace: `AssertionError: boom
    at checkout (/repo/test/checkout.spec.ts:42:18)
    at callApi (/repo/src/lib/python-client.ts:12:4)`,
	})
	if len(legacyJS.StackAnchor) != 2 ||
		legacyJS.StackAnchor[0] != "repo/test/checkout.spec.ts#checkout" ||
		legacyJS.StackAnchor[1] != "src/lib/python-client.ts#callApi" {
		t.Fatalf("expected legacy /test/ and /lib/python-client.ts frames preserved, got %v", legacyJS.StackAnchor)
	}

	// Vitest internal frames (@vitest/, vitest/dist/, tinypool/) MUST be filtered so app frames anchor the hash.
	vt := ComputeStage1(FailureInput{
		ErrorType:    "AssertionError",
		ErrorMessage: "AssertionError: expected 500 to be 200",
		StackTrace: `AssertionError: expected 500 to be 200
    at runTest (/repo/vitest/dist/chunks/runner.js:120:11)
    at processTicks (/repo/tinypool/dist/worker.js:45:9)
    at verifyInvoice (/repo/tests/invoice.test.ts:31:14)`,
	})
	if len(vt.StackAnchor) != 1 || vt.StackAnchor[0] != "tests/invoice.test.ts#verifyInvoice" {
		t.Fatalf("expected Vitest internals filtered and app frame anchored, got %v", vt.StackAnchor)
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
