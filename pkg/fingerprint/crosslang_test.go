package fingerprint

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestComputeStage1_CrossLanguageNormalization(t *testing.T) {
	t.Run("Ruby/RSpec frames, framework filtering, and exception extraction", func(t *testing.T) {
		ci := ComputeStage1(FailureInput{
			ErrorMessage: "RSpec::Expectations::ExpectationNotMetError: expected 200 for order-88123 at 2027-01-01T10:00:00Z, got 503",
			StackTrace: `/usr/local/bundle/gems/rspec-expectations-3.13.0/lib/rspec/expectations/fail_with.rb:35:in ` + "`fail_with'" + `
/usr/local/lib/ruby/3.3.0/net/http.rb:1520:in ` + "`request'" + `
/home/runner/work/ruby/app/services/charge.rb:18:in ` + "`call'" + `
/home/runner/work/ruby/spec/models/billing_spec.rb:44:in ` + "`block (2 levels) in <top (required)>'" + `
/usr/local/bundle/gems/rspec-core-3.13.0/lib/rspec/core/example.rb:263:in ` + "`instance_exec'",
		})
		dev := ComputeStage1(FailureInput{
			ErrorMessage: "RSpec::Expectations::ExpectationNotMetError: expected 200 for order-10444 at 2027-01-02T14:22:11Z, got 503",
			StackTrace: `/Users/alice/.rbenv/versions/3.3.0/lib/ruby/gems/3.3.0/gems/rspec-expectations-3.13.0/lib/rspec/expectations/fail_with.rb:35:in 'fail_with'
./app/services/charge.rb:29:in 'call'
./spec/models/billing_spec.rb:51:in 'block (2 levels) in <top (required)>'`,
		})

		if ci.ErrorType != "RSpec::Expectations::ExpectationNotMetError" {
			t.Fatalf("expected Ruby exception class, got %q", ci.ErrorType)
		}
		if len(ci.StackAnchor) != 2 ||
			ci.StackAnchor[0] != "app/services/charge.rb#call" ||
			ci.StackAnchor[1] != "spec/models/billing_spec.rb#block (2 levels) in <top (required)>" {
			t.Fatalf("unexpected Ruby stack anchor: %v", ci.StackAnchor)
		}
		if ci.StructuralHash != dev.StructuralHash {
			t.Fatalf("expected CI and dev Ruby hashes to match:\nci=%+v\ndev=%+v", ci, dev)
		}

		noMethod := ComputeStage1(FailureInput{
			ErrorMessage: "NoMethodError: undefined method `charge' for nil:NilClass",
			StackTrace:   `spec/models/billing_spec.rb:12:in 'charge'`,
		})
		if noMethod.ErrorType != "NoMethodError" {
			t.Fatalf("expected NoMethodError, got %q", noMethod.ErrorType)
		}
	})

	t.Run("Go panic traces, goroutine/pointer normalization, and runtime/testing filtering", func(t *testing.T) {
		ci := ComputeStage1(FailureInput{
			ErrorMessage: "panic: runtime error: invalid memory address on goroutine 42 at 0xc0001a2000",
			StackTrace: `goroutine 42 [running]:
runtime.gopanic({0x1045a10, 0xc000120080})
	/usr/local/go/src/runtime/panic.go:770 +0x132
github.com/vendor/lib.Call(0xc000222000)
	/go/pkg/mod/github.com/vendor/lib@v1.2.3/client.go:99 +0x44
github.com/acme/billing.(*Client).Charge(0xc0001a2000)
	/home/runner/work/acme/internal/billing/client.go:42 +0x1a8
github.com/acme/billing.TestCharge(0xc000184340)
	/home/runner/work/acme/internal/billing/client_test.go:19 +0x54
testing.tRunner(0xc000184340, 0x105b2c0)
	/usr/local/go/src/testing/testing.go:1690 +0xf4`,
		})
		// Trimmed lines (as produced by go-test-json parser) + different goroutine/pointer/workspace.
		trimmedDev := ComputeStage1(FailureInput{
			ErrorMessage: "panic: runtime error: invalid memory address on goroutine 918 at 0xc0009f8800",
			StackTrace: `goroutine 918 [running]:
runtime.gopanic({0x1045a10, 0xc000999999})
/opt/homebrew/Cellar/go/1.23/libexec/src/runtime/panic.go:770 +0x132
github.com/acme/billing.(*Client).Charge(0xc0009f8800)
/Users/bob/src/acme/internal/billing/client.go:58 +0x1bc
github.com/acme/billing.TestCharge(0xc000888888)
/Users/bob/src/acme/internal/billing/client_test.go:25 +0x60
testing.tRunner(0xc000888888, 0x105b2c0)
/opt/homebrew/Cellar/go/1.23/libexec/src/testing/testing.go:1690 +0xf4`,
		})

		if ci.ErrorType != "GoPanic" {
			t.Fatalf("expected GoPanic, got %q", ci.ErrorType)
		}
		if !strings.Contains(ci.NormalizedMessage, "goroutine <ID>") || !strings.Contains(ci.NormalizedMessage, "<HEX>") {
			t.Fatalf("expected goroutine ID and hex pointer normalized, got %q", ci.NormalizedMessage)
		}
		if len(ci.StackAnchor) != 2 ||
			ci.StackAnchor[0] != "internal/billing/client.go#billing.(*Client).Charge" ||
			ci.StackAnchor[1] != "internal/billing/client_test.go#billing.TestCharge" {
			t.Fatalf("unexpected Go stack anchor: %v", ci.StackAnchor)
		}
		if ci.StructuralHash != trimmedDev.StructuralHash {
			t.Fatalf("expected Go CI and local trimmed panic hashes to match:\nci=%+v\ndev=%+v", ci, trimmedDev)
		}
	})

	t.Run("Rust panic and backtrace normalization with std/core/tokio/cargo filtering", func(t *testing.T) {
		ci := ComputeStage1(FailureInput{
			ErrorMessage: "thread 'billing::tests::charges_card' panicked at src/billing/client.rs:42:9:\nassertion `left == right` failed\n  left: 503\n right: 200",
			StackTrace: `   0: std::panicking::begin_panic_handler::h1111222233334444
             at /rustc/129f3b9964af4d4a709d1383930ade12dfe7c081/library/std/src/panicking.rs:652:5
   1: core::panicking::panic_fmt::haaaabbbbccccdddd
             at /rustc/129f3b9964af4d4a709d1383930ade12dfe7c081/library/core/src/panicking.rs:72:14
   2: billing::client::charge::h0123456789abcdef
             at /home/runner/work/acme/crates/billing/src/client.rs:42:9
   3: billing::tests::charges_card::hfedcba9876543210
             at /home/runner/work/acme/crates/billing/tests/integration.rs:18:5
   4: tokio::runtime::park::CachedParkThread::block_on::h9999888877776666
             at /home/runner/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.38.0/src/runtime/park.rs:281:31
   5: test::__rust_begin_short_backtrace
             at /rustc/129f3b9964af4d4a709d1383930ade12dfe7c081/library/test/src/lib.rs:625:18`,
		})
		dev := ComputeStage1(FailureInput{
			ErrorMessage: "thread 'billing::tests::charges_card' panicked at src/billing/client.rs:88:12:\nassertion `left == right` failed\n  left: 500\n right: 200",
			StackTrace: `   0: billing::client::charge::hffffffffffffffff
             at /Users/dev/acme/crates/billing/src/client.rs:88:12
   1: billing::tests::charges_card::h0000000000000000
             at /Users/dev/acme/crates/billing/tests/integration.rs:24:5`,
		})

		if ci.ErrorType != "RustAssertionError" {
			t.Fatalf("expected RustAssertionError, got %q", ci.ErrorType)
		}
		if len(ci.StackAnchor) != 2 ||
			ci.StackAnchor[0] != "crates/billing/src/client.rs#billing::client::charge" ||
			ci.StackAnchor[1] != "crates/billing/tests/integration.rs#billing::tests::charges_card" {
			t.Fatalf("unexpected Rust stack anchor: %v", ci.StackAnchor)
		}
		if ci.StructuralHash != dev.StructuralHash {
			t.Fatalf("expected Rust CI and dev hashes (different symbol hashes & line numbers) to match:\nci=%+v\ndev=%+v", ci, dev)
		}

		// Without RUST_BACKTRACE=1, panic header still anchors to the app file.
		noBT := ComputeStage1(FailureInput{
			ErrorMessage: "thread 'worker' panicked at src/billing/client.rs:42:9:\ngateway unreachable",
			StackTrace:   "thread 'worker' panicked at src/billing/client.rs:42:9:\ngateway unreachable",
		})
		if noBT.ErrorType != "RustPanic" {
			t.Fatalf("expected RustPanic, got %q", noBT.ErrorType)
		}
		if len(noBT.StackAnchor) != 1 || noBT.StackAnchor[0] != "src/billing/client.rs" {
			t.Fatalf("expected Rust panic header anchor, got %v", noBT.StackAnchor)
		}
	})

	t.Run("Java/JVM frames, JUnit/JDK/Surefire filtering, and exception extraction", func(t *testing.T) {
		ci := ComputeStage1(FailureInput{
			ErrorMessage: "java.lang.AssertionError: expected status 200 for order-5512, got 503",
			StackTrace: `java.lang.AssertionError: expected status 200 for order-5512, got 503
	at org.junit.jupiter.api.AssertionUtils.fail(AssertionUtils.java:38)
	at org.junit.jupiter.api.AssertEquals.assertEquals(AssertEquals.java:182)
	at com.acme.billing.CheckoutService.charge(CheckoutService.java:42)
	at app//com.acme.billing.CheckoutTest.testCharge(CheckoutTest.java:18)
	at java.base/jdk.internal.reflect.DirectMethodHandleAccessor.invoke(DirectMethodHandleAccessor.java:103)
	at java.base/java.lang.reflect.Method.invoke(Method.java:580)
	at sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)
	at org.apache.maven.surefire.junitplatform.JUnitPlatformProvider.invokeAllTests(JUnitPlatformProvider.java:148)`,
		})
		dev := ComputeStage1(FailureInput{
			ErrorMessage: "java.lang.AssertionError: expected status 200 for order-9988, got 500",
			StackTrace: `java.lang.AssertionError: expected status 200 for order-9988, got 500
	at com.acme.billing.CheckoutService.charge(CheckoutService.java:59)
	at com.acme.billing.CheckoutTest.testCharge(CheckoutTest.java:24)`,
		})

		if ci.ErrorType != "AssertionError" {
			t.Fatalf("expected AssertionError, got %q", ci.ErrorType)
		}
		if len(ci.StackAnchor) != 2 ||
			ci.StackAnchor[0] != "com/acme/billing/CheckoutService.java#charge" ||
			ci.StackAnchor[1] != "com/acme/billing/CheckoutTest.java#testCharge" {
			t.Fatalf("unexpected Java stack anchor: %v", ci.StackAnchor)
		}
		if ci.StructuralHash != dev.StructuralHash {
			t.Fatalf("expected Java CI and dev hashes to match:\nci=%+v\ndev=%+v", ci, dev)
		}

		npe := ComputeStage1(FailureInput{
			ErrorMessage: "java.lang.NullPointerException",
			StackTrace:   "\tat com.acme.billing.CheckoutService.charge(CheckoutService.java:42)",
		})
		if npe.ErrorType != "NullPointerException" {
			t.Fatalf("expected NullPointerException, got %q", npe.ErrorType)
		}
	})

	t.Run("C#/.NET POSIX & Windows frames, xUnit/NUnit/System filtering, and exception extraction", func(t *testing.T) {
		win := ComputeStage1(FailureInput{
			ErrorMessage: "Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 503 for order-4210",
			StackTrace: `   at Xunit.Assert.Equal[T](T expected, T actual) in /_/src/xunit.assert/Asserts/EqualityAsserts.cs:line 161
   at System.Net.Http.HttpClient.SendAsync(HttpRequestMessage request)
   at Billing.Services.PaymentClient.ChargeAsync(Order order) in C:\actions-runner\_work\acme\src\Billing\PaymentClient.cs:line 88
   at Billing.Tests.CheckoutTests.ChargesCard(String currency) in C:\actions-runner\_work\acme\tests\CheckoutTests.cs:line 42
   at Microsoft.TestPlatform.CrossPlatEngine.Adapter.RunTests()
   at Microsoft.VisualStudio.TestTools.UnitTesting.Assert.AreEqual()`,
		})
		linux := ComputeStage1(FailureInput{
			ErrorMessage: "Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 500 for order-9991",
			StackTrace: `   at NUnit.Framework.Assert.That(Object actual) in /_/src/nunit.framework/Assert.cs:line 90
   at Billing.Services.PaymentClient.ChargeAsync(Order order) in /home/runner/work/acme/src/Billing/PaymentClient.cs:line 105
   at Billing.Tests.CheckoutTests.ChargesCard(String currency) in /home/runner/work/acme/tests/CheckoutTests.cs:line 51`,
		})

		if win.ErrorType != "EqualException" {
			t.Fatalf("expected EqualException, got %q", win.ErrorType)
		}
		if len(win.StackAnchor) != 2 ||
			win.StackAnchor[0] != "src/Billing/PaymentClient.cs#Billing.Services.PaymentClient.ChargeAsync" ||
			win.StackAnchor[1] != "tests/CheckoutTests.cs#Billing.Tests.CheckoutTests.ChargesCard" {
			t.Fatalf("unexpected C# stack anchor: %v", win.StackAnchor)
		}
		if win.StructuralHash != linux.StructuralHash {
			t.Fatalf("expected Windows and Linux C# hashes to match:\nwin=%+v\nlinux=%+v", win, linux)
		}
	})
}

func TestComputeStage1_BackwardsCompatibilityHashParity(t *testing.T) {
	// Pin exact Stage 1 hashes for existing Playwright/JS, Vitest, Pytest, and Go vectors
	// to prove Slice 9A preserves 100% hash parity for all existing languages.
	pw := ComputeStage1(FailureInput{
		ErrorMessage: "TimeoutError: Request to http://localhost:54321/api/orders/550e8400-e29b-41d4-a716-446655440000 at 2026-12-20T13:28:07.123Z timed out after 30000ms waiting for locator('#item-99812')",
		StackTrace: `TimeoutError: locator.click: Timeout 30000ms exceeded.
    at CheckoutPage.submit (/home/runner/work/acme/tests/checkout.spec.ts:42:18)
    at /home/runner/work/acme/node_modules/@playwright/test/lib/worker.js:110:9
    at runFlow (/home/runner/work/acme/src/helpers/flow.ts:15:4)`,
	})
	wantPW := ComputeStage1Hash(
		"TimeoutError",
		"TimeoutError: Request to http://localhost:<PORT>/api/orders/<UUID> at <TIMESTAMP> timed out after <DURATION> waiting for locator('#item-<ID>')",
		[]string{"tests/checkout.spec.ts#CheckoutPage.submit", "src/helpers/flow.ts#runFlow"},
		"locator('#item-<ID>')",
	)
	if pw.StructuralHash != wantPW {
		t.Fatalf("Playwright Stage 1 hash shifted: got %s (fp=%+v), want %s", pw.StructuralHash, pw, wantPW)
	}

	py := ComputeStage1(FailureInput{
		ErrorMessage: "E       AssertionError: charge failed for order-99214 at 2027-01-01T12:00:00Z",
		StackTrace: `  File "/home/runner/work/acme/tests/test_billing.py", line 42, in test_charge
  File "/home/runner/work/acme/src/billing/client.py", line 18, in charge`,
	})
	wantPy := ComputeStage1Hash(
		"AssertionError",
		"E AssertionError: charge failed for order-<ID> at <TIMESTAMP>",
		[]string{"tests/test_billing.py#test_charge", "src/billing/client.py#charge"},
		"",
	)
	if py.StructuralHash != wantPy {
		t.Fatalf("Python Stage 1 hash shifted: got %s (fp=%+v), want %s", py.StructuralHash, py, wantPy)
	}

	goUnit := ComputeStage1(FailureInput{
		ErrorType:    "GoTestFailure",
		ErrorMessage: "client_test.go:42: expected 200, got 500",
		StackTrace:   "    client_test.go:42: expected 200, got 500",
	})
	wantGo := ComputeStage1Hash(
		"GoTestFailure",
		"client_test.go:<PORT>: expected <NUM>, got <NUM>",
		[]string{"client_test.go"},
		"",
	)
	if goUnit.StructuralHash != wantGo {
		t.Fatalf("Go unit Stage 1 hash shifted: got %s (fp=%+v), want %s", goUnit.StructuralHash, goUnit, wantGo)
	}

	// Pre-Slice-9A Go compatibility fallback (#14): absolute/relative `/internal/` paths and
	// legacy Go panic hashes are preserved via ComputeStage1LegacyGoCompat.
	goInternalIn := FailureInput{
		ErrorType:    "GoTestFailure",
		ErrorMessage: "/repo/internal/billing/client_test.go:42: expected success",
		StackTrace:   "    /repo/internal/billing/client_test.go:42: expected success",
	}
	legacyGo, ok := ComputeStage1LegacyGoCompat(goInternalIn)
	if !ok {
		t.Fatalf("expected ComputeStage1LegacyGoCompat to activate for .go: frame")
	}
	wantPre9AGo := ComputeStage1Hash(
		"GoTestFailure",
		"/repo/internal/billing/client_test.go:<PORT>: expected success",
		[]string{"repo/internal/billing/client_test.go"},
		"",
	)
	if legacyGo.StructuralHash != wantPre9AGo {
		t.Fatalf("legacy Go compat hash mismatch: got %s (fp=%+v), want %s", legacyGo.StructuralHash, legacyGo, wantPre9AGo)
	}

	goRelIn := FailureInput{
		ErrorType:    "GoTestFailure",
		ErrorMessage: "apps/api/internal/billing/client_test.go:42: expected success",
		StackTrace:   "    apps/api/internal/billing/client_test.go:42: expected success",
	}
	legacyGoRel, ok := ComputeStage1LegacyGoCompat(goRelIn)
	if !ok || len(legacyGoRel.StackAnchor) != 1 || legacyGoRel.StackAnchor[0] != "apps/api/internal/billing/client_test.go" {
		t.Fatalf("expected repo-relative pre-9A Go path preserved, got ok=%v fp=%+v", ok, legacyGoRel)
	}

	goPanicIn := FailureInput{
		ErrorMessage: "panic: boom on goroutine 42",
		StackTrace:   "goroutine 42 [running]:\ngithub.com/acme/billing.TestCharge(0xc000184340)\n\t/repo/internal/billing/client_test.go:19 +0x54",
	}
	legacyGoPanic, ok := ComputeStage1LegacyGoCompat(goPanicIn)
	if !ok || legacyGoPanic.NormalizedMessage != "panic: boom on goroutine <NUM>" || legacyGoPanic.ErrorType != "Error" {
		t.Fatalf("expected legacy Go panic compat hash semantics, got ok=%v fp=%+v", ok, legacyGoPanic)
	}
}

func TestStage1Options_DeclarativeRE2ScrubbersAndIgnorePrefixes(t *testing.T) {
	opts := Stage1Options{
		MessageScrubbers: []MessageScrubberRule{
			{Name: "acct_id", Pattern: `acct_[0-9a-zA-Z]+`, Replacement: "<ACCT_ID>"},
			{Name: "shard", Pattern: `shard-[a-z]+-[0-9]+`, Replacement: "<SHARD>"},
		},
		IgnoreFramePrefixes: []string{
			"packages/test-helpers/",
			"com.acme.testframework.",
		},
	}
	compiled, err := CompileStage1Options(opts)
	if err != nil {
		t.Fatalf("CompileStage1Options failed: %v", err)
	}
	if compiled.Revision() == "" || !strings.HasPrefix(compiled.Revision(), "fprv1:") {
		t.Fatalf("expected fprv1 revision, got %q", compiled.Revision())
	}

	// Changing only cosmetic rule Name MUST NOT change revision.
	optsRenamed := opts
	optsRenamed.MessageScrubbers = []MessageScrubberRule{
		{Name: "account_identifier", Pattern: `acct_[0-9a-zA-Z]+`, Replacement: "<ACCT_ID>"},
		{Name: "shard_tag", Pattern: `shard-[a-z]+-[0-9]+`, Replacement: "<SHARD>"},
	}
	if ComputeRulesRevision(opts) != ComputeRulesRevision(optsRenamed) {
		t.Fatalf("cosmetic scrubber name change must not alter rules revision")
	}

	f1 := ComputeStage1WithCompiled(FailureInput{
		ErrorMessage: "ExpectError: charge failed for acct_12345 on shard-us-01",
		StackTrace: `ExpectError: charge failed
    at retryWrapper (/repo/packages/test-helpers/retry.ts:12:4)
    at submit (/repo/tests/billing.spec.ts:44:8)`,
	}, compiled)
	f2 := ComputeStage1WithCompiled(FailureInput{
		ErrorMessage: "ExpectError: charge failed for acct_99999 on shard-eu-04",
		StackTrace: `ExpectError: charge failed
    at otherHelper (/repo/packages/test-helpers/wrap.ts:88:2)
    at submit (/repo/tests/billing.spec.ts:52:8)`,
	}, compiled)

	if f1.StructuralHash != f2.StructuralHash {
		t.Fatalf("expected declarative scrubbers + ignore_frame_prefixes to unify hashes:\nf1=%+v\nf2=%+v", f1, f2)
	}
	if !strings.Contains(f1.NormalizedMessage, "<ACCT_ID>") || !strings.Contains(f1.NormalizedMessage, "<SHARD>") {
		t.Fatalf("expected custom placeholders in normalized message, got %q", f1.NormalizedMessage)
	}
	if len(f1.StackAnchor) != 1 || f1.StackAnchor[0] != "tests/billing.spec.ts#submit" {
		t.Fatalf("expected custom ignored frame filtered out, got %v", f1.StackAnchor)
	}

	// Verify Java symbol prefix ignore rule works too.
	javaIgnored := ComputeStage1WithCompiled(FailureInput{
		ErrorMessage: "java.lang.AssertionError: boom",
		StackTrace: `	at com.acme.testframework.RetryRule.apply(RetryRule.java:22)
	at com.acme.billing.OrderTest.testCreate(OrderTest.java:30)`,
	}, compiled)
	if len(javaIgnored.StackAnchor) != 1 || javaIgnored.StackAnchor[0] != "com/acme/billing/OrderTest.java#testCreate" {
		t.Fatalf("expected custom Java symbol prefix filtered, got %v", javaIgnored.StackAnchor)
	}

	// Verify MigrateNormalizedSignature migrates legacy stored signature cleanly.
	legacyFP := ComputeStage1(FailureInput{
		ErrorMessage: "ExpectError: charge failed for acct_12345 on shard-us-01",
		StackTrace: `ExpectError: charge failed
    at retryWrapper (/repo/packages/test-helpers/retry.ts:12:4)
    at submit (/repo/tests/billing.spec.ts:44:8)`,
	})
	// Note: shard-us-01 was not matched by dynamicNumericIDRe, only bareNumRe turned 01 -> <NUM>;
	// test pure acct_ migration on normalized_message + ignore prefix on stack_anchor:
	acctOnlyCompiled, err := CompileStage1Options(Stage1Options{
		MessageScrubbers:    []MessageScrubberRule{{Pattern: `acct_[0-9a-zA-Z]+`, Replacement: "<ACCT_ID>"}},
		IgnoreFramePrefixes: []string{"packages/test-helpers/"},
	})
	if err != nil {
		t.Fatalf("compile acct-only: %v", err)
	}
	legacyAcct := ComputeStage1(FailureInput{
		ErrorMessage: "ExpectError: charge failed for acct_12345",
		StackTrace: `ExpectError: charge failed
    at retryWrapper (/repo/packages/test-helpers/retry.ts:12:4)
    at submit (/repo/tests/billing.spec.ts:44:8)`,
	})
	migrated, changed := MigrateNormalizedSignature(
		legacyAcct.ErrorType, legacyAcct.NormalizedMessage, legacyAcct.StackAnchor, legacyAcct.FailedLocator, acctOnlyCompiled,
	)
	if !changed {
		t.Fatalf("expected MigrateNormalizedSignature to produce migrated fingerprint (legacy=%+v)", legacyFP)
	}
	freshAcct := ComputeStage1WithCompiled(FailureInput{
		ErrorMessage: "ExpectError: charge failed for acct_99999",
		StackTrace: `ExpectError: charge failed
    at submit (/repo/tests/billing.spec.ts:60:8)`,
	}, acctOnlyCompiled)
	if migrated.StructuralHash != freshAcct.StructuralHash {
		t.Fatalf("expected migrated hash to equal fresh scrubbed hash:\nmigrated=%+v\nfresh=%+v", migrated, freshAcct)
	}

	// Verify replacement uses literal semantics (no $0/$1 expansion).
	litCompiled, err := CompileStage1Options(Stage1Options{
		MessageScrubbers: []MessageScrubberRule{{Pattern: `tok_([0-9]+)`, Replacement: "$1_<TOK>"}},
	})
	if err != nil {
		t.Fatalf("compile literal: %v", err)
	}
	litFP := ComputeStage1WithCompiled(FailureInput{ErrorMessage: "Error: tok_12345"}, litCompiled)
	if strings.Contains(litFP.NormalizedMessage, "12345") {
		t.Fatalf("expected ReplaceAllLiteralString to avoid backreference expansion, got %q", litFP.NormalizedMessage)
	}

	// Validation bounds & safety checks.
	invalidCases := []struct {
		name string
		opts Stage1Options
	}{
		{
			name: "invalid RE2 syntax",
			opts: Stage1Options{MessageScrubbers: []MessageScrubberRule{{Pattern: `[unclosed`, Replacement: "<X>"}}},
		},
		{
			name: "empty-matching regex rejected",
			opts: Stage1Options{MessageScrubbers: []MessageScrubberRule{{Pattern: `a*`, Replacement: "<X>"}}},
		},
		{
			name: "pattern too long",
			opts: Stage1Options{MessageScrubbers: []MessageScrubberRule{{Pattern: strings.Repeat("a", MaxScrubberPatternBytes+1), Replacement: "<X>"}}},
		},
		{
			name: "too many scrubbers",
			opts: Stage1Options{MessageScrubbers: make([]MessageScrubberRule, MaxMessageScrubbers+1)},
		},
		{
			name: "control char in replacement",
			opts: Stage1Options{MessageScrubbers: []MessageScrubberRule{{Pattern: `foo`, Replacement: "<X>\n"}}},
		},
		{
			name: "empty ignore prefix",
			opts: Stage1Options{IgnoreFramePrefixes: []string{"   "}},
		},
		{
			name: "too many ignore prefixes",
			opts: Stage1Options{IgnoreFramePrefixes: make([]string, MaxIgnoreFramePrefixes+1)},
		},
		{
			name: "bare root slash ignore prefix rejected",
			opts: Stage1Options{IgnoreFramePrefixes: []string{"/"}},
		},
		{
			name: "nested quantifier RE2 bomb rejected (CWE-400)",
			opts: Stage1Options{MessageScrubbers: []MessageScrubberRule{{Pattern: `((a{100}){100}){100}`, Replacement: "<X>"}}},
		},
	}
	for _, tc := range invalidCases {
		if err := ValidateStage1Options(tc.opts); err == nil {
			t.Fatalf("expected validation error for %s, got nil", tc.name)
		}
	}

	// UTF-8 safe truncation regression (SQLSTATE 22021): multi-byte characters spanning byte 512/2048 MUST stay valid UTF-8.
	multiByteMsg := "ExpectError: " + strings.Repeat("→", 800) + "\x00tail"
	utf8FP := ComputeStage1WithCompiled(FailureInput{ErrorMessage: multiByteMsg}, compiled)
	if !utf8.ValidString(utf8FP.NormalizedMessage) || strings.ContainsRune(utf8FP.NormalizedMessage, 0) {
		t.Fatalf("expected valid UTF-8 without NUL bytes after truncation, got len=%d valid=%v", len(utf8FP.NormalizedMessage), utf8.ValidString(utf8FP.NormalizedMessage))
	}

	// Backwards-compatibility regression: JS/TS "Assertion failed", lowercase "http::client:",
	// and JS `System.submit` frames MUST NOT be misclassified as Rust/Ruby/C#.
	jsCompat := ComputeStage1(FailureInput{
		ErrorMessage: "Timeout 30000ms exceeded: assertion failed",
		StackTrace:   "    at System.submit (/repo/src/system.ts:10:5)",
	})
	if jsCompat.ErrorType != "TimeoutError" {
		t.Fatalf("expected TimeoutError (not RustAssertionError), got %q", jsCompat.ErrorType)
	}
	if len(jsCompat.StackAnchor) != 1 || jsCompat.StackAnchor[0] != "src/system.ts#System.submit" {
		t.Fatalf("expected JS System.submit frame preserved (not dropped as C# System.*), got %v", jsCompat.StackAnchor)
	}
	lowerColon := ComputeStage1(FailureInput{
		ErrorMessage: "http::client: timeout exceeded",
		StackTrace:   "    at fetch (/repo/src/client.ts:10:5)",
	})
	if lowerColon.ErrorType != "TimeoutError" {
		t.Fatalf("expected lowercase http::client: to infer TimeoutError (not Ruby exception), got %q", lowerColon.ErrorType)
	}

	// Latency guard with 20 scrubbers + 50 ignore prefixes stays well under SLO.
	heavyOpts := Stage1Options{
		MessageScrubbers:    make([]MessageScrubberRule, MaxMessageScrubbers),
		IgnoreFramePrefixes: make([]string, MaxIgnoreFramePrefixes),
	}
	for i := range heavyOpts.MessageScrubbers {
		heavyOpts.MessageScrubbers[i] = MessageScrubberRule{Pattern: `acct_[0-9a-z]+`, Replacement: "<ACCT>"}
	}
	for i := range heavyOpts.IgnoreFramePrefixes {
		heavyOpts.IgnoreFramePrefixes[i] = "packages/helper-" + string(rune('a'+(i%26))) + "/"
	}
	heavyCompiled, err := CompileStage1Options(heavyOpts)
	if err != nil {
		t.Fatalf("compile heavy opts: %v", err)
	}
	start := time.Now()
	for i := 0; i < 100; i++ {
		_ = ComputeStage1WithCompiled(FailureInput{
			ErrorMessage: "ExpectError: charge failed for acct_12345 at 2027-01-01T12:00:00Z",
			StackTrace:   "    at submit (/repo/tests/pay.spec.ts:10:5)",
		}, heavyCompiled)
	}
	if avg := time.Since(start) / 100; avg > 5*time.Millisecond {
		t.Fatalf("Stage 1 with max scrubbers exceeded latency guard: avg=%v", avg)
	}
}
