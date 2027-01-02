package report

import (
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

func TestParseRSpecJSON(t *testing.T) {
	failJSON := []byte(`{
  "version": "3.13.0",
  "messages": [],
  "examples": [
    {
      "id": "./spec/models/billing_spec.rb[1:1:1]",
      "description": "charges saved card",
      "full_description": "Billing::Charge when card is valid charges saved card",
      "status": "failed",
      "file_path": "./spec/models/billing_spec.rb",
      "line_number": 42,
      "run_time": 0.145,
      "pending_message": null,
      "exception": {
        "class": "RSpec::Expectations::ExpectationNotMetError",
        "message": "\u001b[31mexpected: 200\n     got: 503 for order-88123\u001b[0m",
        "backtrace": [
          "/usr/local/bundle/gems/rspec-expectations-3.13.0/lib/rspec/expectations/fail_with.rb:35:in ` + "`fail_with'" + `",
          "/home/runner/work/app/spec/models/billing_spec.rb:44:in ` + "`block (3 levels) in <top (required)>'" + `"
        ]
      }
    },
    {
      "id": "./spec/models/billing_spec.rb[1:1:2]",
      "description": "refunds charge",
      "full_description": "Billing::Charge when card is valid refunds charge",
      "status": "passed",
      "file_path": "./spec/models/billing_spec.rb",
      "line_number": 58,
      "run_time": 0.025,
      "pending_message": null
    },
    {
      "id": "./spec/models/billing_spec.rb[1:2:1]",
      "description": "handles 3DS challenge",
      "full_description": "Billing::Charge 3DS handles 3DS challenge",
      "status": "pending",
      "file_path": "./spec/models/billing_spec.rb",
      "line_number": 70,
      "run_time": 0.001,
      "pending_message": "Temporarily skipped pending sandbox update"
    }
  ],
  "summary": {
    "duration": 0.25,
    "example_count": 3,
    "failure_count": 1,
    "pending_count": 1,
    "errors_outside_of_examples_count": 0
  }
}`)

	passJSON := []byte(`{
  "version": "3.13.0",
  "examples": [
    {
      "id": "./spec/models/billing_spec.rb[1:1:1]",
      "description": "charges saved card",
      "full_description": "Billing::Charge when card is valid charges saved card",
      "status": "passed",
      "file_path": "./spec/models/billing_spec.rb",
      "line_number": 42,
      "run_time": 0.110
    }
  ],
  "summary": {"example_count": 1, "failure_count": 0, "errors_outside_of_examples_count": 0}
}`)

	if !SupportedFormat("rspec-json") {
		t.Fatalf("expected rspec-json to be a supported format")
	}

	rep, err := Parse("rspec-json", failJSON, "ruby-specs")
	if err != nil {
		t.Fatalf("Parse rspec-json failed: %v", err)
	}
	if rep.Format != "rspec-json" || len(rep.Observations) != 3 || len(rep.RunErrors) != 0 {
		t.Fatalf("unexpected rspec report summary: format=%q obs=%d runErrs=%d", rep.Format, len(rep.Observations), len(rep.RunErrors))
	}

	failObs := rep.Observations[0]
	if failObs.FilePath != "spec/models/billing_spec.rb" ||
		len(failObs.DescribeHierarchy) != 1 || failObs.DescribeHierarchy[0] != "Billing::Charge when card is valid" ||
		failObs.TestTitle != "charges saved card" ||
		failObs.RawOutcome != OutcomeFailed ||
		failObs.DurationMs != 145 ||
		failObs.ErrorType != "RSpec::Expectations::ExpectationNotMetError" {
		t.Fatalf("unexpected failing RSpec observation: %+v", failObs)
	}

	passObs := rep.Observations[1]
	if passObs.RawOutcome != OutcomePassed || passObs.DurationMs != 25 {
		t.Fatalf("unexpected passing RSpec observation: %+v", passObs)
	}
	pendObs := rep.Observations[2]
	if pendObs.RawOutcome != OutcomeSkipped || pendObs.DiagnosticContext["pending_message"] != "Temporarily skipped pending sandbox update" {
		t.Fatalf("unexpected pending RSpec observation: %+v", pendObs)
	}

	// Verify pass/fail test_key determinism (Invariant #6).
	passRep, err := Parse("rspec-json", passJSON, "ruby-specs")
	if err != nil {
		t.Fatalf("Parse passing rspec-json failed: %v", err)
	}
	orgID, repoID := uuid.New(), uuid.New()
	failKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: failObs.Suite, FilePath: failObs.FilePath, DescribeHierarchy: failObs.DescribeHierarchy, TestTitle: failObs.TestTitle,
	})
	passKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: passRep.Observations[0].Suite, FilePath: passRep.Observations[0].FilePath, DescribeHierarchy: passRep.Observations[0].DescribeHierarchy, TestTitle: passRep.Observations[0].TestTitle,
	})
	if failKey != passKey {
		t.Fatalf("RSpec pass/fail test_key mismatch: %s != %s", failKey, passKey)
	}

	// Stage 1 fingerprinting integration: rspec-expectations filtered, app spec anchored.
	fp := fingerprint.ComputeStage1(fingerprint.FailureInput{
		ErrorType: failObs.ErrorType, ErrorMessage: failObs.ErrorMessage, StackTrace: failObs.StackTrace,
	})
	if fp.ErrorType != "RSpec::Expectations::ExpectationNotMetError" ||
		len(fp.StackAnchor) != 1 || fp.StackAnchor[0] != "spec/models/billing_spec.rb#block (3 levels) in <top (required)>" {
		t.Fatalf("unexpected RSpec Stage 1 fingerprint: %+v", fp)
	}

	// Errors outside of examples (e.g. LoadError / before(:suite) crash) MUST emit a RunError.
	loadErrJSON := []byte(`{
  "version": "3.13.0",
  "messages": ["LoadError: cannot load such file -- billing_helper"],
  "examples": [],
  "summary": {"example_count": 0, "failure_count": 0, "errors_outside_of_examples_count": 1}
}`)
	errRep, err := Parse("rspec-json", loadErrJSON, "ruby-specs")
	if err != nil {
		t.Fatalf("Parse rspec load error failed: %v", err)
	}
	if len(errRep.RunErrors) != 1 {
		t.Fatalf("expected 1 RunError for errors_outside_of_examples_count=1, got %+v", errRep.RunErrors)
	}

	// {"examples": null} MUST be rejected, and summary.failure_count > 0 with 0 failing examples MUST emit a RunError.
	if _, err := Parse("rspec-json", []byte(`{"examples": null}`), "ruby-specs"); err == nil {
		t.Fatalf("expected error for examples: null")
	}
	mismatchRep, err := Parse("rspec-json", []byte(`{"examples":[],"summary":{"failure_count":2,"errors_outside_of_examples_count":0}}`), "ruby-specs")
	if err != nil || len(mismatchRep.RunErrors) != 1 {
		t.Fatalf("expected fail-closed RunError when summary.failure_count > 0 with 0 failing examples, err=%v errs=%+v", err, mismatchRep)
	}
}

func TestParseTRX(t *testing.T) {
	trxFail := []byte(`<?xml version="1.0" encoding="utf-8"?>
<TestRun id="11111111-1111-1111-1111-111111111111" name="ci@runner" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <TestDefinitions>
    <UnitTest name="ChargesCard" storage="/home/runner/work/acme/bin/Release/net8.0/Billing.Tests.dll" id="aaaa-1">
      <Execution id="exec-1" />
      <TestMethod codeBase="/home/runner/work/acme/bin/Release/net8.0/Billing.Tests.dll"
                  adapterTypeName="executor://xunit/VsTestRunner2/netcoreapp"
                  className="Billing.Tests.CheckoutTests, Billing.Tests, Version=1.0.0.0"
                  name="ChargesCard" />
    </UnitTest>
    <UnitTest name="DataDrivenOrder" storage="/home/runner/work/acme/bin/Release/net8.0/Billing.Tests.dll" id="aaaa-2">
      <TestMethod className="Billing.Tests.CheckoutTests" name="DataDrivenOrder" />
    </UnitTest>
    <UnitTest name="SkippedCase" storage="/home/runner/work/acme/bin/Release/net8.0/Billing.Tests.dll" id="aaaa-3">
      <TestMethod className="Billing.Tests.CheckoutTests" name="SkippedCase" />
    </UnitTest>
  </TestDefinitions>
  <Results>
    <UnitTestResult executionId="exec-1" testId="aaaa-1" testName="Billing.Tests.CheckoutTests.ChargesCard(currency: &quot;USD&quot;)"
                    duration="00:00:01.2345000" outcome="Failed">
      <Output>
        <ErrorInfo>
          <Message>Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 503 for order-4210</Message>
          <StackTrace>   at Xunit.Assert.Equal[T](T expected, T actual) in /_/src/xunit.assert/Asserts/EqualityAsserts.cs:line 161
   at Billing.Tests.CheckoutTests.ChargesCard(String currency) in C:\repo\tests\CheckoutTests.cs:line 42</StackTrace>
        </ErrorInfo>
      </Output>
    </UnitTestResult>
    <UnitTestResult executionId="exec-2" testId="aaaa-2" testName="DataDrivenOrder" duration="00:00:00.5000000" outcome="Failed">
      <InnerResults>
        <UnitTestResult executionId="exec-2a" testId="aaaa-2" testName="DataDrivenOrder (row 1)" duration="00:00:00.2000000" outcome="Passed" />
        <UnitTestResult executionId="exec-2b" testId="aaaa-2" testName="DataDrivenOrder (row 2)" duration="00:00:00.3000000" outcome="Failed">
          <Output>
            <ErrorInfo>
              <Message>Assert.True() Failure</Message>
              <StackTrace>   at Billing.Tests.CheckoutTests.DataDrivenOrder(Int32 row) in /home/runner/work/acme/tests/CheckoutTests.cs:line 88</StackTrace>
            </ErrorInfo>
          </Output>
        </UnitTestResult>
      </InnerResults>
    </UnitTestResult>
    <UnitTestResult executionId="exec-3" testId="aaaa-3" testName="Billing.Tests.CheckoutTests.SkippedCase" duration="00:00:00.0010000" outcome="NotExecuted" />
  </Results>
  <ResultSummary outcome="Failed" />
</TestRun>`)

	trxPass := []byte(`<?xml version="1.0" encoding="utf-8"?>
<TestRun id="22222222-2222-2222-2222-222222222222" name="dev@mac" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <TestDefinitions>
    <UnitTest name="ChargesCard" storage="C:\Users\dev\acme\bin\Debug\net8.0\Billing.Tests.dll" id="bbbb-1">
      <TestMethod className="Billing.Tests.CheckoutTests" name="ChargesCard" />
    </UnitTest>
  </TestDefinitions>
  <Results>
    <UnitTestResult executionId="exec-9" testId="bbbb-1" testName="Billing.Tests.CheckoutTests.ChargesCard(currency: &quot;USD&quot;)"
                    duration="00:00:00.9000000" outcome="Passed" />
  </Results>
  <ResultSummary outcome="Completed" />
</TestRun>`)

	if !SupportedFormat("trx") {
		t.Fatalf("expected trx to be a supported format")
	}

	rep, err := Parse("trx", trxFail, "dotnet-unit")
	if err != nil {
		t.Fatalf("Parse trx failed: %v", err)
	}
	// 1 failing ChargesCard + 2 flattened InnerResults (parent omitted!) + 1 NotExecuted = 4 observations.
	if rep.Format != "trx" || len(rep.Observations) != 4 || len(rep.RunErrors) != 0 {
		t.Fatalf("unexpected trx report: format=%q obs=%d runErrs=%d", rep.Format, len(rep.Observations), len(rep.RunErrors))
	}

	first := rep.Observations[0]
	if first.FilePath != "Billing.Tests.CheckoutTests" ||
		len(first.DescribeHierarchy) != 1 || first.DescribeHierarchy[0] != "Billing.Tests.CheckoutTests" ||
		first.TestTitle != `ChargesCard(currency: "USD")` ||
		first.RawOutcome != OutcomeFailed ||
		first.DurationMs != 1235 {
		t.Fatalf("unexpected TRX failing observation: %+v", first)
	}
	if rep.Observations[1].RawOutcome != OutcomePassed || rep.Observations[2].RawOutcome != OutcomeFailed || rep.Observations[3].RawOutcome != OutcomeSkipped {
		t.Fatalf("unexpected inner/skipped TRX outcomes: %+v", rep.Observations[1:])
	}

	// Cross-platform pass/fail test_key determinism (different storage DLL path + Debug vs Release).
	passRep, err := Parse("trx", trxPass, "dotnet-unit")
	if err != nil {
		t.Fatalf("Parse passing trx failed: %v", err)
	}
	orgID, repoID := uuid.New(), uuid.New()
	failKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: first.Suite, FilePath: first.FilePath, DescribeHierarchy: first.DescribeHierarchy, TestTitle: first.TestTitle,
	})
	passKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: passRep.Observations[0].Suite, FilePath: passRep.Observations[0].FilePath, DescribeHierarchy: passRep.Observations[0].DescribeHierarchy, TestTitle: passRep.Observations[0].TestTitle,
	})
	if failKey != passKey {
		t.Fatalf("TRX cross-platform pass/fail test_key mismatch: %s != %s", failKey, passKey)
	}

	// Stage 1 fingerprinting integration.
	fp := fingerprint.ComputeStage1(fingerprint.FailureInput{
		ErrorType: first.ErrorType, ErrorMessage: first.ErrorMessage, StackTrace: first.StackTrace,
	})
	if fp.ErrorType != "EqualException" ||
		len(fp.StackAnchor) != 1 || fp.StackAnchor[0] != "tests/CheckoutTests.cs#Billing.Tests.CheckoutTests.ChargesCard" {
		t.Fatalf("unexpected TRX Stage 1 fingerprint: %+v", fp)
	}

	// Test host crash in ResultSummary/RunInfos MUST emit a fail-closed RunError.
	crashTRX := []byte(`<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <Results />
  <ResultSummary outcome="Aborted">
    <RunInfos>
      <RunInfo outcome="Error"><Text>The active test run was aborted. Reason: Test host process crashed</Text></RunInfo>
    </RunInfos>
  </ResultSummary>
</TestRun>`)
	crashRep, err := Parse("trx", crashTRX, "dotnet-unit")
	if err != nil {
		t.Fatalf("Parse crashed trx failed: %v", err)
	}
	if len(crashRep.RunErrors) != 1 {
		t.Fatalf("expected 1 RunError for TRX test host crash, got %+v", crashRep.RunErrors)
	}

	if got := parseTRXDurationMs("1.00:01:02.5000000"); got != (86400+62)*1000+500 {
		t.Fatalf("unexpected multi-day TRX duration ms: %d", got)
	}
	if got := parseTRXDurationMs("-1.00:00:05"); got != 0 {
		t.Fatalf("expected negative TRX duration to return 0, got %d", got)
	}
}

func TestParseRustNextestAndCargoTestJSON(t *testing.T) {
	if !SupportedFormat("rust-nextest") || !SupportedFormat("cargo-test-json") {
		t.Fatalf("expected rust-nextest and cargo-test-json to be supported formats")
	}

	// 1. cargo-test-json / libtest-json-plus NDJSON stream (with nextest retry flaky + timeout + failure).
	ndjson := []byte(`{"type":"suite","event":"started","test_count":4,"nextest":{"crate":"billing","test_binary":"integration","kind":"test"}}
{"type":"test","event":"started","name":"billing::integration$checkout::tests::charges_card"}
{"type":"test","name":"billing::integration$checkout::tests::charges_card","event":"failed","exec_time":0.042,"stdout":"thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:42:9:\nassertion ` + "`left == right`" + ` failed\n  left: 503\n right: 200\n"}
{"type":"test","event":"started","name":"billing::integration$checkout::tests::flaky_retry"}
{"type":"test","name":"billing::integration$checkout::tests::flaky_retry","event":"failed","exec_time":0.015,"stdout":"transient timeout"}
{"type":"test","name":"billing::integration$checkout::tests::flaky_retry","event":"ok","exec_time":0.010}
{"type":"test","event":"started","name":"billing::integration$checkout::tests::hangs"}
{"type":"test","name":"billing::integration$checkout::tests::hangs","event":"timeout","exec_time":30.0}
{"type":"test","name":"billing::integration$checkout::tests::ignored_case","event":"ignored"}
{"type":"suite","event":"failed","passed":1,"failed":2,"ignored":1}
`)

	rep, err := Parse("cargo-test-json", ndjson, "rust-unit")
	if err != nil {
		t.Fatalf("Parse cargo-test-json failed: %v", err)
	}
	if rep.Format != "cargo-test-json" || len(rep.Observations) != 4 || len(rep.RunErrors) != 0 {
		t.Fatalf("unexpected cargo-test-json report: format=%q obs=%d runErrs=%d", rep.Format, len(rep.Observations), len(rep.RunErrors))
	}

	failObs := rep.Observations[0]
	if failObs.FilePath != "billing::integration" ||
		len(failObs.DescribeHierarchy) != 2 || failObs.DescribeHierarchy[0] != "checkout" || failObs.DescribeHierarchy[1] != "tests" ||
		failObs.TestTitle != "charges_card" ||
		failObs.RawOutcome != OutcomeFailed ||
		failObs.DurationMs != 42 ||
		failObs.ErrorType != "RustAssertionError" {
		t.Fatalf("unexpected Rust failing observation: %+v", failObs)
	}
	if rep.Observations[1].RawOutcome != OutcomeFlaky || rep.Observations[1].RetryCount != 1 {
		t.Fatalf("expected flaky retry observation, got %+v", rep.Observations[1])
	}
	if rep.Observations[2].RawOutcome != OutcomeTimedOut || rep.Observations[2].ErrorType != "TimeoutError" {
		t.Fatalf("expected timed_out observation, got %+v", rep.Observations[2])
	}
	if rep.Observations[3].RawOutcome != OutcomeSkipped {
		t.Fatalf("expected ignored -> skipped, got %+v", rep.Observations[3])
	}

	// Pass/fail identity determinism for Rust libtest-json.
	passNDJSON := []byte(`{"type":"suite","event":"started","test_count":1,"nextest":{"crate":"billing","test_binary":"integration","kind":"test"}}
{"type":"test","name":"billing::integration$checkout::tests::charges_card","event":"ok","exec_time":0.020}
{"type":"suite","event":"ok","passed":1,"failed":0}
`)
	passRep, err := Parse("rust-nextest", passNDJSON, "rust-unit")
	if err != nil {
		t.Fatalf("Parse rust-nextest NDJSON failed: %v", err)
	}
	orgID, repoID := uuid.New(), uuid.New()
	failKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: failObs.Suite, FilePath: failObs.FilePath, DescribeHierarchy: failObs.DescribeHierarchy, TestTitle: failObs.TestTitle,
	})
	passKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite: passRep.Observations[0].Suite, FilePath: passRep.Observations[0].FilePath, DescribeHierarchy: passRep.Observations[0].DescribeHierarchy, TestTitle: passRep.Observations[0].TestTitle,
	})
	if failKey != passKey {
		t.Fatalf("Rust pass/fail test_key mismatch: %s != %s", failKey, passKey)
	}

	// 2. rust-nextest JUnit XML auto-detection.
	nextestJUnit := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="2" failures="1">
  <testsuite name="billing::integration" tests="2" failures="1">
    <testcase name="checkout::tests::charges_card" classname="billing::integration" time="0.045">
      <failure type="test failure">thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:42:9:
assertion ` + "`left == right`" + ` failed
  left: 503
 right: 200</failure>
    </testcase>
    <testcase name="checkout::tests::refunds_card" classname="billing::integration" time="0.010" />
  </testsuite>
</testsuites>`)
	junitRep, err := Parse("rust-nextest", nextestJUnit, "rust-unit")
	if err != nil {
		t.Fatalf("Parse rust-nextest JUnit failed: %v", err)
	}
	if junitRep.Format != "rust-nextest" || len(junitRep.Observations) != 2 {
		t.Fatalf("unexpected rust-nextest JUnit report: %+v", junitRep)
	}
	if junitRep.Observations[0].FilePath != "billing::integration" || junitRep.Observations[0].TestTitle != "charges_card" {
		t.Fatalf("unexpected rust-nextest JUnit identity: %+v", junitRep.Observations[0])
	}
	// Verify cross-format test_key parity between cargo-test-json and rust-nextest JUnit XML!
	junitKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite:             junitRep.Observations[0].Suite,
		FilePath:          junitRep.Observations[0].FilePath,
		DescribeHierarchy: junitRep.Observations[0].DescribeHierarchy,
		TestTitle:         junitRep.Observations[0].TestTitle,
	})
	if junitKey != failKey {
		t.Fatalf("rust-nextest JUnit XML and cargo-test-json test_key mismatch: %s != %s (junit=%+v)", junitKey, failKey, junitRep.Observations[0])
	}

	// 3. Incomplete/crashed suite (started without terminal ok/failed) MUST emit a RunError + interrupted test.
	crashed := []byte(`{"type":"suite","event":"started","test_count":1}
{"type":"test","event":"started","name":"checkout::tests::segfaults"}
`)
	crashRep, err := Parse("cargo-test-json", crashed, "rust-unit")
	if err != nil {
		t.Fatalf("Parse crashed cargo-test-json failed: %v", err)
	}
	if len(crashRep.RunErrors) != 1 || len(crashRep.Observations) != 1 || crashRep.Observations[0].RawOutcome != OutcomeInterrupted {
		t.Fatalf("expected RunError and interrupted observation on crashed suite, got obs=%+v errs=%+v", crashRep.Observations, crashRep.RunErrors)
	}

	// 4. Fail-closed regression: suite failed after flaky retry (zero final failing tests) MUST emit RunError,
	// and two unprefixed cargo test binaries with identical test name MUST NOT merge into OutcomeFlaky.
	flakyThenSuiteFail := []byte(`{"type":"suite","event":"started","test_count":1}
{"type":"test","name":"tests::smoke","event":"failed","exec_time":0.01,"stdout":"transient"}
{"type":"test","name":"tests::smoke","event":"ok","exec_time":0.01}
{"type":"suite","event":"failed","passed":1,"failed":0}
`)
	flakyFailRep, err := Parse("cargo-test-json", flakyThenSuiteFail, "rust-unit")
	if err != nil {
		t.Fatalf("parse flaky-then-suite-fail: %v", err)
	}
	if len(flakyFailRep.RunErrors) != 1 {
		t.Fatalf("expected fail-closed RunError when suite failed with 0 final failing tests, got %+v", flakyFailRep.RunErrors)
	}

	twoUnprefixedSuites := []byte(`{"type":"suite","event":"started","test_count":1}
{"type":"test","name":"tests::smoke","event":"failed","exec_time":0.01,"stdout":"binary 1 failed"}
{"type":"suite","event":"failed","passed":0,"failed":1}
{"type":"suite","event":"started","test_count":1}
{"type":"test","name":"tests::smoke","event":"ok","exec_time":0.01}
{"type":"suite","event":"ok","passed":1,"failed":0}
`)
	multiBinRep, err := Parse("cargo-test-json", twoUnprefixedSuites, "rust-unit")
	if err != nil {
		t.Fatalf("parse two unprefixed suites: %v", err)
	}
	if len(multiBinRep.Observations) != 2 || multiBinRep.Observations[0].RawOutcome != OutcomeFailed || multiBinRep.Observations[1].RawOutcome != OutcomePassed {
		t.Fatalf("expected two unprefixed binaries not to collide into flaky, got %+v", multiBinRep.Observations)
	}
}
