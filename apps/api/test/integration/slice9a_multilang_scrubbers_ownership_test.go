package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func TestSlice9A_CrossLanguageReportIngestion_RSpecTRXAndRust(t *testing.T) {
	qSvc := quarantine.NewService(sharedEnv.appPool)
	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: false,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter: rc,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	orgA := seedOrg(t, "slice9a-lang-org-a")
	orgB := seedOrg(t, "slice9a-lang-org-b")
	repoA := seedRepo(t, orgA.ID, "acme/polyglot-service")
	_ = seedRepo(t, orgB.ID, "globex/other-service")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "orgA-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "orgB-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})

	// 1. RSpec JSON: ingest failure -> quarantine -> second failure on another runner masks cleanly.
	rspecFail1 := `{
  "version": "3.13.0",
  "examples": [
    {
      "id": "./spec/models/billing_spec.rb[1:1]",
      "description": "charges saved card",
      "full_description": "Billing::Charge charges saved card",
      "status": "failed",
      "file_path": "./spec/models/billing_spec.rb",
      "run_time": 0.12,
      "exception": {
        "class": "RSpec::Expectations::ExpectationNotMetError",
        "message": "expected 200 for order-88123 at 2027-01-01T10:00:00Z, got 503",
        "backtrace": [
          "/usr/local/bundle/gems/rspec-expectations-3.13.0/lib/rspec/expectations/fail_with.rb:35:in 'fail_with'",
          "/home/runner/work/app/spec/models/billing_spec.rb:44:in 'block in <top (required)>'"
        ]
      }
    }
  ],
  "summary": {"example_count": 1, "failure_count": 1, "errors_outside_of_examples_count": 0}
}`
	resp, body := doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "main",
		"commit_sha":    "1111111111111111111111111111111111111111",
		"suite":         "ruby-rspec",
		"report_format": "rspec-json",
		"raw_report":    rspecFail1,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("rspec ingest 1 status=%d body=%s", resp.StatusCode, string(body))
	}
	var rspecIngest1 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &rspecIngest1); err != nil {
		t.Fatalf("decode rspec ingest 1: %v", err)
	}
	if rspecIngest1.CIVerdict != quarantine.VerdictFail || len(rspecIngest1.Results) != 1 || rspecIngest1.Results[0].EffectiveOutcome != quarantine.EffectiveUnquarantinedFailure {
		t.Fatalf("unexpected rspec ingest 1 result: %+v", rspecIngest1)
	}

	// Quarantine the RSpec spec using the failing signal.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     rspecIngest1.Results[0].TestSpecID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky RSpec billing gateway timeout",
		"failure": map[string]any{
			"error_type":    "RSpec::Expectations::ExpectationNotMetError",
			"error_message": "expected 200 for order-88123 at 2027-01-01T10:00:00Z, got 503",
			"stack_trace":   "/home/runner/work/app/spec/models/billing_spec.rb:44:in 'block in <top (required)>'",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine rspec status=%d body=%s", resp.StatusCode, string(body))
	}
	var rspecQR quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &rspecQR); err != nil {
		t.Fatalf("decode rspec quarantine: %v", err)
	}

	// Ingest RSpec failure from a different machine/line/order ID -> QUARANTINED_KNOWN & pass.
	rspecFail2 := `{
  "version": "3.13.0",
  "examples": [
    {
      "id": "./spec/models/billing_spec.rb[1:1]",
      "description": "charges saved card",
      "full_description": "Billing::Charge charges saved card",
      "status": "failed",
      "file_path": "./spec/models/billing_spec.rb",
      "run_time": 0.14,
      "exception": {
        "class": "RSpec::Expectations::ExpectationNotMetError",
        "message": "expected 200 for order-10422 at 2027-01-02T14:22:11Z, got 503",
        "backtrace": [
          "/Users/dev/.rbenv/versions/3.3.0/lib/ruby/gems/3.3.0/gems/rspec-core-3.13.0/lib/rspec/core/example.rb:263:in 'instance_exec'",
          "./spec/models/billing_spec.rb:52:in 'block in <top (required)>'"
        ]
      }
    }
  ],
  "summary": {"example_count": 1, "failure_count": 1, "errors_outside_of_examples_count": 0}
}`
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "feature/checkout",
		"commit_sha":    "2222222222222222222222222222222222222222",
		"suite":         "ruby-rspec",
		"report_format": "rspec-json",
		"raw_report":    rspecFail2,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("rspec ingest 2 status=%d body=%s", resp.StatusCode, string(body))
	}
	var rspecIngest2 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &rspecIngest2); err != nil {
		t.Fatalf("decode rspec ingest 2: %v", err)
	}
	if rspecIngest2.CIVerdict != quarantine.VerdictPass || rspecIngest2.Results[0].EffectiveOutcome != quarantine.EffectiveQuarantinedKnown {
		t.Fatalf("expected RSpec cross-runner failure masked as QUARANTINED_KNOWN/pass, got verdict=%s res=%+v", rspecIngest2.CIVerdict, rspecIngest2.Results[0])
	}

	// 2. C# TRX: Windows fail -> quarantine -> Linux fail matches exact test_key + Stage 1 hash.
	trxWin := `<?xml version="1.0" encoding="utf-8"?>
<TestRun id="11111111-1111-1111-1111-111111111111" name="win@ci" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <TestDefinitions>
    <UnitTest name="ChargesCard" storage="C:\runner\bin\Release\net8.0\Billing.Tests.dll" id="t-1">
      <TestMethod className="Billing.Tests.CheckoutTests" name="ChargesCard" />
    </UnitTest>
  </TestDefinitions>
  <Results>
    <UnitTestResult executionId="e-1" testId="t-1" testName="Billing.Tests.CheckoutTests.ChargesCard" duration="00:00:01.2000000" outcome="Failed">
      <Output>
        <ErrorInfo>
          <Message>Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 503 for order-4210</Message>
          <StackTrace>   at Xunit.Assert.Equal[T](T expected, T actual) in /_/src/xunit.assert/Asserts/EqualityAsserts.cs:line 161
   at Billing.Tests.CheckoutTests.ChargesCard() in C:\repo\tests\CheckoutTests.cs:line 42</StackTrace>
        </ErrorInfo>
      </Output>
    </UnitTestResult>
  </Results>
  <ResultSummary outcome="Failed" />
</TestRun>`
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "main",
		"commit_sha":    "3333333333333333333333333333333333333333",
		"suite":         "dotnet-xunit",
		"report_format": "trx",
		"raw_report":    trxWin,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("trx ingest 1 status=%d body=%s", resp.StatusCode, string(body))
	}
	var trxIngest1 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &trxIngest1); err != nil {
		t.Fatalf("decode trx ingest 1: %v", err)
	}
	if trxIngest1.CIVerdict != quarantine.VerdictFail || len(trxIngest1.Results) != 1 {
		t.Fatalf("unexpected trx ingest 1: %+v", trxIngest1)
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     trxIngest1.Results[0].TestSpecID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky xUnit checkout test",
		"failure": map[string]any{
			"error_message": "Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 503 for order-4210",
			"stack_trace":   "   at Billing.Tests.CheckoutTests.ChargesCard() in C:\\repo\\tests\\CheckoutTests.cs:line 42",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine trx status=%d body=%s", resp.StatusCode, string(body))
	}

	trxLinux := `<?xml version="1.0" encoding="utf-8"?>
<TestRun id="22222222-2222-2222-2222-222222222222" name="linux@ci" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <TestDefinitions>
    <UnitTest name="ChargesCard" storage="/home/runner/work/acme/bin/Debug/net8.0/Billing.Tests.dll" id="t-9">
      <TestMethod className="Billing.Tests.CheckoutTests" name="ChargesCard" />
    </UnitTest>
  </TestDefinitions>
  <Results>
    <UnitTestResult executionId="e-9" testId="t-9" testName="Billing.Tests.CheckoutTests.ChargesCard" duration="00:00:00.8000000" outcome="Failed">
      <Output>
        <ErrorInfo>
          <Message>Xunit.Sdk.EqualException: Assert.Equal() Failure: Expected 200, Actual 500 for order-9991</Message>
          <StackTrace>   at Billing.Tests.CheckoutTests.ChargesCard() in /home/runner/work/acme/tests/CheckoutTests.cs:line 58</StackTrace>
        </ErrorInfo>
      </Output>
    </UnitTestResult>
  </Results>
  <ResultSummary outcome="Failed" />
</TestRun>`
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "main",
		"commit_sha":    "4444444444444444444444444444444444444444",
		"suite":         "dotnet-xunit",
		"report_format": "trx",
		"raw_report":    trxLinux,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("trx ingest 2 status=%d body=%s", resp.StatusCode, string(body))
	}
	var trxIngest2 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &trxIngest2); err != nil {
		t.Fatalf("decode trx ingest 2: %v", err)
	}
	if trxIngest2.CIVerdict != quarantine.VerdictPass || trxIngest2.Results[0].EffectiveOutcome != quarantine.EffectiveQuarantinedKnown {
		t.Fatalf("expected cross-platform Linux TRX failure masked as QUARANTINED_KNOWN/pass, got verdict=%s res=%+v", trxIngest2.CIVerdict, trxIngest2.Results[0])
	}

	// 3. Rust cargo-test-json -> quarantine -> rust-nextest JUnit XML matches exact Stage 1 hash.
	rustNDJSON := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":1,"nextest":{"crate":"billing","test_binary":"integration","kind":"test"}}`,
		`{"type":"test","name":"billing::integration$checkout::tests::charges_card","event":"failed","exec_time":0.042,"stdout":"thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:42:9:\nassertion ` + "`left == right`" + ` failed\n  left: 503\n right: 200\n"}`,
		`{"type":"suite","event":"failed","passed":0,"failed":1}`,
	}, "\n")
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "main",
		"commit_sha":    "5555555555555555555555555555555555555555",
		"suite":         "rust-nextest",
		"report_format": "cargo-test-json",
		"raw_report":    rustNDJSON,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("rust ingest 1 status=%d body=%s", resp.StatusCode, string(body))
	}
	var rustIngest1 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &rustIngest1); err != nil {
		t.Fatalf("decode rust ingest 1: %v", err)
	}
	if rustIngest1.CIVerdict != quarantine.VerdictFail || len(rustIngest1.Results) != 1 {
		t.Fatalf("unexpected rust ingest 1: %+v", rustIngest1)
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     rustIngest1.Results[0].TestSpecID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky Rust billing test",
		"failure": map[string]any{
			"error_type":    "RustAssertionError",
			"error_message": "thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:42:9:\nassertion `left == right` failed\nleft: 503\nright: 200",
			"stack_trace":   "thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:42:9:",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("quarantine rust status=%d body=%s", resp.StatusCode, string(body))
	}

	rustNextestXML := `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="1" failures="1">
  <testsuite name="billing::integration" tests="1" failures="1">
    <testcase name="checkout::tests::charges_card" classname="billing::integration" time="0.045">
      <failure type="RustAssertionError">thread 'checkout::tests::charges_card' panicked at crates/billing/src/client.rs:88:12:
assertion ` + "`left == right`" + ` failed
left: 500
right: 200</failure>
    </testcase>
  </testsuite>
</testsuites>`
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"branch":        "main",
		"commit_sha":    "6666666666666666666666666666666666666666",
		"suite":         "rust-nextest",
		"report_format": "rust-nextest",
		"raw_report":    rustNextestXML,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("rust nextest xml ingest status=%d body=%s", resp.StatusCode, string(body))
	}
	var rustIngest2 quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &rustIngest2); err != nil {
		t.Fatalf("decode rust ingest 2: %v", err)
	}
	if rustIngest2.CIVerdict != quarantine.VerdictPass || rustIngest2.Results[0].EffectiveOutcome != quarantine.EffectiveQuarantinedKnown {
		t.Fatalf("expected rust-nextest XML failure masked as QUARANTINED_KNOWN/pass, got verdict=%s res=%+v", rustIngest2.CIVerdict, rustIngest2.Results[0])
	}

	// 4. Cross-Tenant Negative RLS Isolation (Org B cannot access Org A's repo or quarantines).
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/quarantines/"+rspecQR.ID.String(), keyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant quarantine GET, got %d", resp.StatusCode)
	}
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyB, map[string]any{
		"repo_id":       repoA,
		"run_type":      "ci",
		"report_format": "rspec-json",
		"raw_report":    rspecFail1,
	})
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 404/403 for cross-tenant ingest, got %d", resp.StatusCode)
	}
}

func TestSlice9A_DeclarativeRE2Scrubbers_ActiveQuarantinePreservationAndMigration(t *testing.T) {
	qSvc := quarantine.NewService(sharedEnv.appPool)
	rc, err := quarantine.NewRiverClient(sharedEnv.appPool, qSvc, noopWorkflowDispatcher{}, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: false,
	})
	if err != nil {
		t.Fatalf("new river client: %v", err)
	}
	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		JobInserter: rc,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	orgA := seedOrg(t, "slice9a-scrubber-org-a")
	orgB := seedOrg(t, "slice9a-scrubber-org-b")
	repoA1 := seedRepo(t, orgA.ID, "acme/scrubber-repo-1")
	repoA2 := seedRepo(t, orgA.ID, "acme/scrubber-repo-2")
	_ = seedRepo(t, orgB.ID, "globex/scrubber-repo-b")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "orgA-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})
	_, keyAgentA := seedAPIKey(t, orgA.ID, nil, "orgA-agent", "agent", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantinePropose,
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "orgB-admin", "user", []string{
		quarantine.ScopeRunsIngest,
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})

	// 1. Enable drift_blocks_ci=true on repoA1 (strictest setting: any spurious drift FAILS CI).
	resp, body := doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA1.String()+"/policy", keyA, map[string]any{
		"drift_blocks_ci": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set drift_blocks_ci failed (%d): %s", resp.StatusCode, string(body))
	}

	// 2. Ingest initial failure BEFORE enabling custom RE2 scrubbers or ignore_frame_prefixes.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA1,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "aaa0001112223334445556667778889990001111",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/billing.spec.ts",
				"test_title":    "charges tenant account",
				"raw_outcome":   "failed",
				"error_type":    "ExpectError",
				"error_message": "ExpectError: charge failed for acct_12345 status 503",
				"stack_trace":   "ExpectError: charge failed\n    at retryWrapper (/repo/packages/test-helpers/retry.ts:12:4)\n    at submit (/repo/tests/billing.spec.ts:44:8)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("initial ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var initIngest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &initIngest); err != nil {
		t.Fatalf("decode initial ingest: %v", err)
	}
	spec1ID := initIngest.Results[0].TestSpecID

	// Quarantine spec1 under default (legacy) fingerprint rules.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"test_spec_id":     spec1ID,
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky billing sandbox account flake",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: charge failed for acct_12345 status 503",
			"stack_trace":   "ExpectError: charge failed\n    at retryWrapper (/repo/packages/test-helpers/retry.ts:12:4)\n    at submit (/repo/tests/billing.spec.ts:44:8)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine 1 failed (%d): %s", resp.StatusCode, string(body))
	}
	var qr1 quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qr1); err != nil {
		t.Fatalf("decode qr1: %v", err)
	}
	if len(qr1.Signatures) != 1 || qr1.Signatures[0].RulesRevision != "" {
		t.Fatalf("expected 1 legacy signature with empty rules_revision, got %+v", qr1.Signatures)
	}

	// Create a second active quarantine manually (ZERO test_run_results rows, testing Pass B + legacy fallback).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA1,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "tests/sync.spec.ts",
			"test_title": "syncs tenant invoice",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Manual quarantine prior to scrubber rules",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: sync failed for acct-55555",
			"stack_trace":   "ExpectError: sync failed\n    at syncNow (/repo/tests/sync.spec.ts:20:4)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create manual quarantine 2 failed (%d): %s", resp.StatusCode, string(body))
	}

	// 3. Reject invalid RE2 / empty-matching regex / agent caller / cross-tenant caller.
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA1.String()+"/policy", keyA, map[string]any{
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "bad", "pattern": "a*", "replacement": "<X>"},
		},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty-matching RE2 scrubber, got %d", resp.StatusCode)
	}
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA1.String()+"/policy", keyAgentA, map[string]any{
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "acct", "pattern": "acct_[0-9]+", "replacement": "<ACCT_ID>"},
		},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent updating fingerprint rules, got %d", resp.StatusCode)
	}
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA1.String()+"/policy", keyB, map[string]any{
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "acct", "pattern": "acct_[0-9]+", "replacement": "<ACCT_ID>"},
		},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant Org B policy update on repoA1, got %d", resp.StatusCode)
	}

	// 4. Enable declarative RE2 scrubbers + ignore_frame_prefixes on repoA1 while both quarantines are active!
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA1.String()+"/policy", keyA, map[string]any{
		"drift_blocks_ci": true,
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "acct_underscore", "pattern": "acct_[0-9]+", "replacement": "<ACCT_ID>"},
			{"name": "acct_dash", "pattern": "acct-[0-9]+", "replacement": "<ACCT_ID>"},
		},
		"fingerprint_ignore_frame_prefixes": []string{"packages/test-helpers/"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable scrubbers on repoA1 failed (%d): %s", resp.StatusCode, string(body))
	}
	var updatedPol quarantine.EffectivePolicyWithBudget
	if err := json.Unmarshal(body, &updatedPol); err != nil {
		t.Fatalf("decode updated policy: %v", err)
	}
	if !strings.HasPrefix(updatedPol.Effective.FingerprintRulesRevision, "fprv1:") {
		t.Fatalf("expected fprv1 revision on policy, got %q", updatedPol.Effective.FingerprintRulesRevision)
	}

	// Verify transactional migration appended a versioned alias signature while preserving the original (Invariant #10).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodGet, "/api/v1/quarantines/"+qr1.ID.String(), keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get qr1 after migration failed (%d): %s", resp.StatusCode, string(body))
	}
	var qr1After quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qr1After); err != nil {
		t.Fatalf("decode qr1After: %v", err)
	}
	if len(qr1After.Signatures) < 2 {
		t.Fatalf("expected original + migrated alias signature on qr1, got %+v", qr1After.Signatures)
	}
	sawMigratedRev := false
	for _, sig := range qr1After.Signatures {
		if sig.RulesRevision == updatedPol.Effective.FingerprintRulesRevision && strings.Contains(sig.NormalizedMessage, "<ACCT_ID>") {
			sawMigratedRev = true
		}
	}
	if !sawMigratedRev {
		t.Fatalf("expected migrated signature with revision %q and <ACCT_ID>, got %+v", updatedPol.Effective.FingerprintRulesRevision, qr1After.Signatures)
	}

	// Verify immutable domain_events audit entry `quarantine.signatures.migrated` exists under tenant RLS.
	var migratedEventCount int
	err = tenant.WithTenantTx(tenant.WithContext(context.Background(), tenant.Context{OrgID: orgA.ID}), sharedEnv.appPool, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT COUNT(*) FROM domain_events WHERE org_id = $1 AND aggregate_id = $2 AND event_type = 'quarantine.signatures.migrated'`,
			orgA.ID, repoA1,
		).Scan(&migratedEventCount)
	})
	if err != nil || migratedEventCount < 1 {
		t.Fatalf("expected quarantine.signatures.migrated domain event, count=%d err=%v", migratedEventCount, err)
	}

	// 5. CRITICAL REGRESSION ASSERTION (PR #35 / Slice 9A):
	// Immediately after enabling the scrubber rule with drift_blocks_ci=true, incoming failures
	// with new tenant IDs (acct_99999 & acct-77777) and different helper frames MUST stay QUARANTINED_KNOWN
	// and return ci_verdict="pass" (ZERO spurious DRIFT_DETECTED!).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA1,
		"run_type":   "ci",
		"branch":     "feature/next",
		"commit_sha": "bbb0001112223334445556667778889990002222",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/billing.spec.ts",
				"test_title":    "charges tenant account",
				"raw_outcome":   "failed",
				"error_type":    "ExpectError",
				"error_message": "ExpectError: charge failed for acct_99999 status 500",
				"stack_trace":   "ExpectError: charge failed\n    at otherWrapper (/repo/packages/test-helpers/wrap.ts:99:1)\n    at submit (/repo/tests/billing.spec.ts:52:8)",
			},
			{
				"suite":         "web-e2e",
				"file_path":     "tests/sync.spec.ts",
				"test_title":    "syncs tenant invoice",
				"raw_outcome":   "failed",
				"error_type":    "ExpectError",
				"error_message": "ExpectError: sync failed for acct-77777",
				"stack_trace":   "ExpectError: sync failed\n    at syncNow (/repo/tests/sync.spec.ts:28:4)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("post-scrubber ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var postScrubIngest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &postScrubIngest); err != nil {
		t.Fatalf("decode postScrubIngest: %v", err)
	}
	if postScrubIngest.CIVerdict != quarantine.VerdictPass ||
		postScrubIngest.Summary.QuarantinedKnown != 2 ||
		postScrubIngest.Summary.QuarantinedDrift != 0 {
		t.Fatalf("expected BOTH active quarantines to stay QUARANTINED_KNOWN/pass after enabling scrubbers, got verdict=%s summary=%+v results=%+v",
			postScrubIngest.CIVerdict, postScrubIngest.Summary, postScrubIngest.Results)
	}
	if postScrubIngest.ResolvedPolicy.Effective.FingerprintRulesRevision != updatedPol.Effective.FingerprintRulesRevision {
		t.Fatalf("expected resolved_policy on test_run to record fingerprint_rules_revision")
	}

	// 6. A genuinely different failure MUST still trigger QUARANTINED_DRIFT and fail CI (drift_blocks_ci=true).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA1,
		"run_type":   "ci",
		"branch":     "feature/regression",
		"commit_sha": "ccc0001112223334445556667778889990003333",
		"observations": []map[string]any{
			{
				"suite":         "web-e2e",
				"file_path":     "tests/billing.spec.ts",
				"test_title":    "charges tenant account",
				"raw_outcome":   "failed",
				"error_type":    "DatabaseConnectionError",
				"error_message": "DatabaseConnectionError: ECONNREFUSED postgres",
				"stack_trace":   "DatabaseConnectionError: ECONNREFUSED\n    at connect (/repo/src/db/pool.ts:15:3)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("drift ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var driftIngest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &driftIngest); err != nil {
		t.Fatalf("decode driftIngest: %v", err)
	}
	if driftIngest.CIVerdict != quarantine.VerdictFail || driftIngest.Summary.QuarantinedDrift != 1 {
		t.Fatalf("expected genuine new error to trigger QUARANTINED_DRIFT/fail, got verdict=%s summary=%+v", driftIngest.CIVerdict, driftIngest.Summary)
	}

	// 7. Org-level scrubber policy update MUST migrate active quarantines on inheriting repoA2 too.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA2,
		"identity": map[string]any{
			"suite":      "api",
			"file_path":  "tests/org_inherit.spec.ts",
			"test_title": "handles org token",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Pre-org-scrubber quarantine",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: denied for cust_11111",
			"stack_trace":   "ExpectError: denied\n    at verify (/repo/tests/org_inherit.spec.ts:10:2)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repoA2 quarantine failed (%d): %s", resp.StatusCode, string(body))
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/orgs/current/policy", keyA, map[string]any{
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "cust_id", "pattern": "cust_[0-9]+", "replacement": "<CUST_ID>"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update org policy with scrubbers failed (%d): %s", resp.StatusCode, string(body))
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA2,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "ddd0001112223334445556667778889990004444",
		"observations": []map[string]any{
			{
				"suite":         "api",
				"file_path":     "tests/org_inherit.spec.ts",
				"test_title":    "handles org token",
				"raw_outcome":   "failed",
				"error_type":    "ExpectError",
				"error_message": "ExpectError: denied for cust_99999",
				"stack_trace":   "ExpectError: denied\n    at verify (/repo/tests/org_inherit.spec.ts:14:2)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("repoA2 post-org-scrubber ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var repoA2Ingest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &repoA2Ingest); err != nil {
		t.Fatalf("decode repoA2Ingest: %v", err)
	}
	if repoA2Ingest.CIVerdict != quarantine.VerdictPass || repoA2Ingest.Summary.QuarantinedKnown != 1 {
		t.Fatalf("expected org-policy migrated quarantine on repoA2 to match QUARANTINED_KNOWN/pass, got %+v", repoA2Ingest)
	}

	// 8. Syncing quarantine.yaml with a NEW RE2 scrubber (`req_[a-z0-9]+ -> <REQ_ID>`) MUST
	// migrate active quarantines atomically so req_alpha -> req_beta matches QUARANTINED_KNOWN (#13).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA2,
		"identity": map[string]any{
			"suite":      "api",
			"file_path":  "tests/yaml_scrubber.spec.ts",
			"test_title": "handles request id",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Pre-YAML-sync quarantine containing req_alpha",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: denied for req_alpha",
			"stack_trace":   "ExpectError: denied\n    at verify (/repo/tests/yaml_scrubber.spec.ts:12:2)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repoA2 yaml_scrubber quarantine failed (%d): %s", resp.StatusCode, string(body))
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/repos/"+repoA2.String()+"/policy/sync-yaml", keyA, map[string]any{
		"commit_sha": "abc98765",
		"yaml":       "drift_blocks_ci: true\nfingerprint_message_scrubbers:\n  - name: cust_id\n    pattern: \"cust_[0-9]+\"\n    replacement: \"<CUST_ID>\"\n  - name: req_id\n    pattern: \"req_[a-z0-9]+\"\n    replacement: \"<REQ_ID>\"\n",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sync-yaml with scrubbers failed (%d): %s", resp.StatusCode, string(body))
	}
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id":    repoA2,
		"run_type":   "ci",
		"branch":     "main",
		"commit_sha": "eee0001112223334445556667778889990005555",
		"observations": []map[string]any{
			{
				"suite":         "api",
				"file_path":     "tests/yaml_scrubber.spec.ts",
				"test_title":    "handles request id",
				"raw_outcome":   "failed",
				"error_type":    "ExpectError",
				"error_message": "ExpectError: denied for req_beta",
				"stack_trace":   "ExpectError: denied\n    at verify (/repo/tests/yaml_scrubber.spec.ts:18:2)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("repoA2 post-yaml ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var yamlIngest quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &yamlIngest); err != nil {
		t.Fatalf("decode yamlIngest: %v", err)
	}
	if yamlIngest.CIVerdict != quarantine.VerdictPass || yamlIngest.Summary.QuarantinedKnown != 1 {
		t.Fatalf("expected quarantine.yaml migrated spec (req_alpha -> req_beta) to match QUARANTINED_KNOWN/pass, got %+v", yamlIngest)
	}

	// 9. Multi-failure split (#9), manual raw_evidence replay (#10), and obsolete ignore-rule isolation (#12):
	repoA3 := seedRepo(t, orgA.ID, "acme/scrubber-lifecycle-repo-3")
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA3.String()+"/policy", keyA, map[string]any{
		"drift_blocks_ci": true,
		"fingerprint_message_scrubbers": []map[string]any{
			{"name": "tenant", "pattern": "tenant_[a-z]+", "replacement": "<TENANT>"},
		},
		"fingerprint_ignore_frame_prefixes": []string{"src/cache/"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure repoA3 custom rules failed (%d): %s", resp.StatusCode, string(body))
	}

	// Manual quarantine (zero test_run_results) under custom scrubber (#10).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA3,
		"identity": map[string]any{
			"suite": "api", "file_path": "tests/manual_custom.spec.ts", "test_title": "manual custom",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Manual quarantine under custom scrubber",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: failure for tenant_carol",
			"stack_trace":   "    at run (/repo/tests/manual_custom.spec.ts:10:2)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create specManual failed (%d): %s", resp.StatusCode, string(body))
	}

	// Quarantined spec for multi-failure split (#9): ingest BOTH tenant_alice and tenant_bob under the custom scrubber.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA3,
		"identity": map[string]any{
			"suite": "api", "file_path": "tests/split.spec.ts", "test_title": "multi tenant",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Multi-tenant flake grouped by scrubber",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: failure for tenant_alice",
			"stack_trace":   "    at run (/repo/tests/split.spec.ts:10:2)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create specSplit failed (%d): %s", resp.StatusCode, string(body))
	}
	for _, who := range []string{"tenant_alice", "tenant_bob"} {
		resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
			"repo_id": repoA3, "run_type": "ci", "branch": "main", "commit_sha": "1112223334445556667778889990001112223334",
			"observations": []map[string]any{{
				"suite": "api", "file_path": "tests/split.spec.ts", "test_title": "multi tenant",
				"raw_outcome": "failed", "error_type": "ExpectError",
				"error_message": "ExpectError: failure for " + who,
				"stack_trace":   "    at run (/repo/tests/split.spec.ts:10:2)",
			}},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("ingest %s under scrubber failed (%d): %s", who, resp.StatusCode, string(body))
		}
	}

	// Quarantined spec under ignore_frame_prefixes: ["src/cache/"] (#12).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA3,
		"identity": map[string]any{
			"suite": "api", "file_path": "tests/ignore_iso.spec.ts", "test_title": "cache then charge",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Cache + charge failure under ignore prefix",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": "ExpectError: charge failed",
			"stack_trace":   "    at get (/repo/src/cache/client.ts:12:4)\n    at charge (/repo/src/payments/charge.ts:40:8)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create specIgnore failed (%d): %s", resp.StatusCode, string(body))
	}

	// CLEAR both custom rules on repoA3 (explicit empty [] with drift_blocks_ci=true).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/repos/"+repoA3.String()+"/policy", keyA, map[string]any{
		"drift_blocks_ci":                   true,
		"fingerprint_message_scrubbers":     []map[string]any{},
		"fingerprint_ignore_frame_prefixes": []string{},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear repoA3 rules failed (%d): %s", resp.StatusCode, string(body))
	}

	// Verify #9 (BOTH tenant_alice & tenant_bob match!), #10 (manual tenant_carol matches!), and original [cache+charge] matches!
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id": repoA3, "run_type": "ci", "branch": "main", "commit_sha": "2223334445556667778889990001112223334445",
		"observations": []map[string]any{
			{
				"suite": "api", "file_path": "tests/split.spec.ts", "test_title": "multi tenant",
				"raw_outcome": "failed", "error_type": "ExpectError",
				"error_message": "ExpectError: failure for tenant_alice",
				"stack_trace":   "    at run (/repo/tests/split.spec.ts:10:2)",
			},
			{
				"suite": "api", "file_path": "tests/split.spec.ts", "test_title": "multi tenant",
				"raw_outcome": "failed", "error_type": "ExpectError",
				"error_message": "ExpectError: failure for tenant_bob",
				"stack_trace":   "    at run (/repo/tests/split.spec.ts:10:2)",
			},
			{
				"suite": "api", "file_path": "tests/manual_custom.spec.ts", "test_title": "manual custom",
				"raw_outcome": "failed", "error_type": "ExpectError",
				"error_message": "ExpectError: failure for tenant_carol",
				"stack_trace":   "    at run (/repo/tests/manual_custom.spec.ts:10:2)",
			},
			{
				"suite": "api", "file_path": "tests/ignore_iso.spec.ts", "test_title": "cache then charge",
				"raw_outcome": "failed", "error_type": "ExpectError",
				"error_message": "ExpectError: charge failed",
				"stack_trace":   "    at get (/repo/src/cache/client.ts:12:4)\n    at charge (/repo/src/payments/charge.ts:40:8)",
			},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("post-clear valid ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var postClearValid quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &postClearValid); err != nil {
		t.Fatalf("decode postClearValid: %v", err)
	}
	if postClearValid.CIVerdict != quarantine.VerdictPass || postClearValid.Summary.QuarantinedKnown != 4 {
		t.Fatalf("expected all 4 post-clear known failures (alice, bob, carol, cache+charge) to stay QUARANTINED_KNOWN/pass, got verdict=%s summary=%+v", postClearValid.CIVerdict, postClearValid.Summary)
	}

	// Verify #12: after removing ignore_frame_prefixes=["src/cache/"], a DISTINCT failure with ONLY
	// `src/payments/charge.ts#charge` MUST NOT match the obsolete custom-rule signature -> DRIFT & fail!
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/ingest/runs", keyA, map[string]any{
		"repo_id": repoA3, "run_type": "ci", "branch": "main", "commit_sha": "3334445556667778889990001112223334445556",
		"observations": []map[string]any{{
			"suite": "api", "file_path": "tests/ignore_iso.spec.ts", "test_title": "cache then charge",
			"raw_outcome": "failed", "error_type": "ExpectError",
			"error_message": "ExpectError: charge failed",
			"stack_trace":   "    at charge (/repo/src/payments/charge.ts:40:8)",
		}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("post-clear distinct stack ingest failed (%d): %s", resp.StatusCode, string(body))
	}
	var obsoleteCheck quarantine.IngestRunResponse
	if err := json.Unmarshal(body, &obsoleteCheck); err != nil {
		t.Fatalf("decode obsoleteCheck: %v", err)
	}
	if obsoleteCheck.CIVerdict != quarantine.VerdictFail || obsoleteCheck.Summary.QuarantinedDrift != 1 {
		t.Fatalf("expected obsolete custom-rule ignore signature NOT to mask distinct charge-only stack (QUARANTINED_DRIFT/fail), got verdict=%s summary=%+v", obsoleteCheck.CIVerdict, obsoleteCheck.Summary)
	}

	// 10. Multi-byte UTF-8 truncation regression (SQLSTATE 22021): >512-byte multi-byte error message
	// MUST persist cleanly into PostgreSQL TEXT columns without invalid UTF-8 sequence errors.
	utf8Msg := "ExpectError: " + strings.Repeat("→", 400) + " cust_88888"
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoA2,
		"identity": map[string]any{
			"suite":      "api",
			"file_path":  "tests/utf8_boundary.spec.ts",
			"test_title": "handles long utf8 error",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "UTF-8 truncation regression test",
		"failure": map[string]any{
			"error_type":    "ExpectError",
			"error_message": utf8Msg,
			"stack_trace":   "    at verify (/repo/tests/utf8_boundary.spec.ts:10:2)",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("UTF-8 multi-byte quarantine persistence failed (%d): %s", resp.StatusCode, string(body))
	}
}

func TestSlice9A_OwnershipResolution_WithGitHubPathPrefixes(t *testing.T) {
	ghStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/playwright-web/contents/.github/CODEOWNERS":
			content := "* @acme/platform @fallback\n/tests/checkout/ @acme/payments @alice\n"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":     "file",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case "/repos/acme/playwright-web/contents/tests/checkout/pay.spec.ts":
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "file"})
		case "/repos/acme/playwright-web/commits":
			if r.URL.Query().Get("path") == "tests/checkout/pay.spec.ts" {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "alice"}},
				})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/blame-web/contents/.github/CODEOWNERS",
			"/repos/acme/blame-web/contents/CODEOWNERS",
			"/repos/acme/blame-web/contents/docs/CODEOWNERS":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/blame-web/contents/apps/web/e2e/login.spec.ts":
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "file"})
		case "/repos/acme/blame-web/commits":
			if r.URL.Query().Get("path") == "apps/web/e2e/login.spec.ts" {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "bob"}},
				})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ghStub.Close)

	orgA := seedOrg(t, "slice9a-own-org-a")
	orgB := seedOrg(t, "slice9a-own-org-b")
	repoCodeowners := seedRepo(t, orgA.ID, "acme/playwright-web")
	repoBlame := seedRepo(t, orgA.ID, "acme/blame-web")
	_ = seedRepo(t, orgB.ID, "globex/other-web")

	_, keyA := seedAPIKey(t, orgA.ID, nil, "orgA-admin", "user", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "orgB-admin", "user", []string{
		quarantine.ScopeQuarantineRead,
		quarantine.ScopeQuarantineApprove,
		"repos:write",
	})

	ownerClient := github.NewHTTPOwnershipClient(github.OwnershipClientConfig{
		BaseURL:               ghStub.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test_slice9a",
		AllowedOrgID:          orgA.ID,
	})
	cipher, err := secrets.NewAESGCMCipher([]byte("0123456789abcdef0123456789abcdef"), "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	router := httpapi.NewRouterWithConfig(sharedEnv.appPool, httpapi.Config{
		OwnershipClient:                  ownerClient,
		IntegrationCipher:                cipher,
		AllowInsecureIntegrationLoopback: true,
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	// 1. Configure GitHub integration with path_prefixes=["tests", "apps/web/e2e"] on Org A.
	resp, body := doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", keyA, map[string]any{
		"enabled":            true,
		"external_tenant_id": "acme-slice9a",
		"credentials": map[string]any{
			"webhook_secret": "whsec_slice9a_test_secret_1234567890",
		},
		"settings": map[string]any{
			"path_prefixes": []string{"tests", "apps/web/e2e"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configure github integration with path_prefixes failed (%d): %s", resp.StatusCode, string(body))
	}

	// 2. Quarantine a spec with runner-relative file_path="checkout/pay.spec.ts" (missing "tests/" prefix).
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoCodeowners,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "checkout/pay.spec.ts",
			"test_title": "completes checkout",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky checkout button",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine for codeowners path_prefixes failed (%d): %s", resp.StatusCode, string(body))
	}
	var qrCO quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qrCO); err != nil {
		t.Fatalf("decode qrCO: %v", err)
	}

	// Resolve ownership via API -> MUST resolve /tests/checkout/ -> @alice & @acme/payments.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines/"+qrCO.ID.String()+"/resolve-owner", keyA, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve-owner CODEOWNERS failed (%d): %s", resp.StatusCode, string(body))
	}
	var resCO quarantine.ResolveOwnershipResponse
	if err := json.Unmarshal(body, &resCO); err != nil {
		t.Fatalf("decode resCO: %v", err)
	}
	if !resCO.Resolved || resCO.OwnerHandle != "@alice" || resCO.OwnerTeam != "@acme/payments" || resCO.OwnerSource != "codeowners" {
		t.Fatalf("expected CODEOWNERS resolution via path_prefixes to return @alice / @acme/payments, got %+v", resCO)
	}

	// 3. Quarantine a spec on blame-web with runner-relative file_path="login.spec.ts" (missing "apps/web/e2e/").
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoBlame,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "login.spec.ts",
			"test_title": "logs in user",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Flaky login redirect",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine for git_blame path_prefixes failed (%d): %s", resp.StatusCode, string(body))
	}
	var qrBlame quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qrBlame); err != nil {
		t.Fatalf("decode qrBlame: %v", err)
	}

	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines/"+qrBlame.ID.String()+"/resolve-owner", keyA, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve-owner git_blame failed (%d): %s", resp.StatusCode, string(body))
	}
	var resBlame quarantine.ResolveOwnershipResponse
	if err := json.Unmarshal(body, &resBlame); err != nil {
		t.Fatalf("decode resBlame: %v", err)
	}
	if !resBlame.Resolved || resBlame.OwnerHandle != "@bob" || resBlame.OwnerSource != "git_blame" {
		t.Fatalf("expected git_blame resolution via path_prefixes to return @bob, got %+v", resBlame)
	}

	// 4. Disabled GitHub integration (enabled=false) MUST NOT apply stale path_prefixes.
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPut, "/api/v1/integrations/github", keyA, map[string]any{
		"enabled":            false,
		"external_tenant_id": "acme-slice9a",
		"credentials": map[string]any{
			"webhook_secret": "whsec_slice9a_test_secret_1234567890",
		},
		"settings": map[string]any{
			"path_prefixes": []string{"tests", "apps/web/e2e"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable github integration failed (%d): %s", resp.StatusCode, string(body))
	}
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines", keyA, map[string]any{
		"repo_id": repoBlame,
		"identity": map[string]any{
			"suite":      "web-e2e",
			"file_path":  "login.spec.ts",
			"test_title": "disabled integration ignores stale prefix",
		},
		"enforcement_mode": "soft_fail",
		"reason_summary":   "Check disabled integration ignores path_prefixes",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quarantine for disabled integration test failed (%d): %s", resp.StatusCode, string(body))
	}
	var qrDisabled quarantine.QuarantineDetailDTO
	if err := json.Unmarshal(body, &qrDisabled); err != nil {
		t.Fatalf("decode qrDisabled: %v", err)
	}
	resp, body = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines/"+qrDisabled.ID.String()+"/resolve-owner", keyA, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve-owner with disabled integration failed (%d): %s", resp.StatusCode, string(body))
	}
	var resDisabled quarantine.ResolveOwnershipResponse
	if err := json.Unmarshal(body, &resDisabled); err != nil {
		t.Fatalf("decode resDisabled: %v", err)
	}
	if resDisabled.Resolved {
		t.Fatalf("expected disabled GitHub integration to ignore stale path_prefixes (resolved=false), got %+v", resDisabled)
	}

	// 5. Cross-Tenant Negative RLS Isolation: Org B cannot trigger resolve-owner on Org A's record.
	resp, _ = doCustomJSONRequest(t, srv.URL, http.MethodPost, "/api/v1/quarantines/"+qrCO.ID.String()+"/resolve-owner", keyB, map[string]any{})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant Org B resolve-owner, got %d", resp.StatusCode)
	}
}
