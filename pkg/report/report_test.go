package report

import (
	"testing"
)

func TestParsePlaywrightJSON(t *testing.T) {
	raw := []byte(`{
		"suites": [
			{
				"title": "tests/checkout.spec.ts",
				"file": "tests/checkout.spec.ts",
				"suites": [
					{
						"title": "Checkout Flow",
						"file": "tests/checkout.spec.ts",
						"specs": [
							{
								"title": "completes payment with saved card",
								"file": "tests/checkout.spec.ts",
								"tests": [
									{
										"projectName": "chromium",
										"status": "unexpected",
										"results": [
											{
												"status": "timedOut",
												"duration": 30005,
												"retry": 0,
												"error": {
													"message": "\u001b[31mTimeoutError: locator.click: Timeout 30000ms exceeded.\nCall log:\n  - waiting for locator('[data-testid=\"pay-now\"]')\u001b[39m",
													"stack": "TimeoutError: locator.click: Timeout 30000ms exceeded.\n    at /workspace/tests/checkout.spec.ts:42:18\n    at /workspace/node_modules/playwright/lib/worker.js:100:5"
												},
												"attachments": [
													{"name": "trace", "contentType": "application/zip", "path": "test-results/checkout-chromium/trace.zip"},
													{"name": "screenshot", "contentType": "image/png", "path": "test-results/checkout-chromium/test-failed-1.png"}
												]
											}
										]
									},
									{
										"projectName": "webkit",
										"status": "flaky",
										"results": [
											{
												"status": "failed",
												"duration": 4200,
												"retry": 0,
												"error": {
													"message": "ExpectError: expect(locator).toBeVisible() failed",
													"stack": "ExpectError: expect(locator).toBeVisible() failed\n    at /workspace/tests/checkout.spec.ts:39:12"
												}
											},
											{
												"status": "passed",
												"duration": 1800,
												"retry": 1
											}
										]
									}
								]
							}
						]
					}
				]
			}
		]
	}`)

	rep, err := ParsePlaywrightJSON(raw, "web-e2e")
	if err != nil {
		t.Fatalf("ParsePlaywrightJSON failed: %v", err)
	}
	if rep.Format != "playwright-json" || rep.Suite != "web-e2e" {
		t.Fatalf("unexpected header: %+v", rep)
	}
	if len(rep.Observations) != 2 {
		t.Fatalf("expected 2 observations, got %d", len(rep.Observations))
	}

	cr := rep.Observations[0]
	if cr.FilePath != "tests/checkout.spec.ts" || cr.TestTitle != "completes payment with saved card" {
		t.Fatalf("unexpected identity: %+v", cr)
	}
	if len(cr.DescribeHierarchy) != 1 || cr.DescribeHierarchy[0] != "Checkout Flow" {
		t.Fatalf("expected describe hierarchy [Checkout Flow], got %v", cr.DescribeHierarchy)
	}
	if cr.Variant != "chromium" || cr.RawOutcome != OutcomeTimedOut {
		t.Fatalf("expected chromium/timed_out, got %s/%s", cr.Variant, cr.RawOutcome)
	}
	if cr.ErrorType != "TimeoutError" {
		t.Fatalf("expected ErrorType=TimeoutError, got %q", cr.ErrorType)
	}
	if cr.FailedLocator != `locator('[data-testid="pay-now"]')` {
		t.Fatalf("unexpected locator: %q", cr.FailedLocator)
	}
	if len(cr.Artifacts) != 2 || cr.Artifacts[0].Path != "test-results/checkout-chromium/trace.zip" {
		t.Fatalf("unexpected artifacts: %+v", cr.Artifacts)
	}

	wk := rep.Observations[1]
	if wk.Variant != "webkit" || wk.RawOutcome != OutcomeFlaky || wk.RetryCount != 1 || wk.DurationMs != 6000 {
		t.Fatalf("unexpected webkit flaky observation: %+v", wk)
	}
}

func TestParseJUnitXML_TestSuitesAndSingleSuite(t *testing.T) {
	xmlMulti := []byte(`<?xml version="1.0" encoding="UTF-8"?>
	<testsuites>
		<testsuite name="Auth Suite" file="tests/auth.spec.ts" tests="3" failures="1" skipped="1">
			<testcase classname="Auth.Login" name="signs in with valid credentials" time="1.234"/>
			<testcase classname="Auth.Login" name="handles expired token" time="2.5">
				<failure type="AssertionError" message="Expected 401 got 500">AssertionError: Expected 401 got 500
    at tests/auth.spec.ts:88:11</failure>
			</testcase>
			<testcase classname="Auth.Login" name="sso redirect" time="0">
				<skipped message="disabled in staging"/>
			</testcase>
		</testsuite>
	</testsuites>`)

	rep, err := ParseJUnitXML(xmlMulti, "api-tests")
	if err != nil {
		t.Fatalf("ParseJUnitXML multi failed: %v", err)
	}
	if len(rep.Observations) != 3 {
		t.Fatalf("expected 3 observations, got %d", len(rep.Observations))
	}
	if rep.Observations[0].RawOutcome != OutcomePassed || rep.Observations[0].DurationMs != 1234 {
		t.Fatalf("unexpected passed testcase: %+v", rep.Observations[0])
	}
	if rep.Observations[1].RawOutcome != OutcomeFailed || rep.Observations[1].ErrorType != "AssertionError" || rep.Observations[1].ErrorMessage != "Expected 401 got 500" {
		t.Fatalf("unexpected failed testcase: %+v", rep.Observations[1])
	}
	if rep.Observations[2].RawOutcome != OutcomeSkipped {
		t.Fatalf("unexpected skipped testcase: %+v", rep.Observations[2])
	}

	xmlSingle := []byte(`<testsuite name="single" tests="1"><testcase classname="pkg/foo" name="TestBar" time="0.05"/></testsuite>`)
	rep2, err := ParseJUnitXML(xmlSingle, "unit")
	if err != nil {
		t.Fatalf("ParseJUnitXML single failed: %v", err)
	}
	if len(rep2.Observations) != 1 || rep2.Observations[0].FilePath != "pkg/foo" || rep2.Observations[0].DurationMs != 50 {
		t.Fatalf("unexpected single suite observation: %+v", rep2.Observations)
	}
}
