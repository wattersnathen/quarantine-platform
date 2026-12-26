package report

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

func TestParseCTRFJSON_StringAndArraySuites(t *testing.T) {
	raw := []byte(`{
		"results": {
			"tool": {"name": "jest", "version": "29.7.0"},
			"tests": [
				{
					"name": "renders cart",
					"status": "passed",
					"duration": 42,
					"filePath": "src/cart.test.ts",
					"suite": "Checkout > Cart",
					"flaky": true
				},
				{
					"name": "rejects expired card",
					"status": "failed",
					"duration": 180,
					"filePath": "src/pay.test.ts",
					"suite": ["Checkout", "Payments"],
					"browser": "chromium",
					"retries": 2,
					"message": "AssertionError: expected 402 to equal 200",
					"trace": "AssertionError: expected 402 to equal 200\n    at src/pay.test.ts:55:9",
					"tags": ["@smoke"]
				},
				{
					"name": "pending test",
					"status": "pending",
					"duration": 0,
					"filePath": "src/pay.test.ts"
				}
			]
		}
	}`)

	rep, err := Parse("ctrf", raw, "unit")
	if err != nil {
		t.Fatalf("Parse ctrf: %v", err)
	}
	if rep.Format != "ctrf" || len(rep.Observations) != 3 {
		t.Fatalf("unexpected ctrf report: %+v", rep)
	}
	if rep.Observations[0].RawOutcome != OutcomeFlaky {
		t.Fatalf("expected flaky outcome, got %s", rep.Observations[0].RawOutcome)
	}
	if len(rep.Observations[0].DescribeHierarchy) != 2 || rep.Observations[0].DescribeHierarchy[0] != "Checkout" {
		t.Fatalf("unexpected string suite hierarchy: %+v", rep.Observations[0].DescribeHierarchy)
	}
	failObs := rep.Observations[1]
	if failObs.RawOutcome != OutcomeFailed || failObs.Variant != "chromium" || failObs.RetryCount != 2 {
		t.Fatalf("unexpected fail obs: %+v", failObs)
	}
	if failObs.ErrorType != "AssertionError" {
		t.Fatalf("expected AssertionError, got %q", failObs.ErrorType)
	}
	if rep.Observations[2].RawOutcome != OutcomeSkipped {
		t.Fatalf("expected pending -> skipped, got %s", rep.Observations[2].RawOutcome)
	}

	// Regression M6: CTRF passed test with retries > 0 MUST be classified OutcomeFlaky even if flaky=false.
	retriedPass := []byte(`{
		"results": {
			"tool": {"name": "jest"},
			"tests": [{
				"name": "retried pass",
				"status": "passed",
				"duration": 100,
				"filePath": "src/retry.test.ts",
				"retries": 1,
				"flaky": false
			}]
		}
	}`)
	repRetry, err := Parse("ctrf", retriedPass, "unit")
	if err != nil {
		t.Fatalf("Parse ctrf retried pass: %v", err)
	}
	if len(repRetry.Observations) != 1 || repRetry.Observations[0].RawOutcome != OutcomeFlaky {
		t.Fatalf("expected passed+retries>0 to map to OutcomeFlaky, got %+v", repRetry.Observations)
	}
}

func TestParseGoTestJSON_SubtestsBuildFailAndKeyStability(t *testing.T) {
	failStream := []byte(strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCharge"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCharge/usd"}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestCharge/usd","Output":"    charge_test.go:71: expected 200 got 500\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestCharge/usd","Elapsed":0.12}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestCharge","Output":"--- FAIL: TestCharge (0.12s)\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestCharge","Elapsed":0.12}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.15}`,
		`{"Action":"build-output","ImportPath":"github.com/acme/svc/broken","Output":"# github.com/acme/svc/broken\n./broken.go:10: undefined: foo\n"}`,
		`{"Action":"build-fail","ImportPath":"github.com/acme/svc/broken"}`,
	}, "\n"))

	failRep, err := Parse("go-test-json", failStream, "go-unit")
	if err != nil {
		t.Fatalf("Parse go-test-json fail: %v", err)
	}
	if len(failRep.Observations) != 1 {
		t.Fatalf("expected 1 leaf observation (parent rollup omitted), got %+v", failRep.Observations)
	}
	if len(failRep.RunErrors) != 1 {
		t.Fatalf("expected 1 build-fail RunError, got %+v", failRep.RunErrors)
	}
	if failRep.Observations[0].TestTitle != "usd" || len(failRep.Observations[0].DescribeHierarchy) != 1 || failRep.Observations[0].DescribeHierarchy[0] != "TestCharge" {
		t.Fatalf("unexpected subtest split: %+v", failRep.Observations[0])
	}

	passStream := []byte(strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCharge"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCharge/usd"}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Test":"TestCharge/usd","Elapsed":0.05}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Test":"TestCharge","Elapsed":0.05}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Elapsed":0.06}`,
	}, "\n"))
	passRep, err := Parse("go-test-json", passStream, "go-unit")
	if err != nil {
		t.Fatalf("Parse go-test-json pass: %v", err)
	}
	if len(passRep.Observations) != 1 {
		t.Fatalf("expected 1 leaf pass obs, got %+v", passRep.Observations)
	}

	orgID, repoID := uuid.New(), uuid.New()
	failKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite:             failRep.Observations[0].Suite,
		FilePath:          failRep.Observations[0].FilePath,
		DescribeHierarchy: failRep.Observations[0].DescribeHierarchy,
		TestTitle:         failRep.Observations[0].TestTitle,
		Variant:           failRep.Observations[0].Variant,
	})
	passKey := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite:             passRep.Observations[0].Suite,
		FilePath:          passRep.Observations[0].FilePath,
		DescribeHierarchy: passRep.Observations[0].DescribeHierarchy,
		TestTitle:         passRep.Observations[0].TestTitle,
		Variant:           passRep.Observations[0].Variant,
	})
	if failKey != passKey {
		t.Fatalf("expected identical go-test-json test_key across fail and pass: fail=%s pass=%s", failKey, passKey)
	}

	// Regression M6: Parent test calling t.Log() during setup before failing subtest MUST NOT emit
	// a synthetic parent failure observation (which would break quarantine masking of the subtest).
	loggedParentStream := []byte(strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestTable"}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestTable","Output":"    pay_test.go:10: seeding fixture\n"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestTable/case_1"}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestTable/case_1","Output":"    pay_test.go:22: boom\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestTable/case_1","Elapsed":0.05}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestTable","Output":"--- FAIL: TestTable (0.05s)\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestTable","Elapsed":0.05}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.06}`,
	}, "\n"))
	loggedRep, err := Parse("go-test-json", loggedParentStream, "go-unit")
	if err != nil {
		t.Fatalf("Parse logged parent stream: %v", err)
	}
	if len(loggedRep.Observations) != 1 || loggedRep.Observations[0].TestTitle != "case_1" {
		t.Fatalf("expected only failing subtest case_1 (parent setup log omitted), got %+v", loggedRep.Observations)
	}

	// Conversely, if all subtests pass and the parent itself fails in cleanup, emit the parent failure!
	parentCleanupFail := []byte(strings.Join([]string{
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCleanup"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestCleanup/ok_case"}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Test":"TestCleanup/ok_case","Elapsed":0.02}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestCleanup","Output":"    pay_test.go:50: teardown failed\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestCleanup","Elapsed":0.04}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.05}`,
	}, "\n"))
	cleanupRep, err := Parse("go-test-json", parentCleanupFail, "go-unit")
	if err != nil {
		t.Fatalf("Parse parent cleanup fail: %v", err)
	}
	if len(cleanupRep.Observations) != 2 {
		t.Fatalf("expected both passing subtest and independently failing parent, got %+v", cleanupRep.Observations)
	}

	// Regression Inline #11: `go test -count=2` fail -> pass MUST stay OutcomeFailed (never OutcomeFlaky).
	countRepetition := []byte(strings.Join([]string{
		`{"Action":"start","Package":"github.com/acme/svc/pay"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestRepeat"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestRepeat","Elapsed":0.01}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestRepeat"}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Test":"TestRepeat","Elapsed":0.01}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.03}`,
	}, "\n"))
	repCount, err := Parse("go-test-json", countRepetition, "go-unit")
	if err != nil {
		t.Fatalf("Parse countRepetition: %v", err)
	}
	if len(repCount.Observations) != 1 || repCount.Observations[0].RawOutcome != OutcomeFailed {
		t.Fatalf("expected fail->pass go -count repetition to remain OutcomeFailed, got %+v", repCount.Observations)
	}

	// Regression Inline #12: Started package missing terminal pass/fail event MUST emit RunError.
	incompletePkg := []byte(strings.Join([]string{
		`{"Action":"start","Package":"github.com/acme/svc/hung"}`,
		`{"Action":"run","Package":"github.com/acme/svc/hung","Test":"TestOK"}`,
		`{"Action":"pass","Package":"github.com/acme/svc/hung","Test":"TestOK","Elapsed":0.01}`,
	}, "\n"))
	incRep, err := Parse("go-test-json", incompletePkg, "go-unit")
	if err != nil {
		t.Fatalf("Parse incompletePkg: %v", err)
	}
	if len(incRep.RunErrors) != 1 {
		t.Fatalf("expected 1 RunError for package missing terminal event, got %+v", incRep.RunErrors)
	}

	// Regression Inline #13: Silent parent-only failure (t.Cleanup(t.Fail)) with all passing subtests MUST be retained.
	silentParentFail := []byte(strings.Join([]string{
		`{"Action":"start","Package":"github.com/acme/svc/pay"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestSilentCleanup"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestSilentCleanup/child"}`,
		`{"Action":"pass","Package":"github.com/acme/svc/pay","Test":"TestSilentCleanup/child","Elapsed":0.01}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestSilentCleanup","Elapsed":0.02}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.03}`,
	}, "\n"))
	silentRep, err := Parse("go-test-json", silentParentFail, "go-unit")
	if err != nil {
		t.Fatalf("Parse silentParentFail: %v", err)
	}
	if len(silentRep.Observations) != 2 {
		t.Fatalf("expected silent parent failure retained alongside passing child, got %+v", silentRep.Observations)
	}

	// Regression Arch Major #3: Failing subtest + parent post-subtest cleanup failure MUST retain BOTH.
	bothFail := []byte(strings.Join([]string{
		`{"Action":"start","Package":"github.com/acme/svc/pay"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestBoth"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestBoth/child"}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestBoth/child","Output":"    pay_test.go:11: child flake\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestBoth/child","Elapsed":0.01}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Test":"TestBoth","Output":"    pay_test.go:30: cleanup assertion failed\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestBoth","Elapsed":0.02}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.03}`,
	}, "\n"))
	bothRep, err := Parse("go-test-json", bothFail, "go-unit")
	if err != nil {
		t.Fatalf("Parse bothFail: %v", err)
	}
	if len(bothRep.Observations) != 2 {
		t.Fatalf("expected both child failure and parent post-subtest cleanup failure retained, got %+v", bothRep.Observations)
	}

	// Regression Inline #14: Package-level TestMain teardown panic AFTER a test failure MUST still emit RunError.
	pkgPanicAfterTestFail := []byte(strings.Join([]string{
		`{"Action":"start","Package":"github.com/acme/svc/pay"}`,
		`{"Action":"run","Package":"github.com/acme/svc/pay","Test":"TestKnownFlake"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Test":"TestKnownFlake","Elapsed":0.01}`,
		`{"Action":"output","Package":"github.com/acme/svc/pay","Output":"panic: TestMain teardown crash\n"}`,
		`{"Action":"fail","Package":"github.com/acme/svc/pay","Elapsed":0.05}`,
	}, "\n"))
	panicRep, err := Parse("go-test-json", pkgPanicAfterTestFail, "go-unit")
	if err != nil {
		t.Fatalf("Parse pkgPanicAfterTestFail: %v", err)
	}
	if len(panicRep.RunErrors) != 1 {
		t.Fatalf("expected RunError for package-level TestMain panic even when a test failed, got %+v", panicRep.RunErrors)
	}
}

func TestParseXCResultJSON_ModernAndLegacyAndKeyStability(t *testing.T) {
	modernFail := []byte(`{
		"testNodes": [{
			"nodeType": "Test Plan",
			"name": "iOS",
			"children": [{
				"nodeType": "Unit test bundle",
				"name": "AppTests",
				"children": [{
					"nodeType": "Test Suite",
					"name": "CartTests",
					"children": [{
						"nodeType": "Test Case",
						"name": "testTotal()",
						"result": "Failed",
						"duration": "0.25s",
						"nodeIdentifier": "CartTests/testTotal()",
						"children": [{
							"nodeType": "Failure Message",
							"name": "CartTests.swift:18: XCTAssertEqual failed"
						}]
					}]
				}]
			}]
		}]
	}`)

	modernPass := []byte(`{
		"testNodes": [{
			"nodeType": "Test Plan",
			"name": "iOS",
			"children": [{
				"nodeType": "Unit test bundle",
				"name": "AppTests",
				"children": [{
					"nodeType": "Test Suite",
					"name": "CartTests",
					"children": [{
						"nodeType": "Test Case",
						"name": "testTotal()",
						"result": "Passed",
						"durationInSeconds": 0.12,
						"nodeIdentifier": "CartTests/testTotal()"
					}]
				}]
			}]
		}]
	}`)

	repFail, err := Parse("xcresult", modernFail, "ios")
	if err != nil {
		t.Fatalf("Parse modern xcresult fail: %v", err)
	}
	repPass, err := Parse("xcresult", modernPass, "ios")
	if err != nil {
		t.Fatalf("Parse modern xcresult pass: %v", err)
	}
	if len(repFail.Observations) != 1 || len(repPass.Observations) != 1 {
		t.Fatalf("expected 1 obs each, got fail=%d pass=%d", len(repFail.Observations), len(repPass.Observations))
	}
	if repFail.Observations[0].ErrorType != "XCTAssertError" || repFail.Observations[0].DurationMs != 250 {
		t.Fatalf("unexpected xcresult failure obs: %+v", repFail.Observations[0])
	}

	orgID, repoID := uuid.New(), uuid.New()
	k1 := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite:             repFail.Observations[0].Suite,
		FilePath:          repFail.Observations[0].FilePath,
		DescribeHierarchy: repFail.Observations[0].DescribeHierarchy,
		TestTitle:         repFail.Observations[0].TestTitle,
		Variant:           repFail.Observations[0].Variant,
	})
	k2 := fingerprint.ComputeTestKey(orgID, repoID, fingerprint.TestIdentity{
		Suite:             repPass.Observations[0].Suite,
		FilePath:          repPass.Observations[0].FilePath,
		DescribeHierarchy: repPass.Observations[0].DescribeHierarchy,
		TestTitle:         repPass.Observations[0].TestTitle,
		Variant:           repPass.Observations[0].Variant,
	})
	if k1 != k2 {
		t.Fatalf("expected identical xcresult test_key across fail and pass: %s vs %s", k1, k2)
	}

	legacy := []byte(`{
		"summaries": {
			"_values": [{
				"name": {"_value": "Default"},
				"testableSummaries": {
					"_values": [{
						"targetName": {"_value": "AppTests"},
						"tests": {
							"_values": [{
								"name": {"_value": "All tests"},
								"subtests": {
									"_values": [{
										"name": {"_value": "CartTests"},
										"subtests": {
											"_values": [{
												"identifier": {"_value": "CartTests/testLegacy"},
												"name": {"_value": "testLegacy"},
												"testStatus": {"_value": "Failure"},
												"duration": {"_value": "0.5"},
												"failureSummaries": {
													"_values": [{
														"message": {"_value": "XCTAssertTrue failed"},
														"fileName": {"_value": "CartTests.swift"},
														"lineNumber": {"_value": "99"}
													}]
												}
											}]
										}
									}]
								}
							}]
						}
					}]
				}
			}]
		}
	}`)
	legacyRep, err := Parse("xcresult", legacy, "ios")
	if err != nil {
		t.Fatalf("Parse legacy xcresult: %v", err)
	}
	if len(legacyRep.Observations) != 1 || legacyRep.Observations[0].RawOutcome != OutcomeFailed || legacyRep.Observations[0].FilePath != "AppTests/CartTests" {
		t.Fatalf("unexpected legacy xcresult obs: %+v", legacyRep.Observations)
	}

	// Regression M6: Timed Out top-level result with mixed repetitions MUST NOT downgrade to OutcomeFlaky.
	timedOutMixed := []byte(`{
		"testNodes": [{
			"nodeType": "Unit test bundle",
			"name": "AppTests",
			"children": [{
				"nodeType": "Test Suite",
				"name": "SlowTests",
				"children": [{
					"nodeType": "Test Case",
					"name": "testSlow()",
					"result": "Timed Out",
					"duration": "1200ms",
					"children": [
						{"nodeType": "Repetition", "name": "Run 1", "result": "Passed"},
						{"nodeType": "Repetition", "name": "Run 2", "result": "Timed Out"}
					]
				}]
			}]
		}]
	}`)
	toRep, err := Parse("xcresult", timedOutMixed, "ios")
	if err != nil {
		t.Fatalf("Parse timedOutMixed: %v", err)
	}
	if len(toRep.Observations) != 1 || toRep.Observations[0].RawOutcome != OutcomeTimedOut {
		t.Fatalf("expected OutcomeTimedOut preserved despite mixed repetitions, got %+v", toRep.Observations)
	}
}
