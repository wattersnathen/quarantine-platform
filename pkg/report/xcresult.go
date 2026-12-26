package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	xcSwiftLocationRe = regexp.MustCompile(`^([A-Za-z0-9_./-]+\.(?:swift|m|mm|h|c|cpp):\d+):\s*(.*)$`)
	xcDurationSecRe   = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*s$`)
	xcDurationMsRe    = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*ms$`)
)

// Modern Xcode 16+ `xcrun xcresulttool get test-results tests --path <bundle>` schema.
type xcResultModernDoc struct {
	TestNodes []xcResultNode `json:"testNodes"`
}

type xcResultNode struct {
	NodeType          string         `json:"nodeType"`
	Name              string         `json:"name"`
	NodeIdentifier    string         `json:"nodeIdentifier"`
	Result            string         `json:"result"`
	Duration          string         `json:"duration"`
	DurationInSeconds *float64       `json:"durationInSeconds"`
	Details           string         `json:"details"`
	Children          []xcResultNode `json:"children"`
}

// Legacy Xcode 13-15 `xcrun xcresulttool get --format json` ActionTestPlanRunSummaries schema.
type xcResultLegacyDoc struct {
	Summaries *xcLegacyArray[xcLegacySummary] `json:"summaries"`
}

type xcLegacyValue struct {
	Value string `json:"_value"`
}

type xcLegacyArray[T any] struct {
	Values []T `json:"_values"`
}

type xcLegacySummary struct {
	Name              *xcLegacyValue                          `json:"name"`
	TestableSummaries *xcLegacyArray[xcLegacyTestableSummary] `json:"testableSummaries"`
}

type xcLegacyTestableSummary struct {
	TargetName *xcLegacyValue               `json:"targetName"`
	Name       *xcLegacyValue               `json:"name"`
	Tests      *xcLegacyArray[xcLegacyTest] `json:"tests"`
}

type xcLegacyTest struct {
	Identifier       *xcLegacyValue                         `json:"identifier"`
	Name             *xcLegacyValue                         `json:"name"`
	TestStatus       *xcLegacyValue                         `json:"testStatus"`
	Duration         *xcLegacyValue                         `json:"duration"`
	Subtests         *xcLegacyArray[xcLegacyTest]           `json:"subtests"`
	FailureSummaries *xcLegacyArray[xcLegacyFailureSummary] `json:"failureSummaries"`
}

type xcLegacyFailureSummary struct {
	Message    *xcLegacyValue `json:"message"`
	FileName   *xcLegacyValue `json:"fileName"`
	LineNumber *xcLegacyValue `json:"lineNumber"`
}

// ParseXCResultJSON parses Xcode xcresulttool JSON output (supporting both modern Xcode 16+
// `xcresulttool get test-results tests` and legacy `xcresulttool get --format json` schemas)
// into normalized framework-agnostic TestObservation entries.
//
// Identity Stability Guarantee:
//   - FilePath is ALWAYS derived deterministically from "<Target>/<TestSuite>" (never from
//     failure-only Swift fileName fields that Xcode omits on passing runs) so test_key is
//     100% identical across passing and failing runs (Invariant #6).
func ParseXCResultJSON(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty xcresult JSON report")
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "xcresult"
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, fmt.Errorf("decode xcresult JSON report: %w", err)
	}

	if _, hasModern := probe["testNodes"]; hasModern {
		var doc xcResultModernDoc
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode modern xcresult testNodes JSON: %w", err)
		}
		var obs []TestObservation
		for _, node := range doc.TestNodes {
			walkXCModernNode(node, suiteName, "", "", nil, "", &obs)
		}
		return &TestExecutionReport{
			Format:       "xcresult",
			Suite:        suiteName,
			Observations: obs,
		}, nil
	}

	if _, hasLegacy := probe["summaries"]; hasLegacy {
		var doc xcResultLegacyDoc
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode legacy xcresult summaries JSON: %w", err)
		}
		var obs []TestObservation
		if doc.Summaries != nil {
			for _, summary := range doc.Summaries.Values {
				planName := xcVal(summary.Name)
				if summary.TestableSummaries == nil {
					continue
				}
				for _, testable := range summary.TestableSummaries.Values {
					target := xcVal(testable.TargetName)
					if target == "" {
						target = xcVal(testable.Name)
					}
					if testable.Tests == nil {
						continue
					}
					for _, root := range testable.Tests.Values {
						walkXCLegacyTest(root, suiteName, target, nil, planName, &obs)
					}
				}
			}
		}
		return &TestExecutionReport{
			Format:       "xcresult",
			Suite:        suiteName,
			Observations: obs,
		}, nil
	}

	return nil, fmt.Errorf("unrecognized xcresult JSON schema (expected testNodes or summaries)")
}

func walkXCModernNode(
	node xcResultNode,
	suiteName string,
	target string,
	testSuite string,
	hierarchy []string,
	variant string,
	out *[]TestObservation,
) {
	nt := strings.ToLower(strings.TrimSpace(node.NodeType))
	name := strings.TrimSpace(node.Name)

	switch nt {
	case "unit test bundle", "ui test bundle", "test bundle":
		if name != "" {
			target = name
		}
	case "test suite":
		if name != "" && !strings.EqualFold(name, "all tests") && !strings.HasSuffix(strings.ToLower(name), ".xctest") {
			testSuite = name
			hierarchy = append(append([]string(nil), hierarchy...), name)
		}
	case "device", "test plan configuration":
		if name != "" {
			variant = name
		}
	case "test case":
		*out = append(*out, buildXCModernObservation(node, suiteName, target, testSuite, hierarchy, variant))
		return
	}

	for _, child := range node.Children {
		walkXCModernNode(child, suiteName, target, testSuite, hierarchy, variant, out)
	}
}

func buildXCModernObservation(
	node xcResultNode,
	suiteName, target, testSuite string,
	hierarchy []string,
	variant string,
) TestObservation {
	title := strings.TrimSpace(node.Name)
	if title == "" {
		title = strings.TrimSpace(node.NodeIdentifier)
	}

	// Derive stable FilePath from target + suite class (never failure-only source paths).
	filePath := deriveXCFilePath(target, testSuite, node.NodeIdentifier)

	outcome := mapXCResultOutcome(node.Result)
	durationMs := parseXCDurationMs(node.DurationInSeconds, node.Duration)

	var failures []string
	var repCount int
	var repPassed, repFailed bool
	var collectDetails func(children []xcResultNode)
	collectDetails = func(children []xcResultNode) {
		for _, ch := range children {
			cnt := strings.ToLower(strings.TrimSpace(ch.NodeType))
			switch cnt {
			case "failure message":
				if msg := strings.TrimSpace(ch.Name); msg != "" {
					failures = append(failures, msg)
				} else if det := strings.TrimSpace(ch.Details); det != "" {
					failures = append(failures, det)
				}
			case "repetition":
				repCount++
				ro := mapXCResultOutcome(ch.Result)
				if ro == OutcomePassed {
					repPassed = true
				} else if ro.IsFailure() {
					repFailed = true
				}
			}
			if len(ch.Children) > 0 {
				collectDetails(ch.Children)
			}
		}
	}
	collectDetails(node.Children)

	retries := 0
	if repCount > 1 {
		retries = repCount - 1
	}
	if repPassed && repFailed && !outcome.IsFailure() {
		outcome = OutcomeFlaky
	}

	var errType, errMsg, stack string
	var diag map[string]any
	if len(failures) > 0 {
		stack = strings.Join(failures, "\n")
		errMsg = failures[0]
		errType = classifyXCErrorType(errMsg)
		if m := xcSwiftLocationRe.FindStringSubmatch(errMsg); len(m) == 3 {
			diag = map[string]any{"source_location": m[1]}
		}
	} else if outcome.IsFailure() {
		errType = "XCTestFailure"
		errMsg = strings.TrimSpace(node.Details)
	}

	copiedHierarchy := append([]string(nil), hierarchy...)
	return TestObservation{
		Suite:             suiteName,
		FilePath:          filePath,
		DescribeHierarchy: copiedHierarchy,
		TestTitle:         title,
		Variant:           variant,
		RawOutcome:        outcome,
		DurationMs:        durationMs,
		RetryCount:        retries,
		ErrorType:         errType,
		ErrorMessage:      errMsg,
		StackTrace:        stack,
		DiagnosticContext: diag,
	}
}

func walkXCLegacyTest(
	node xcLegacyTest,
	suiteName string,
	target string,
	hierarchy []string,
	variant string,
	out *[]TestObservation,
) {
	if node.Subtests != nil && len(node.Subtests.Values) > 0 {
		name := xcVal(node.Name)
		nextH := hierarchy
		if name != "" && !strings.EqualFold(name, "all tests") && !strings.HasSuffix(strings.ToLower(name), ".xctest") && !strings.EqualFold(name, target) {
			nextH = append(append([]string(nil), hierarchy...), name)
		}
		for _, sub := range node.Subtests.Values {
			walkXCLegacyTest(sub, suiteName, target, nextH, variant, out)
		}
		return
	}

	statusStr := xcVal(node.TestStatus)
	if statusStr == "" {
		return
	}
	title := xcVal(node.Name)
	ident := xcVal(node.Identifier)
	if title == "" {
		title = ident
	}

	testSuite := ""
	if len(hierarchy) > 0 {
		testSuite = hierarchy[len(hierarchy)-1]
	}
	filePath := deriveXCFilePath(target, testSuite, ident)
	outcome := mapXCResultOutcome(statusStr)

	var durationMs int
	if dStr := xcVal(node.Duration); dStr != "" {
		if secs, err := strconv.ParseFloat(dStr, 64); err == nil {
			durationMs = secondsToMillis(secs)
		}
	}

	var failures []string
	var sourceLoc string
	if node.FailureSummaries != nil {
		for _, f := range node.FailureSummaries.Values {
			msg := xcVal(f.Message)
			fn := xcVal(f.FileName)
			ln := xcVal(f.LineNumber)
			if fn != "" && ln != "" {
				loc := fn + ":" + ln
				if sourceLoc == "" {
					sourceLoc = loc
				}
				if msg != "" {
					failures = append(failures, loc+": "+msg)
				} else {
					failures = append(failures, loc)
				}
			} else if msg != "" {
				failures = append(failures, msg)
			}
		}
	}

	var errType, errMsg, stack string
	var diag map[string]any
	if len(failures) > 0 {
		stack = strings.Join(failures, "\n")
		errMsg = failures[0]
		errType = classifyXCErrorType(errMsg)
		if sourceLoc != "" {
			diag = map[string]any{"source_location": sourceLoc}
		}
	} else if outcome.IsFailure() {
		errType = "XCTestFailure"
	}

	copiedHierarchy := append([]string(nil), hierarchy...)
	*out = append(*out, TestObservation{
		Suite:             suiteName,
		FilePath:          filePath,
		DescribeHierarchy: copiedHierarchy,
		TestTitle:         title,
		Variant:           variant,
		RawOutcome:        outcome,
		DurationMs:        durationMs,
		RetryCount:        0,
		ErrorType:         errType,
		ErrorMessage:      errMsg,
		StackTrace:        stack,
		DiagnosticContext: diag,
	})
}

func deriveXCFilePath(target, testSuite, identifier string) string {
	suitePart := strings.TrimSpace(testSuite)
	if suitePart == "" && strings.Contains(identifier, "/") {
		suitePart = strings.TrimSpace(strings.SplitN(identifier, "/", 2)[0])
	}
	target = strings.TrimSpace(target)
	switch {
	case target != "" && suitePart != "":
		return target + "/" + suitePart
	case target != "":
		return target
	case suitePart != "":
		return suitePart
	default:
		return "xctest"
	}
}

func mapXCResultOutcome(raw string) RawOutcome {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "passed", "success":
		return OutcomePassed
	case "failed", "failure":
		return OutcomeFailed
	case "skipped", "expected failure":
		return OutcomeSkipped
	case "mixed":
		return OutcomeFlaky
	case "timed out", "timedout":
		return OutcomeTimedOut
	default:
		return OutcomeFailed
	}
}

func parseXCDurationMs(secs *float64, text string) int {
	if secs != nil {
		return secondsToMillis(*secs)
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return 0
	}
	if m := xcDurationSecRe.FindStringSubmatch(trimmed); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return secondsToMillis(v)
		}
	}
	if m := xcDurationMsRe.FindStringSubmatch(trimmed); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return clampDurationMs(v)
		}
	}
	if v, err := strconv.ParseFloat(trimmed, 64); err == nil {
		return secondsToMillis(v)
	}
	return 0
}

func classifyXCErrorType(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "xctassert"):
		return "XCTAssertError"
	case strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout"):
		return "TimeoutError"
	case strings.Contains(lower, "crashed") || strings.Contains(lower, "signal"):
		return "CrashError"
	default:
		return "XCTestFailure"
	}
}

func xcVal(v *xcLegacyValue) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(v.Value)
}
