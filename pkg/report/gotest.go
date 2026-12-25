package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
)

const maxGoTestJSONLineBytes = 4 << 20 // 4 MiB per NDJSON line

var (
	goTestFileLineRe  = regexp.MustCompile(`([A-Za-z0-9_./-]+\.go:\d+):`)
	goTestBoilerplate = []string{"=== RUN", "=== PAUSE", "=== CONT", "=== NAME", "--- PASS:", "--- FAIL:", "--- SKIP:"}
	goTestPanicPrefix = "panic:"
)

type goTestEvent struct {
	Time       string  `json:"Time"`
	Action     string  `json:"Action"`
	Package    string  `json:"Package"`
	ImportPath string  `json:"ImportPath"`
	Test       string  `json:"Test"`
	Elapsed    float64 `json:"Elapsed"`
	Output     string  `json:"Output"`
}

type goTestCaseState struct {
	pkg              string
	testName         string
	attempts         int
	sawFail          bool
	lastOutcome      RawOutcome
	totalDurMs       int
	outputLines      []string
	hasOwnOutput     bool
	hasSubtests      bool
	hasFailedSubtest bool
}

type goTestPkgState struct {
	pkg            string
	failed         bool
	buildFailed    bool
	hasTestFailure bool
	outputLines    []string
}

// ParseGoTestJSON parses `go test -json` NDJSON event streams into normalized
// TestObservation entries.
//
// Identity & Subtest Guarantees:
//   - FilePath is ALWAYS set deterministically to the Go package path (never conditional on
//     failure-only `*_test.go:line` output) so test_key is 100% identical across passing and
//     failing runs (Invariant #6).
//   - When a parent test has child subtests (e.g., TestCheckout/renders_receipt) and emits only
//     standard `--- FAIL: TestCheckout` rollup boilerplate without its own independent failure
//     output, the synthetic parent rollup is omitted so quarantining the failing subtest cleanly
//     masks CI without an unquarantined parent false-positive.
//   - Package-level build errors or TestMain panics (Test == "" with fail/build-fail and no
//     individual test failures) are emitted as RunErrors so CI fails closed.
func ParseGoTestJSON(data []byte, suite string) (*TestExecutionReport, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("empty go-test-json report")
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "go-test"
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), maxGoTestJSONLineBytes)

	caseOrder := make([]string, 0, 64)
	cases := make(map[string]*goTestCaseState)
	pkgOrder := make([]string, 0, 16)
	pkgs := make(map[string]*goTestPkgState)

	ensureCase := func(pkg, testName string) *goTestCaseState {
		key := pkg + "\x00" + testName
		st, ok := cases[key]
		if !ok {
			st = &goTestCaseState{
				pkg:      pkg,
				testName: testName,
			}
			cases[key] = st
			caseOrder = append(caseOrder, key)
		}
		return st
	}

	ensurePkg := func(pkg string) *goTestPkgState {
		st, ok := pkgs[pkg]
		if !ok {
			st = &goTestPkgState{pkg: pkg}
			pkgs[pkg] = st
			pkgOrder = append(pkgOrder, pkg)
		}
		return st
	}

	parsedLines := 0
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("decode go-test-json line %d: %w", lineNum, err)
		}
		action := strings.ToLower(strings.TrimSpace(ev.Action))
		if action == "" {
			return nil, fmt.Errorf("decode go-test-json line %d: missing Action field", lineNum)
		}
		parsedLines++

		pkg := strings.TrimSpace(ev.Package)
		if pkg == "" {
			pkg = strings.TrimSpace(ev.ImportPath)
		}
		if pkg == "" {
			pkg = "unknown"
		}
		testName := strings.TrimSpace(ev.Test)

		pState := ensurePkg(pkg)

		if testName == "" {
			switch action {
			case "output", "build-output":
				if out := strings.TrimRight(ev.Output, "\r\n"); strings.TrimSpace(out) != "" {
					pState.outputLines = append(pState.outputLines, out)
				}
			case "fail":
				pState.failed = true
			case "build-fail":
				pState.buildFailed = true
			}
			continue
		}

		cState := ensureCase(pkg, testName)

		// Mark any ancestor tests as having child subtests (e.g. "TestA/sub/leaf" -> "TestA", "TestA/sub").
		for idx := strings.IndexByte(testName, '/'); idx != -1; {
			parentName := testName[:idx]
			if parentName != "" {
				parent := ensureCase(pkg, parentName)
				parent.hasSubtests = true
			}
			next := strings.IndexByte(testName[idx+1:], '/')
			if next == -1 {
				break
			}
			idx += 1 + next
		}

		switch action {
		case "output":
			cleaned := strings.TrimRight(ansiStripRe.ReplaceAllString(ev.Output, ""), "\r\n")
			trimmed := strings.TrimSpace(cleaned)
			if trimmed == "" {
				continue
			}
			if !isGoTestBoilerplate(trimmed) {
				cState.hasOwnOutput = true
				cState.outputLines = append(cState.outputLines, trimmed)
			}
		case "pass":
			cState.attempts++
			cState.totalDurMs += secondsToMillis(ev.Elapsed)
			if cState.sawFail {
				cState.lastOutcome = OutcomeFlaky
			} else {
				cState.lastOutcome = OutcomePassed
			}
		case "fail":
			cState.attempts++
			cState.totalDurMs += secondsToMillis(ev.Elapsed)
			cState.sawFail = true
			cState.lastOutcome = OutcomeFailed
			pState.hasTestFailure = true
			// Propagate failure flag to ancestor parent tests so parent setup logs (t.Log)
			// do not cause a synthetic parent failure observation when a child subtest failed.
			for idx := strings.IndexByte(testName, '/'); idx != -1; {
				parentName := testName[:idx]
				if parentName != "" {
					ensureCase(pkg, parentName).hasFailedSubtest = true
				}
				next := strings.IndexByte(testName[idx+1:], '/')
				if next == -1 {
					break
				}
				idx += 1 + next
			}
		case "skip":
			cState.attempts++
			cState.totalDurMs += secondsToMillis(ev.Elapsed)
			if !cState.sawFail {
				cState.lastOutcome = OutcomeSkipped
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan go-test-json stream: %w", err)
	}
	if parsedLines == 0 {
		return nil, fmt.Errorf("go-test-json stream contained no events")
	}

	observations := make([]TestObservation, 0, len(caseOrder))
	for _, key := range caseOrder {
		c := cases[key]
		if c.attempts == 0 {
			// Incomplete test (e.g. interrupted by timeout before pass/fail event).
			if c.hasSubtests {
				continue
			}
			c.lastOutcome = OutcomeInterrupted
			c.attempts = 1
		}

		// Omit parent rollup containers when subtests exist unless the parent itself failed
		// independently (e.g. t.Cleanup/post-subtest assertion when zero subtests failed).
		if c.hasSubtests && (!c.hasOwnOutput || c.hasFailedSubtest || c.lastOutcome == OutcomePassed || c.lastOutcome == OutcomeSkipped) {
			continue
		}

		var hierarchy []string
		title := c.testName
		if strings.Contains(c.testName, "/") {
			parts := strings.Split(c.testName, "/")
			hierarchy = parts[:len(parts)-1]
			title = parts[len(parts)-1]
		}

		retries := 0
		if c.attempts > 1 {
			retries = c.attempts - 1
		}

		var errType, errMsg, stack string
		var diag map[string]any
		if c.lastOutcome.IsFailure() || (c.lastOutcome == OutcomeFlaky && len(c.outputLines) > 0) {
			stack = strings.Join(c.outputLines, "\n")
			if len(c.outputLines) > 0 {
				errMsg = c.outputLines[0]
			}
			errType = classifyGoTestErrorType(stack)
			if m := goTestFileLineRe.FindStringSubmatch(stack); len(m) == 2 {
				diag = map[string]any{"source_location": m[1]}
			}
		}

		observations = append(observations, TestObservation{
			Suite:             suiteName,
			FilePath:          c.pkg,
			DescribeHierarchy: hierarchy,
			TestTitle:         title,
			Variant:           "",
			RawOutcome:        c.lastOutcome,
			DurationMs:        c.totalDurMs,
			RetryCount:        retries,
			ErrorType:         errType,
			ErrorMessage:      errMsg,
			StackTrace:        stack,
			DiagnosticContext: diag,
		})
	}

	var runErrors []RunError
	for _, pkg := range pkgOrder {
		p := pkgs[pkg]
		if p.buildFailed || (p.failed && !p.hasTestFailure) {
			msg := fmt.Sprintf("package %s failed", p.pkg)
			if p.buildFailed {
				msg = fmt.Sprintf("package %s build failed", p.pkg)
			}
			stack := strings.Join(p.outputLines, "\n")
			if len(p.outputLines) > 0 {
				msg = msg + ": " + p.outputLines[0]
			}
			runErrors = append(runErrors, RunError{
				Message: msg,
				Stack:   stack,
			})
		}
	}

	return &TestExecutionReport{
		Format:       "go-test-json",
		Suite:        suiteName,
		Observations: observations,
		RunErrors:    runErrors,
	}, nil
}

func isGoTestBoilerplate(trimmed string) bool {
	for _, prefix := range goTestBoilerplate {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func classifyGoTestErrorType(output string) string {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, goTestPanicPrefix):
		return "GoPanic"
	case strings.Contains(lower, "data race"):
		return "GoDataRace"
	case strings.Contains(lower, "test timed out") || strings.Contains(lower, "context deadline exceeded"):
		return "TimeoutError"
	default:
		return "GoTestFailure"
	}
}

func secondsToMillis(s float64) int {
	if s <= 0 || math.IsNaN(s) || math.IsInf(s, 0) {
		return 0
	}
	return int(math.Round(s * 1000))
}
