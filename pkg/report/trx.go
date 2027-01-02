package report

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
)

type trxTestRun struct {
	XMLName         xml.Name           `xml:"TestRun"`
	Name            string             `xml:"name,attr"`
	TestDefinitions trxTestDefinitions `xml:"TestDefinitions"`
	Results         trxResults         `xml:"Results"`
	ResultSummary   *trxResultSummary  `xml:"ResultSummary"`
}

type trxTestDefinitions struct {
	UnitTests []trxUnitTest `xml:"UnitTest"`
}

type trxUnitTest struct {
	ID         string         `xml:"id,attr"`
	Name       string         `xml:"name,attr"`
	Storage    string         `xml:"storage,attr"`
	TestMethod *trxTestMethod `xml:"TestMethod"`
}

type trxTestMethod struct {
	CodeBase        string `xml:"codeBase,attr"`
	AdapterTypeName string `xml:"adapterTypeName,attr"`
	ClassName       string `xml:"className,attr"`
	Name            string `xml:"name,attr"`
}

type trxResults struct {
	UnitTestResults []trxUnitTestResult `xml:"UnitTestResult"`
}

type trxUnitTestResult struct {
	ExecutionID  string           `xml:"executionId,attr"`
	TestID       string           `xml:"testId,attr"`
	TestName     string           `xml:"testName,attr"`
	Duration     string           `xml:"duration,attr"`
	Outcome      string           `xml:"outcome,attr"`
	Output       *trxOutput       `xml:"Output"`
	InnerResults *trxInnerResults `xml:"InnerResults"`
}

type trxInnerResults struct {
	UnitTestResults []trxUnitTestResult `xml:"UnitTestResult"`
}

type trxOutput struct {
	StdOut    string        `xml:"StdOut"`
	StdErr    string        `xml:"StdErr"`
	ErrorInfo *trxErrorInfo `xml:"ErrorInfo"`
}

type trxErrorInfo struct {
	Message    string `xml:"Message"`
	StackTrace string `xml:"StackTrace"`
}

type trxResultSummary struct {
	Outcome  string          `xml:"outcome,attr"`
	RunInfos *trxRunInfoList `xml:"RunInfos"`
}

type trxRunInfoList struct {
	Items []trxRunInfo `xml:"RunInfo"`
}

type trxRunInfo struct {
	Outcome   string `xml:"outcome,attr"`
	Text      string `xml:"Text"`
	Exception string `xml:"Exception"`
}

// ParseTRX parses .NET / C# Visual Studio Test Results XML (`dotnet test --logger trx`)
// produced by xUnit, NUnit, and MSTest runners into normalized TestObservation entries.
//
// Identity Guarantee (Invariant #6):
//   - FilePath is derived strictly from TestMethod.ClassName (or assembly basename fallback),
//     NEVER from failure-only PDB stack trace file paths, so test_key is 100% deterministic
//     across passing and failing runs and across Windows/Linux agents.
func ParseTRX(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty trx report")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	var rootName string
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse trx xml root: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok {
			rootName = start.Name.Local
			break
		}
	}
	if rootName != "TestRun" {
		return nil, fmt.Errorf("unexpected trx root element %q (expected TestRun)", rootName)
	}

	var doc trxTestRun
	if err := xml.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("decode trx report: %w", err)
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "dotnet-trx"
	}

	defs := make(map[string]trxUnitTest, len(doc.TestDefinitions.UnitTests))
	for _, ut := range doc.TestDefinitions.UnitTests {
		id := strings.TrimSpace(ut.ID)
		if id != "" {
			defs[id] = ut
		}
	}

	observations := make([]TestObservation, 0, len(doc.Results.UnitTestResults))
	hasFailingObs := false

	var emitResult func(r trxUnitTestResult, parentDef *trxUnitTest)
	emitResult = func(r trxUnitTestResult, parentDef *trxUnitTest) {
		var def *trxUnitTest
		if id := strings.TrimSpace(r.TestID); id != "" {
			if found, ok := defs[id]; ok {
				copyDef := found
				def = &copyDef
			}
		}
		if def == nil {
			def = parentDef
		}

		// Data-driven MSTest/NUnit results may nest leaf cases under <InnerResults>.
		// Emit leaf results instead of the synthetic parent container unless the parent
		// failed independently without any failing inner result.
		if r.InnerResults != nil && len(r.InnerResults.UnitTestResults) > 0 {
			innerFailed := false
			for _, child := range r.InnerResults.UnitTestResults {
				if mapTRXOutcome(child.Outcome).IsFailure() {
					innerFailed = true
				}
				emitResult(child, def)
			}
			parentOutcome := mapTRXOutcome(r.Outcome)
			if !parentOutcome.IsFailure() || innerFailed {
				return
			}
		}

		className := ""
		methodName := ""
		storageBase := ""
		if def != nil {
			storageBase = trxStorageBasename(def.Storage)
			if def.TestMethod != nil {
				className = cleanTRXClassName(def.TestMethod.ClassName)
				methodName = strings.TrimSpace(def.TestMethod.Name)
				if storageBase == "" {
					storageBase = trxStorageBasename(def.TestMethod.CodeBase)
				}
			}
			if methodName == "" {
				methodName = strings.TrimSpace(def.Name)
			}
		}

		rawTestName := strings.TrimSpace(r.TestName)
		if className == "" {
			className = inferTRXClassFromTestName(rawTestName)
		}

		filePath := className
		if filePath == "" {
			filePath = storageBase
		}
		if filePath == "" {
			filePath = suiteName
		}

		var hierarchy []string
		if className != "" {
			hierarchy = []string{className}
		}

		title := rawTestName
		if className != "" && strings.HasPrefix(title, className+".") {
			title = strings.TrimPrefix(title, className+".")
		}
		if title == "" {
			title = methodName
		}
		if title == "" {
			title = rawTestName
		}

		outcome := mapTRXOutcome(r.Outcome)
		if outcome.IsFailure() {
			hasFailingObs = true
		}

		var errType, errMsg, stack string
		if r.Output != nil && r.Output.ErrorInfo != nil {
			errMsg = strings.TrimSpace(ansiStripRe.ReplaceAllString(r.Output.ErrorInfo.Message, ""))
			stack = strings.TrimSpace(ansiStripRe.ReplaceAllString(r.Output.ErrorInfo.StackTrace, ""))
			if errMsg == "" && stack != "" {
				errMsg = firstNonEmptyLine(stack)
			}
			if stack == "" && errMsg != "" {
				stack = errMsg
			}
		}

		observations = append(observations, TestObservation{
			Suite:             suiteName,
			FilePath:          filePath,
			DescribeHierarchy: hierarchy,
			TestTitle:         title,
			RawOutcome:        outcome,
			DurationMs:        parseTRXDurationMs(r.Duration),
			ErrorType:         errType,
			ErrorMessage:      errMsg,
			StackTrace:        stack,
		})
	}

	for _, r := range doc.Results.UnitTestResults {
		emitResult(r, nil)
	}

	var runErrors []RunError
	if doc.ResultSummary != nil {
		if doc.ResultSummary.RunInfos != nil {
			for _, ri := range doc.ResultSummary.RunInfos.Items {
				outLower := strings.ToLower(strings.TrimSpace(ri.Outcome))
				if outLower == "error" || outLower == "failed" || outLower == "aborted" || outLower == "timeout" {
					msg := strings.TrimSpace(ansiStripRe.ReplaceAllString(ri.Text, ""))
					if msg == "" {
						msg = fmt.Sprintf("TRX test host reported %s", ri.Outcome)
					}
					stack := strings.TrimSpace(ansiStripRe.ReplaceAllString(ri.Exception, ""))
					runErrors = append(runErrors, RunError{
						Message: msg,
						Stack:   stack,
					})
				}
			}
		}
		summaryOutcome := strings.ToLower(strings.TrimSpace(doc.ResultSummary.Outcome))
		switch summaryOutcome {
		case "aborted", "error", "timeout":
			// Always preserve run-level aborts, host errors, and timeouts even if a testcase also failed.
			if len(runErrors) == 0 {
				runErrors = append(runErrors, RunError{
					Message: fmt.Sprintf("TRX test run finished with run-level summary outcome %q", doc.ResultSummary.Outcome),
				})
			}
		case "failed":
			if !hasFailingObs && len(runErrors) == 0 {
				runErrors = append(runErrors, RunError{
					Message: fmt.Sprintf("TRX test run finished with summary outcome %q and no failing testcase", doc.ResultSummary.Outcome),
				})
			}
		}
	}

	return &TestExecutionReport{
		Format:       "trx",
		Suite:        suiteName,
		Observations: observations,
		RunErrors:    runErrors,
	}, nil
}

func cleanTRXClassName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip .NET assembly-qualified suffix: "Namespace.Class, AssemblyName, Version=..."
	if idx := strings.IndexByte(s, ','); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func inferTRXClassFromTestName(testName string) string {
	s := strings.TrimSpace(testName)
	if s == "" {
		return ""
	}
	// Ignore parameter list when searching for Namespace.Class.Method.
	prefix := s
	if paren := strings.IndexByte(prefix, '('); paren > 0 {
		prefix = prefix[:paren]
	}
	if dot := strings.LastIndexByte(prefix, '.'); dot > 0 {
		return strings.TrimSpace(prefix[:dot])
	}
	return ""
}

func trxStorageBasename(storage string) string {
	s := strings.TrimSpace(strings.ReplaceAll(storage, "\\", "/"))
	if s == "" {
		return ""
	}
	base := path.Base(s)
	if base == "." || base == "/" {
		return ""
	}
	return base
}

func mapTRXOutcome(outcome string) RawOutcome {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "passed":
		return OutcomePassed
	case "failed", "error", "aborted":
		return OutcomeFailed
	case "timeout":
		return OutcomeTimedOut
	case "passedbutrunaborted":
		return OutcomeInterrupted
	case "notexecuted", "skipped", "ignored", "inconclusive", "pending", "notrunnable":
		return OutcomeSkipped
	default:
		return OutcomeFailed
	}
}

// parseTRXDurationMs parses .NET TimeSpan strings ("HH:MM:SS.fffffff" or "D.HH:MM:SS.fffffff").
func parseTRXDurationMs(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0
	}
	days := 0
	if dotIdx := strings.IndexByte(s, '.'); dotIdx > 0 {
		colonIdx := strings.IndexByte(s, ':')
		if colonIdx > dotIdx {
			d, err := strconv.Atoi(s[:dotIdx])
			if err != nil || d < 0 || d > 3650 {
				return 0
			}
			days = d
			s = s[dotIdx+1:]
		}
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0
	}
	hours, err1 := strconv.Atoi(parts[0])
	mins, err2 := strconv.Atoi(parts[1])
	secs, err3 := strconv.ParseFloat(parts[2], 64)
	if err1 != nil || err2 != nil || err3 != nil || hours < 0 || mins < 0 || secs < 0 || math.IsNaN(secs) || math.IsInf(secs, 0) {
		return 0
	}
	totalSeconds := float64(days*86400+hours*3600+mins*60) + secs
	if totalSeconds > float64(math.MaxInt32)/1000.0 {
		return math.MaxInt32
	}
	return int(math.Round(totalSeconds * 1000))
}
