package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type pwReport struct {
	Suites []pwSuite `json:"suites"`
	Errors []pwError `json:"errors"`
}

type pwSuite struct {
	Title  string    `json:"title"`
	File   string    `json:"file"`
	Suites []pwSuite `json:"suites"`
	Specs  []pwSpec  `json:"specs"`
}

type pwSpec struct {
	Title string   `json:"title"`
	File  string   `json:"file"`
	Tests []pwTest `json:"tests"`
}

type pwTest struct {
	ProjectName    string     `json:"projectName"`
	ExpectedStatus string     `json:"expectedStatus"`
	Status         string     `json:"status"`
	Results        []pwResult `json:"results"`
}

type pwResult struct {
	Status      string         `json:"status"`
	Duration    int            `json:"duration"`
	Retry       int            `json:"retry"`
	Error       *pwError       `json:"error"`
	Errors      []pwError      `json:"errors"`
	Attachments []pwAttachment `json:"attachments"`
}

type pwError struct {
	Message string `json:"message"`
	Stack   string `json:"stack"`
	Value   string `json:"value"`
}

type pwAttachment struct {
	Name        string `json:"name"`
	ContentType string `json:"contentType"`
	Path        string `json:"path"`
}

var (
	pwErrorTypeRe = regexp.MustCompile(`(?m)^([A-Za-z][A-Za-z0-9_]*Error)\s*:`)
	pwLocatorRe   = regexp.MustCompile(`(?i)(?:waiting for\s+)?(locator\([^)]+\)|getBy[A-Za-z]+\([^)]+\)|selector\s+"[^"]+"|selector\s+'[^']+')`)
	ansiStripRe   = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
)

// ParsePlaywrightJSON parses Playwright's `--reporter=json` output into normalized
// TestExecutionReport observations, preserving describe hierarchies, browser projects
// (variants), retries, errors, locators, and attachment references.
func ParsePlaywrightJSON(data []byte, suite string) (*TestExecutionReport, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("empty playwright json report")
	}

	var parsed pwReport
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("decode playwright json report: %w", err)
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "default"
	}

	obs := make([]TestObservation, 0)
	for _, s := range parsed.Suites {
		walkPlaywrightSuite(s, "", nil, suiteName, &obs)
	}

	var runErrors []RunError
	for _, e := range parsed.Errors {
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			msg = strings.TrimSpace(e.Value)
		}
		stack := strings.TrimSpace(e.Stack)
		if msg != "" || stack != "" {
			runErrors = append(runErrors, RunError{
				Message: msg,
				Stack:   stack,
			})
		}
	}

	return &TestExecutionReport{
		Format:       "playwright-json",
		Suite:        suiteName,
		Observations: obs,
		RunErrors:    runErrors,
	}, nil
}

func walkPlaywrightSuite(s pwSuite, inheritedFile string, hierarchy []string, suiteName string, out *[]TestObservation) {
	file := strings.TrimSpace(s.File)
	if file == "" {
		file = inheritedFile
	}

	nextHierarchy := hierarchy
	title := strings.TrimSpace(s.Title)
	// Playwright's top-level suite title is typically the file path itself; do not duplicate it into describe hierarchy.
	if title != "" && title != file && title != s.File {
		nextHierarchy = append(append([]string(nil), hierarchy...), title)
	}

	for _, spec := range s.Specs {
		specFile := strings.TrimSpace(spec.File)
		if specFile == "" {
			specFile = file
		}

		for _, test := range spec.Tests {
			obs := buildPlaywrightObservation(suiteName, specFile, nextHierarchy, spec.Title, test)
			*out = append(*out, obs)
		}
	}

	for _, child := range s.Suites {
		walkPlaywrightSuite(child, file, nextHierarchy, suiteName, out)
	}
}

func buildPlaywrightObservation(suiteName, filePath string, hierarchy []string, specTitle string, test pwTest) TestObservation {
	totalDuration := 0
	var attachments []AttachmentRef
	var chosenErr *pwError

	for i := range test.Results {
		res := &test.Results[i]
		if res.Duration > 0 {
			totalDuration += res.Duration
		}
		for _, att := range res.Attachments {
			if att.Name != "" || att.Path != "" {
				attachments = append(attachments, AttachmentRef{
					Name:        att.Name,
					ContentType: att.ContentType,
					Path:        att.Path,
				})
			}
		}
		// Keep the latest error (or first failing attempt's error if test became flaky).
		if e := extractPlaywrightResultError(res); e != nil {
			chosenErr = e
		}
	}

	retryCount := 0
	if len(test.Results) > 1 {
		retryCount = len(test.Results) - 1
	}

	outcome := mapPlaywrightOutcome(test)

	var errType, errMsg, stack, locator string
	if chosenErr != nil {
		errMsg = strings.TrimSpace(chosenErr.Message)
		if errMsg == "" {
			errMsg = strings.TrimSpace(chosenErr.Value)
		}
		stack = strings.TrimSpace(chosenErr.Stack)
		cleanMsg := ansiStripRe.ReplaceAllString(errMsg, "")
		cleanStack := ansiStripRe.ReplaceAllString(stack, "")
		errType = extractPlaywrightErrorType(cleanMsg, cleanStack)
		locator = extractPlaywrightLocator(cleanMsg)
		if locator == "" {
			locator = extractPlaywrightLocator(cleanStack)
		}
	} else if outcome.IsFailure() && strings.EqualFold(strings.TrimSpace(test.ExpectedStatus), "failed") {
		errType = "ExpectedFailureError"
		errMsg = "Expected test to fail, but it passed"
	}

	copiedHierarchy := append([]string(nil), hierarchy...)

	return TestObservation{
		Suite:             suiteName,
		FilePath:          strings.TrimSpace(filePath),
		DescribeHierarchy: copiedHierarchy,
		TestTitle:         strings.TrimSpace(specTitle),
		Variant:           strings.TrimSpace(test.ProjectName),
		RawOutcome:        outcome,
		DurationMs:        totalDuration,
		RetryCount:        retryCount,
		ErrorType:         errType,
		ErrorMessage:      errMsg,
		StackTrace:        stack,
		FailedLocator:     locator,
		Artifacts:         attachments,
	}
}

func extractPlaywrightResultError(res *pwResult) *pwError {
	if res.Error != nil && (res.Error.Message != "" || res.Error.Stack != "" || res.Error.Value != "") {
		return res.Error
	}
	for i := range res.Errors {
		e := &res.Errors[i]
		if e.Message != "" || e.Stack != "" || e.Value != "" {
			return e
		}
	}
	return nil
}

func mapPlaywrightOutcome(test pwTest) RawOutcome {
	aggStatus := strings.ToLower(strings.TrimSpace(test.Status))
	switch aggStatus {
	case "flaky":
		return OutcomeFlaky
	case "skipped":
		return OutcomeSkipped
	case "expected":
		// Covers both standard passes and test.fail() specs that failed as expected.
		return OutcomePassed
	case "unexpected":
		if len(test.Results) > 0 {
			switch strings.ToLower(strings.TrimSpace(test.Results[len(test.Results)-1].Status)) {
			case "timedout":
				return OutcomeTimedOut
			case "interrupted":
				return OutcomeInterrupted
			}
		}
		// Covers ordinary failures AND test.fail() specs that unexpectedly passed.
		return OutcomeFailed
	}

	if len(test.Results) == 0 {
		return OutcomeSkipped
	}

	last := test.Results[len(test.Results)-1]
	switch strings.ToLower(strings.TrimSpace(last.Status)) {
	case "passed":
		if strings.EqualFold(strings.TrimSpace(test.ExpectedStatus), "failed") {
			return OutcomeFailed
		}
		return OutcomePassed
	case "timedout":
		return OutcomeTimedOut
	case "interrupted":
		return OutcomeInterrupted
	case "skipped":
		return OutcomeSkipped
	default:
		if strings.EqualFold(strings.TrimSpace(test.ExpectedStatus), "failed") {
			return OutcomePassed
		}
		return OutcomeFailed
	}
}

func extractPlaywrightErrorType(msg, stack string) string {
	if m := pwErrorTypeRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := pwErrorTypeRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "timeout") && strings.Contains(lower, "exceeded"):
		return "TimeoutError"
	case strings.Contains(lower, "expect("):
		return "ExpectError"
	default:
		return ""
	}
}

func extractPlaywrightLocator(text string) string {
	if m := pwLocatorRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}
