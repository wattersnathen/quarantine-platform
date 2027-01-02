package report

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"
	"strings"
)

type junitTestSuites struct {
	XMLName xml.Name         `xml:"testsuites"`
	Suites  []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	XMLName   xml.Name         `xml:"testsuite"`
	Name      string           `xml:"name,attr"`
	File      string           `xml:"file,attr"`
	Hostname  string           `xml:"hostname,attr"`
	Suites    []junitTestSuite `xml:"testsuite"`
	TestCases []junitTestCase  `xml:"testcase"`
}

type junitTestCase struct {
	Name          string         `xml:"name,attr"`
	ClassName     string         `xml:"classname,attr"`
	File          string         `xml:"file,attr"`
	Time          string         `xml:"time,attr"`
	Failures      []junitMessage `xml:"failure"`
	Errors        []junitMessage `xml:"error"`
	FlakyFailures []junitMessage `xml:"flakyFailure"`
	FlakyErrors   []junitMessage `xml:"flakyError"`
	RerunFailures []junitMessage `xml:"rerunFailure"`
	RerunErrors   []junitMessage `xml:"rerunError"`
	Skipped       *junitSkipped  `xml:"skipped"`
}

type junitMessage struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
}

// ParseJUnitXML parses standard JUnit XML reports (both `<testsuites>` and single
// `<testsuite>` roots) into normalized TestExecutionReport observations.
func ParseJUnitXML(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty junit xml report")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	var rootName string
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse junit xml root: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok {
			rootName = start.Name.Local
			break
		}
	}

	var suites []junitTestSuite
	switch rootName {
	case "testsuites":
		var doc junitTestSuites
		if err := xml.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode junit testsuites: %w", err)
		}
		suites = doc.Suites
	case "testsuite":
		var single junitTestSuite
		if err := xml.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("decode junit testsuite: %w", err)
		}
		suites = []junitTestSuite{single}
	default:
		return nil, fmt.Errorf("unexpected junit xml root element %q", rootName)
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "default"
	}

	obs := make([]TestObservation, 0)
	for _, s := range suites {
		walkJUnitSuite(s, "", "", nil, suiteName, &obs)
	}

	return &TestExecutionReport{
		Format:       "junit",
		Suite:        suiteName,
		Observations: obs,
	}, nil
}

func walkJUnitSuite(s junitTestSuite, inheritedFile, inheritedVariant string, ancestors []string, suiteName string, out *[]TestObservation) {
	suiteFile := strings.TrimSpace(s.File)
	if suiteFile == "" {
		suiteFile = inheritedFile
	}

	variant := strings.TrimSpace(s.Hostname)
	if variant == "" {
		variant = inheritedVariant
	}

	nextAncestors := ancestors
	sName := strings.TrimSpace(s.Name)
	if sName != "" && sName != suiteFile && sName != suiteName {
		if len(nextAncestors) == 0 || nextAncestors[len(nextAncestors)-1] != sName {
			nextAncestors = append(append([]string(nil), ancestors...), sName)
		}
	}

	for _, tc := range s.TestCases {
		filePath := strings.TrimSpace(tc.File)
		if filePath == "" {
			filePath = suiteFile
		}
		className := strings.TrimSpace(tc.ClassName)
		if filePath == "" && className != "" {
			filePath = className
		}

		hierarchy := append([]string(nil), nextAncestors...)
		if className != "" && className != filePath && (len(hierarchy) == 0 || hierarchy[len(hierarchy)-1] != className) {
			hierarchy = append(hierarchy, className)
		}

		durationMs := 0
		if tc.Time != "" {
			if secs, err := strconv.ParseFloat(strings.TrimSpace(tc.Time), 64); err == nil && secs > 0 {
				durationMs = int(math.Round(secs * 1000))
			}
		}

		outcome := OutcomePassed
		retryCount := 0
		var errType, errMsg, stack string
		switch {
		case len(tc.Failures) > 0:
			outcome = OutcomeFailed
			retryCount = len(tc.RerunFailures) + len(tc.RerunErrors)
			errType = strings.TrimSpace(tc.Failures[0].Type)
			errMsg = strings.TrimSpace(tc.Failures[0].Message)
			stack = strings.TrimSpace(tc.Failures[0].Body)
		case len(tc.Errors) > 0:
			outcome = OutcomeFailed
			retryCount = len(tc.RerunFailures) + len(tc.RerunErrors)
			errType = strings.TrimSpace(tc.Errors[0].Type)
			errMsg = strings.TrimSpace(tc.Errors[0].Message)
			stack = strings.TrimSpace(tc.Errors[0].Body)
		case tc.Skipped != nil:
			outcome = OutcomeSkipped
		case len(tc.FlakyFailures) > 0:
			outcome = OutcomeFlaky
			retryCount = len(tc.FlakyFailures) + len(tc.FlakyErrors)
			errType = strings.TrimSpace(tc.FlakyFailures[0].Type)
			errMsg = strings.TrimSpace(tc.FlakyFailures[0].Message)
			stack = strings.TrimSpace(tc.FlakyFailures[0].Body)
		case len(tc.FlakyErrors) > 0:
			outcome = OutcomeFlaky
			retryCount = len(tc.FlakyErrors)
			errType = strings.TrimSpace(tc.FlakyErrors[0].Type)
			errMsg = strings.TrimSpace(tc.FlakyErrors[0].Message)
			stack = strings.TrimSpace(tc.FlakyErrors[0].Body)
		}

		if errMsg == "" && stack != "" {
			lines := strings.SplitN(stack, "\n", 2)
			errMsg = strings.TrimSpace(lines[0])
		}

		*out = append(*out, TestObservation{
			Suite:             suiteName,
			FilePath:          filePath,
			DescribeHierarchy: hierarchy,
			TestTitle:         strings.TrimSpace(tc.Name),
			Variant:           variant,
			RawOutcome:        outcome,
			DurationMs:        durationMs,
			RetryCount:        retryCount,
			ErrorType:         errType,
			ErrorMessage:      errMsg,
			StackTrace:        stack,
		})
	}

	for _, child := range s.Suites {
		walkJUnitSuite(child, suiteFile, variant, nextAncestors, suiteName, out)
	}
}
