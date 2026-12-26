package report

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

type ctrfDocument struct {
	Results *ctrfResults `json:"results"`
}

type ctrfResults struct {
	Tool  *ctrfTool  `json:"tool"`
	Tests []ctrfTest `json:"tests"`
}

type ctrfTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ctrfTest struct {
	Name     string          `json:"name"`
	Status   string          `json:"status"`
	Duration float64         `json:"duration"`
	FilePath string          `json:"filePath"`
	Suite    json.RawMessage `json:"suite"`
	Browser  string          `json:"browser"`
	Retries  int             `json:"retries"`
	Flaky    bool            `json:"flaky"`
	Message  string          `json:"message"`
	Trace    string          `json:"trace"`
	Type     string          `json:"type"`
	Tags     []string        `json:"tags"`
	Extra    map[string]any  `json:"extra"`
}

// ParseCTRFJSON parses a Common Test Report Format (CTRF) JSON report into normalized
// framework-agnostic TestObservation entries (Invariant #6).
func ParseCTRFJSON(data []byte, suite string) (*TestExecutionReport, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("empty CTRF JSON report")
	}

	var doc ctrfDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode CTRF JSON report: %w", err)
	}
	if doc.Results == nil {
		return nil, fmt.Errorf("CTRF JSON report missing top-level results object")
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		if doc.Results.Tool != nil && strings.TrimSpace(doc.Results.Tool.Name) != "" {
			suiteName = strings.TrimSpace(doc.Results.Tool.Name)
		} else {
			suiteName = "default"
		}
	}

	toolName := ""
	if doc.Results.Tool != nil {
		toolName = strings.TrimSpace(doc.Results.Tool.Name)
	}

	observations := make([]TestObservation, 0, len(doc.Results.Tests))
	for _, tc := range doc.Results.Tests {
		title := strings.TrimSpace(tc.Name)
		if title == "" {
			continue
		}

		hierarchy := parseCTRFSuiteField(tc.Suite)
		filePath := strings.TrimSpace(tc.FilePath)
		if filePath == "" && len(hierarchy) > 0 {
			filePath = hierarchy[0]
		}

		variant := strings.TrimSpace(tc.Browser)
		if variant == "" && len(tc.Extra) > 0 {
			for _, k := range []string{"project", "variant", "browser"} {
				if v, ok := tc.Extra[k].(string); ok && strings.TrimSpace(v) != "" {
					variant = strings.TrimSpace(v)
					break
				}
			}
		}

		errMsg := strings.TrimSpace(tc.Message)
		stack := strings.TrimSpace(tc.Trace)
		cleanMsg := ansiStripRe.ReplaceAllString(errMsg, "")
		cleanStack := ansiStripRe.ReplaceAllString(stack, "")

		retries := tc.Retries
		if retries < 0 {
			retries = 0
		}

		outcome := mapCTRFOutcome(tc.Status, tc.Flaky, retries, cleanMsg, cleanStack)

		var errType, locator string
		if outcome.IsFailure() || errMsg != "" || stack != "" {
			errType = extractPlaywrightErrorType(cleanMsg, cleanStack)
			locator = extractPlaywrightLocator(cleanMsg)
			if locator == "" {
				locator = extractPlaywrightLocator(cleanStack)
			}
		}

		durationMs := clampDurationMs(tc.Duration)

		var diag map[string]any
		if toolName != "" || len(tc.Tags) > 0 || strings.TrimSpace(tc.Type) != "" {
			diag = make(map[string]any, 3)
			if toolName != "" {
				diag["tool"] = toolName
			}
			if len(tc.Tags) > 0 {
				diag["tags"] = tc.Tags
			}
			if t := strings.TrimSpace(tc.Type); t != "" {
				diag["test_type"] = t
			}
		}

		observations = append(observations, TestObservation{
			Suite:             suiteName,
			FilePath:          filePath,
			DescribeHierarchy: hierarchy,
			TestTitle:         title,
			Variant:           variant,
			RawOutcome:        outcome,
			DurationMs:        durationMs,
			RetryCount:        retries,
			ErrorType:         errType,
			ErrorMessage:      cleanMsg,
			StackTrace:        cleanStack,
			FailedLocator:     locator,
			DiagnosticContext: diag,
		})
	}

	return &TestExecutionReport{
		Format:       "ctrf",
		Suite:        suiteName,
		Observations: observations,
	}, nil
}

// parseCTRFSuiteField accepts both CTRF string ("Suite > Nested") and array (["Suite", "Nested"]) forms.
func parseCTRFSuiteField(raw json.RawMessage) []string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal(raw, &arr); err == nil {
			out := make([]string, 0, len(arr))
			for _, seg := range arr {
				if s := strings.TrimSpace(seg); s != "" {
					out = append(out, s)
				}
			}
			return out
		}
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		single = strings.TrimSpace(single)
		if single == "" {
			return nil
		}
		parts := strings.Split(single, " > ")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func clampDurationMs(v float64) int {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v >= float64(math.MaxInt32) {
		return math.MaxInt32
	}
	return int(math.Round(v))
}

func mapCTRFOutcome(status string, flaky bool, retries int, msg, stack string) RawOutcome {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "passed":
		if flaky || retries > 0 {
			return OutcomeFlaky
		}
		return OutcomePassed
	case "flaky":
		return OutcomeFlaky
	case "failed":
		return OutcomeFailed
	case "timedout", "timed_out":
		return OutcomeTimedOut
	case "interrupted":
		return OutcomeInterrupted
	case "skipped", "pending":
		return OutcomeSkipped
	case "other":
		combined := strings.ToLower(msg + "\n" + stack)
		if strings.Contains(combined, "timeout") || strings.Contains(combined, "timed out") {
			return OutcomeTimedOut
		}
		if strings.TrimSpace(msg) != "" || strings.TrimSpace(stack) != "" {
			return OutcomeInterrupted
		}
		return OutcomeSkipped
	default:
		return OutcomeFailed
	}
}
