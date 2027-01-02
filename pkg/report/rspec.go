package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

type rspecReport struct {
	Version  string         `json:"version"`
	Messages []string       `json:"messages"`
	Examples []rspecExample `json:"examples"`
	Summary  *rspecSummary  `json:"summary"`
}

type rspecSummary struct {
	Duration                     float64 `json:"duration"`
	ExampleCount                 int     `json:"example_count"`
	FailureCount                 int     `json:"failure_count"`
	PendingCount                 int     `json:"pending_count"`
	ErrorsOutsideOfExamplesCount int     `json:"errors_outside_of_examples_count"`
}

type rspecExample struct {
	ID              string          `json:"id"`
	Description     string          `json:"description"`
	FullDescription string          `json:"full_description"`
	Status          string          `json:"status"`
	FilePath        string          `json:"file_path"`
	LineNumber      int             `json:"line_number"`
	RunTime         float64         `json:"run_time"`
	PendingMessage  *string         `json:"pending_message"`
	Exception       *rspecException `json:"exception"`
}

type rspecException struct {
	Class     string   `json:"class"`
	Message   string   `json:"message"`
	Backtrace []string `json:"backtrace"`
}

// ParseRSpecJSON parses RSpec's native `--format json` output into normalized
// TestObservation entries (Invariant #6).
func ParseRSpecJSON(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty rspec-json report")
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, fmt.Errorf("decode rspec-json report: %w", err)
	}
	rawExamples, hasExamples := rawMap["examples"]
	if !hasExamples {
		return nil, fmt.Errorf("invalid rspec-json report: missing examples array")
	}
	trimmedExamples := bytes.TrimSpace(rawExamples)
	if len(trimmedExamples) == 0 || trimmedExamples[0] != '[' {
		return nil, fmt.Errorf("invalid rspec-json report: examples must be a JSON array")
	}

	var doc rspecReport
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("decode rspec-json report: %w", err)
	}

	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "rspec"
	}

	observations := make([]TestObservation, 0, len(doc.Examples))
	hasFailingObs := false
	for _, ex := range doc.Examples {
		filePath := normalizeReportFilePath(ex.FilePath)
		if filePath == "" {
			// Fallback to file portion of RSpec id (e.g. "./spec/foo_spec.rb[1:2]") when file_path is omitted.
			if idx := strings.IndexByte(ex.ID, '['); idx > 0 {
				filePath = normalizeReportFilePath(ex.ID[:idx])
			} else {
				filePath = normalizeReportFilePath(ex.ID)
			}
		}

		hierarchy, title := splitRSpecDescription(ex.FullDescription, ex.Description, ex.ID)
		outcome := mapRSpecStatus(ex.Status)
		if outcome.IsFailure() {
			hasFailingObs = true
		}
		durMs := secondsToMillis(ex.RunTime)

		var errType, errMsg, stack string
		var diag map[string]any
		if ex.PendingMessage != nil {
			if pm := strings.TrimSpace(ansiStripRe.ReplaceAllString(*ex.PendingMessage, "")); pm != "" {
				diag = map[string]any{"pending_message": pm}
			}
		}
		if ex.Exception != nil {
			errType = strings.TrimSpace(ex.Exception.Class)
			errMsg = strings.TrimSpace(ansiStripRe.ReplaceAllString(ex.Exception.Message, ""))
			if len(ex.Exception.Backtrace) > 0 {
				cleanedBT := make([]string, 0, len(ex.Exception.Backtrace))
				for _, frame := range ex.Exception.Backtrace {
					f := strings.TrimSpace(ansiStripRe.ReplaceAllString(frame, ""))
					if f != "" {
						cleanedBT = append(cleanedBT, f)
					}
				}
				stack = strings.Join(cleanedBT, "\n")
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
			DurationMs:        durMs,
			ErrorType:         errType,
			ErrorMessage:      errMsg,
			StackTrace:        stack,
			DiagnosticContext: diag,
		})
	}

	var runErrors []RunError
	if doc.Summary != nil && doc.Summary.ErrorsOutsideOfExamplesCount > 0 {
		msg := fmt.Sprintf("RSpec reported %d error(s) outside of examples", doc.Summary.ErrorsOutsideOfExamplesCount)
		cleanedMsgs := make([]string, 0, len(doc.Messages))
		for _, m := range doc.Messages {
			if c := strings.TrimSpace(ansiStripRe.ReplaceAllString(m, "")); c != "" {
				cleanedMsgs = append(cleanedMsgs, c)
			}
		}
		stack := strings.Join(cleanedMsgs, "\n")
		if len(cleanedMsgs) > 0 {
			msg = msg + ": " + firstNonEmptyLine(cleanedMsgs[0])
		}
		runErrors = append(runErrors, RunError{
			Message: msg,
			Stack:   stack,
		})
	} else if doc.Summary != nil && doc.Summary.FailureCount > 0 && !hasFailingObs {
		runErrors = append(runErrors, RunError{
			Message: fmt.Sprintf("RSpec summary reported %d failure(s) with no failing example entry", doc.Summary.FailureCount),
		})
	}

	return &TestExecutionReport{
		Format:       "rspec-json",
		Suite:        suiteName,
		Observations: observations,
		RunErrors:    runErrors,
	}, nil
}

func splitRSpecDescription(fullDesc, desc, id string) ([]string, string) {
	full := strings.TrimSpace(fullDesc)
	short := strings.TrimSpace(desc)
	if full == "" && short == "" {
		return nil, strings.TrimSpace(id)
	}
	if short == "" {
		return nil, full
	}
	if full == "" || full == short {
		return nil, short
	}
	if strings.HasSuffix(full, short) {
		prefix := strings.TrimSpace(strings.TrimSuffix(full, short))
		if prefix != "" {
			return []string{prefix}, short
		}
	}
	return nil, full
}

func mapRSpecStatus(status string) RawOutcome {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "passed":
		return OutcomePassed
	case "failed":
		return OutcomeFailed
	case "pending", "skipped":
		return OutcomeSkipped
	default:
		return OutcomeFailed
	}
}

func normalizeReportFilePath(p string) string {
	s := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	s = strings.TrimPrefix(s, "./")
	return s
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return strings.TrimSpace(s)
}
