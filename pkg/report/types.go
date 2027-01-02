package report

import "fmt"

// RawOutcome represents the raw test execution result observed by a test runner.
// Clients report only raw outcomes; the platform computes effective outcomes and CI verdicts.
type RawOutcome string

const (
	OutcomePassed            RawOutcome = "passed"
	OutcomeFailed            RawOutcome = "failed"
	OutcomeSkipped           RawOutcome = "skipped"
	OutcomeSkippedByManifest RawOutcome = "skipped_by_manifest"
	OutcomeTimedOut          RawOutcome = "timed_out"
	OutcomeInterrupted       RawOutcome = "interrupted"
	OutcomeFlaky             RawOutcome = "flaky"
)

// ValidOutcome reports whether s is a supported raw outcome value.
func ValidOutcome(s string) bool {
	switch RawOutcome(s) {
	case OutcomePassed,
		OutcomeFailed,
		OutcomeSkipped,
		OutcomeSkippedByManifest,
		OutcomeTimedOut,
		OutcomeInterrupted,
		OutcomeFlaky:
		return true
	default:
		return false
	}
}

// IsFailure reports whether a raw outcome represents a failing test attempt that
// requires quarantine evaluation.
func (o RawOutcome) IsFailure() bool {
	switch o {
	case OutcomeFailed, OutcomeTimedOut, OutcomeInterrupted:
		return true
	default:
		return false
	}
}

// AttachmentRef captures a reference to a runner artifact (e.g. Playwright trace.zip or screenshot).
// When uploaded via POST /api/v1/artifacts/presign, ArtifactID references the verified tenant-owned
// artifacts row and is validated & attached server-side during POST /api/v1/ingest/runs.
type AttachmentRef struct {
	ArtifactID  string `json:"artifact_id,omitempty"`
	Name        string `json:"name"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Path        string `json:"path,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
}

// TestObservation is the framework-agnostic raw observation emitted by pkg/report parsers
// and submitted to POST /api/v1/ingest/runs.
//
// Invariant #6: Observations NEVER carry authoritative test_key, structural_hash, or ci_verdict.
type TestObservation struct {
	Suite             string          `json:"suite"`
	FilePath          string          `json:"file_path"`
	DescribeHierarchy []string        `json:"describe_hierarchy,omitempty"`
	TestTitle         string          `json:"test_title"`
	Variant           string          `json:"variant,omitempty"`
	RawOutcome        RawOutcome      `json:"raw_outcome"`
	DurationMs        int             `json:"duration_ms"`
	RetryCount        int             `json:"retry_count"`
	ErrorType         string          `json:"error_type,omitempty"`
	ErrorMessage      string          `json:"error_message,omitempty"`
	StackTrace        string          `json:"stack_trace,omitempty"`
	FailedLocator     string          `json:"failed_locator,omitempty"`
	Artifacts         []AttachmentRef `json:"artifacts,omitempty"`
	DiagnosticContext map[string]any  `json:"diagnostic_context,omitempty"`
}

// RunError captures a top-level runner error outside individual testcases
// (for example, a Playwright globalSetup or globalTeardown failure).
type RunError struct {
	Message string `json:"message"`
	Stack   string `json:"stack,omitempty"`
}

// TestExecutionReport is the normalized collection of raw observations parsed from a test report.
type TestExecutionReport struct {
	Format       string            `json:"format"`
	Suite        string            `json:"suite"`
	Observations []TestObservation `json:"observations"`
	RunErrors    []RunError        `json:"run_errors,omitempty"`
}

// SupportedFormat reports whether format is a supported pkg/report parser format.
func SupportedFormat(format string) bool {
	switch format {
	case "playwright-json", "junit", "ctrf", "go-test-json", "xcresult", "rspec-json", "trx", "rust-nextest", "cargo-test-json":
		return true
	default:
		return false
	}
}

// Parse dispatches raw report bytes to the requested format parser.
func Parse(format string, data []byte, suite string) (*TestExecutionReport, error) {
	switch format {
	case "playwright-json":
		return ParsePlaywrightJSON(data, suite)
	case "junit":
		return ParseJUnitXML(data, suite)
	case "ctrf":
		return ParseCTRFJSON(data, suite)
	case "go-test-json":
		return ParseGoTestJSON(data, suite)
	case "xcresult":
		return ParseXCResultJSON(data, suite)
	case "rspec-json":
		return ParseRSpecJSON(data, suite)
	case "trx":
		return ParseTRX(data, suite)
	case "rust-nextest":
		return ParseRustNextest(data, suite)
	case "cargo-test-json":
		return ParseCargoTestJSON(data, suite)
	default:
		return nil, fmt.Errorf("unsupported report format %q (supported: playwright-json, junit, ctrf, go-test-json, xcresult, rspec-json, trx, rust-nextest, cargo-test-json)", format)
	}
}
