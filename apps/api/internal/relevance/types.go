package relevance

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

// DefaultSemanticUnrelatedConfidence is the minimum confidence floor required from a
// configured RelevanceJudge before permitting an automated quarantine proposal.
const DefaultSemanticUnrelatedConfidence = 0.60

// SemanticVerdict is the strictly scoped semantic PR-diff relevance verdict.
// It runs ONLY AFTER the deterministic PR-diff overlap guardrail passes (Invariant #17)
// and NEVER grants approval authority or overrides deterministic overlap suppression.
type SemanticVerdict string

const (
	VerdictUnrelated     SemanticVerdict = "UNRELATED"
	VerdictLikelyRelated SemanticVerdict = "LIKELY_RELATED"
	VerdictUncertain     SemanticVerdict = "UNCERTAIN"
)

// ValidSemanticVerdict reports whether v is one of the allowed semantic relevance verdicts.
func ValidSemanticVerdict(v SemanticVerdict) bool {
	switch v {
	case VerdictUnrelated, VerdictLikelyRelated, VerdictUncertain:
		return true
	default:
		return false
	}
}

// ErrNotConfigured indicates no semantic relevance LLM provider is configured.
var ErrNotConfigured = errors.New("semantic relevance judge is not configured")

// RelevanceError wraps semantic relevance provider errors with explicit River retry semantics.
type RelevanceError struct {
	StatusCode int
	Retryable  bool
	Message    string
	Err        error
	Usage      telemetry.LLMUsage
}

func (e *RelevanceError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("semantic relevance error (status=%d)", e.StatusCode)
}

func (e *RelevanceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsRetryable reports whether err should be retried by River (5xx, 429, or transient network error).
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var re *RelevanceError
	if errors.As(err, &re) {
		return re.Retryable
	}
	return true
}

// RelevanceJudge evaluates whether a PR's changed files appear semantically related
// to a failing test spec AFTER deterministic file/stack overlap has already been ruled out.
type RelevanceJudge interface {
	Evaluate(ctx context.Context, input RelevanceInput) (RelevanceVerdict, error)
	Model() string
}

// RelevanceJudgeConfigured reports whether j is backed by a configured semantic provider.
func RelevanceJudgeConfigured(j RelevanceJudge) bool {
	if j == nil {
		return false
	}
	return strings.TrimSpace(j.Model()) != ""
}

// RelevanceInput carries bounded, Stage 1 normalized & redacted failure context plus
// changed filenames from the evaluated PRs (zero raw secrets).
type RelevanceInput struct {
	SpecCanonicalName string   `json:"spec_canonical_name"`
	SpecFilePath      string   `json:"spec_file_path"`
	Suite             string   `json:"suite"`
	VariantKey        string   `json:"variant_key"`
	ErrorType         string   `json:"error_type"`
	NormalizedMessage string   `json:"normalized_message"`
	FailedLocator     string   `json:"failed_locator"`
	StackAnchor       []string `json:"stack_anchor"`
	TriggerPRNumber   int32    `json:"trigger_pr_number"`
	TriggerPRFiles    []string `json:"trigger_pr_files"`
	DistinctPRCount   int      `json:"distinct_pr_count"`
}

// RelevanceVerdict is the structured JSON output returned by a RelevanceJudge.
type RelevanceVerdict struct {
	Verdict        SemanticVerdict    `json:"verdict"`
	Confidence     float64            `json:"confidence"`
	Summary        string             `json:"summary"`
	Model          string             `json:"model"`
	Usage          telemetry.LLMUsage `json:"usage,omitempty"`
	RawSchemaValid *bool              `json:"raw_schema_valid,omitempty"`
}

// DeterministicOverlapResult captures the exact, auditable proof from the pure-Go
// PR-diff file & stack-frame overlap guardrail (Invariant #17).
type DeterministicOverlapResult struct {
	HasOverlap            bool     `json:"has_overlap"`
	SpecOverlap           bool     `json:"spec_overlap"`
	StackOverlap          bool     `json:"stack_overlap"`
	EmptyDiff             bool     `json:"empty_diff"`
	StackTruncated        bool     `json:"stack_truncated,omitempty"`
	OverlappingSpecFiles  []string `json:"overlapping_spec_files"`
	OverlappingStackFiles []string `json:"overlapping_stack_files"`
	CheckedPRFiles        []string `json:"checked_pr_files"`
	CheckedStackFiles     []string `json:"checked_stack_files"`
}
