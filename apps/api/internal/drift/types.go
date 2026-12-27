package drift

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

const (
	// EmbeddingDimensions matches failure_signatures.embedding_1536 (vector(1536)).
	EmbeddingDimensions = 1536

	// DefaultAutoAliasConfidence is the minimum Stage 2 judge confidence required
	// to automatically attach an alias signature without human intervention.
	DefaultAutoAliasConfidence = 0.85

	// DefaultAutoAliasMinSimilarity is the minimum pgvector cosine similarity floor
	// required alongside judge confidence when embeddings are present (prompt-injection guardrail).
	DefaultAutoAliasMinSimilarity = 0.70
)

// Verdict is the strictly scoped Stage 2 similarity classification (Invariant #16).
// Stage 2 answers ONLY whether an unrecognized failure matches an existing quarantined
// signature or represents a new/uncertain failure — never declaring product regressions.
type Verdict string

const (
	VerdictSameFailureSignature Verdict = "SAME_FAILURE_SIGNATURE"
	VerdictNewFailureSignature  Verdict = "NEW_FAILURE_SIGNATURE"
	VerdictUncertain            Verdict = "UNCERTAIN"
)

// ValidVerdict reports whether v is one of the three allowed Stage 2 similarity verdicts.
func ValidVerdict(v Verdict) bool {
	switch v {
	case VerdictSameFailureSignature, VerdictNewFailureSignature, VerdictUncertain:
		return true
	default:
		return false
	}
}

// ErrNotConfigured indicates an optional Stage 2 provider (e.g., Embedder) has no credentials configured.
var ErrNotConfigured = errors.New("drift provider is not configured")

// ClassifyError wraps Stage 2 provider failures with explicit River retry classification.
type ClassifyError struct {
	StatusCode int
	Retryable  bool
	Message    string
	Err        error
	Usage      telemetry.LLMUsage
}

func (e *ClassifyError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("drift classification error (status=%d)", e.StatusCode)
}

func (e *ClassifyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsRetryable reports whether err should be retried by River (5xx, 429, or transient network errors).
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var ce *ClassifyError
	if errors.As(err, &ce) {
		return ce.Retryable
	}
	return true
}

// Embedder computes a 1536-dimension semantic embedding for normalized failure signatures.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
	Model() string
}

// DriftJudge compares an observed failure against known baseline signatures for a single
// quarantined spec and returns a structured similarity verdict (Invariant #16).
type DriftJudge interface {
	Classify(ctx context.Context, input DriftInput) (JudgeVerdict, error)
	Model() string
}

// SignatureSnapshot describes a known Stage 1 baseline or alias signature.
type SignatureSnapshot struct {
	ID                string   `json:"id"`
	StructuralHash    string   `json:"structural_hash"`
	ErrorType         string   `json:"error_type"`
	NormalizedMessage string   `json:"normalized_message"`
	StackAnchor       []string `json:"stack_anchor"`
	FailedLocator     string   `json:"failed_locator"`
	IsPrimary         bool     `json:"is_primary"`
	CosineSimilarity  *float64 `json:"cosine_similarity,omitempty"`
}

// ObservedFailureSnapshot describes the newly observed failure that missed Stage 1.
// Only Stage 1 normalized & redacted fields are transmitted to external LLM judges
// so raw CI secrets/PII never leave the platform.
type ObservedFailureSnapshot struct {
	StructuralHash    string   `json:"structural_hash"`
	ErrorType         string   `json:"error_type"`
	NormalizedMessage string   `json:"normalized_message"`
	StackAnchor       []string `json:"stack_anchor"`
	FailedLocator     string   `json:"failed_locator"`
}

// DriftInput carries all bounded, tenant-local context passed to DriftJudge.Classify.
type DriftInput struct {
	SpecCanonicalName  string                  `json:"spec_canonical_name"`
	FilePath           string                  `json:"file_path"`
	VariantKey         string                  `json:"variant_key"`
	QuarantineReason   string                  `json:"quarantine_reason"`
	BaselineSignatures []SignatureSnapshot     `json:"baseline_signatures"`
	ObservedFailure    ObservedFailureSnapshot `json:"observed_failure"`
	ClosestSimilarity  *float64                `json:"closest_similarity,omitempty"`
}

// JudgeVerdict is the structured JSON output returned by a DriftJudge.
type JudgeVerdict struct {
	Verdict        Verdict            `json:"verdict"`
	Confidence     float64            `json:"confidence"`
	DiffSummary    string             `json:"diff_summary"`
	Model          string             `json:"model"`
	Usage          telemetry.LLMUsage `json:"usage,omitempty"`
	RawSchemaValid *bool              `json:"raw_schema_valid,omitempty"`
}

// RenderSignatureEmbeddingText produces a deterministic text representation of a failure
// signature suitable for semantic similarity embeddings.
func RenderSignatureEmbeddingText(errorType, normalizedMsg, failedLocator string, stackAnchor []string) string {
	var b strings.Builder
	if et := strings.TrimSpace(errorType); et != "" {
		b.WriteString("error_type: ")
		b.WriteString(et)
		b.WriteByte('\n')
	}
	if loc := strings.TrimSpace(failedLocator); loc != "" {
		b.WriteString("locator: ")
		b.WriteString(loc)
		b.WriteByte('\n')
	}
	if msg := strings.TrimSpace(normalizedMsg); msg != "" {
		b.WriteString("message: ")
		b.WriteString(truncateUTF8(msg, 2000))
		b.WriteByte('\n')
	}
	if len(stackAnchor) > 0 {
		b.WriteString("stack_anchor:\n")
		for _, frame := range stackAnchor {
			if f := strings.TrimSpace(frame); f != "" {
				b.WriteString("- ")
				b.WriteString(truncateUTF8(f, 300))
				b.WriteByte('\n')
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// ValidateAPIBaseURL enforces HTTPS for outbound LLM/embedding API base URLs (CWE-319 / Invariant #23).
// Plaintext http:// is permitted ONLY for loopback addresses when allowInsecureLoopback is explicitly true (tests).
func ValidateAPIBaseURL(rawURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid API base URL: %w", err)
	}
	if u.Host == "" {
		return errors.New("API base URL must include a host")
	}
	if u.User != nil {
		return errors.New("API base URL must not embed userinfo credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("API base URL must not contain query parameters or fragments")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !allowInsecureLoopback {
			return fmt.Errorf("insecure http:// API base URL %q is forbidden (must use https://)", trimmed)
		}
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("insecure http:// API base URL %q is allowed only for loopback hosts in tests", trimmed)
	default:
		return fmt.Errorf("unsupported API base URL scheme %q (must be https)", u.Scheme)
	}
}

var errBlockedRedirect = errors.New("refusing cross-host or scheme-changing redirect on authenticated API request")

// noSecretRedirectPolicy blocks any cross-host or scheme-downgrade redirects when API keys are attached.
func noSecretRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return fmt.Errorf("%w: stopped after 3 redirects", errBlockedRedirect)
	}
	if len(via) > 0 {
		prev := via[len(via)-1].URL
		if !strings.EqualFold(prev.Scheme, req.URL.Scheme) || !strings.EqualFold(prev.Host, req.URL.Host) {
			return errBlockedRedirect
		}
	}
	return nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut]
}
