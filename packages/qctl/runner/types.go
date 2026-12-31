package runner

import (
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

const (
	DefaultAPITimeout   = 3 * time.Second
	DefaultSuite        = "default"
	DefaultRunType      = "ci"
	DefaultCheckName    = "Quarantine Guard"
	DefaultGitHubAPIURL = "https://api.github.com"
	VerdictPass         = "pass"
	VerdictFail         = "fail"
	EffectivePassed     = "PASSED"
	EffectiveSkipped    = "SKIPPED"
	EffectiveSkippedMan = "SKIPPED_BY_MANIFEST"
	EffectiveQuarKnown  = "QUARANTINED_KNOWN"
	EffectiveQuarDrift  = "QUARANTINED_DRIFT"
	EffectiveUnquarFail = "UNQUARANTINED_FAILURE"
	EffectiveRegEscFail = "REGRESSION_ESCALATED_FAILURE"
)

// GitHubChecksConfig configures optional GitHub Check Run publication after ingestion.
type GitHubChecksConfig struct {
	Enabled      bool
	APIURL       string
	Token        string
	Repository   string // "owner/repo"
	HeadSHA      string
	CheckName    string
	DashboardURL string
}

// Config configures a single qctl run invocation.
type Config struct {
	APIURL            string
	APIKey            string
	RepoID            uuid.UUID
	ReportFormat      string
	ReportPath        string
	Suite             string
	RunType           string
	RerunJobID        *uuid.UUID
	RerunExecutionKey string
	Branch            string
	CommitSHA         string
	PRNumber          *int32
	GithubRunID       string
	SkipManifest      bool
	FailOnClientError bool
	APITimeout        time.Duration
	Command           []string
	WorkDir           string
	Env               []string
	Stdout            io.Writer
	Stderr            io.Writer
	StepSummaryPath   string
	GitHubOutputPath  string
	GitHubChecks      GitHubChecksConfig
	HTTPClient        *http.Client
}

// ManifestItem mirrors GET /api/v1/repos/{id}/quarantine-manifest items.
type ManifestItem struct {
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
	TestSpecID         uuid.UUID `json:"test_spec_id"`
	TestKey            string    `json:"test_key"`
	Suite              string    `json:"suite"`
	FilePath           string    `json:"file_path"`
	DescribeHierarchy  []string  `json:"describe_hierarchy,omitempty"`
	TestTitle          string    `json:"test_title,omitempty"`
	CanonicalName      string    `json:"canonical_name"`
	VariantKey         string    `json:"variant_key"`
	CurrentState       string    `json:"current_state"`
	EnforcementMode    string    `json:"enforcement_mode"`
}

// ManifestResponse mirrors GET /api/v1/repos/{id}/quarantine-manifest.
type ManifestResponse struct {
	RepoID             uuid.UUID      `json:"repo_id"`
	RepoGithubFullName string         `json:"repo_github_full_name"`
	ManifestVersion    string         `json:"manifest_version"`
	ShadowMode         bool           `json:"shadow_mode"`
	GeneratedAt        time.Time      `json:"generated_at"`
	Items              []ManifestItem `json:"items"`
}

// IngestRunRequest mirrors POST /api/v1/ingest/runs.
// Invariant #6: Clients NEVER send authoritative test_key, structural_hash, or ci_verdict.
type IngestRunRequest struct {
	RepoID            uuid.UUID                `json:"repo_id"`
	RunType           string                   `json:"run_type"`
	GithubRunID       string                   `json:"github_run_id,omitempty"`
	Branch            string                   `json:"branch,omitempty"`
	CommitSHA         string                   `json:"commit_sha,omitempty"`
	PRNumber          *int32                   `json:"pr_number,omitempty"`
	ManifestVersion   string                   `json:"manifest_version,omitempty"`
	RerunJobID        *uuid.UUID               `json:"rerun_job_id,omitempty"`
	RerunExecutionKey string                   `json:"rerun_execution_key,omitempty"`
	NativeExitCode    *int                     `json:"native_exit_code,omitempty"`
	Observations      []report.TestObservation `json:"observations"`
	RunErrors         []report.RunError        `json:"run_errors,omitempty"`
}

// IngestResultItem mirrors one evaluated result returned by POST /api/v1/ingest/runs.
type IngestResultItem struct {
	TestSpecID       uuid.UUID `json:"test_spec_id"`
	TestKey          string    `json:"test_key"`
	FilePath         string    `json:"file_path"`
	CanonicalName    string    `json:"canonical_name"`
	VariantKey       string    `json:"variant_key"`
	RawOutcome       string    `json:"raw_outcome"`
	EffectiveOutcome string    `json:"effective_outcome"`
	StructuralHash   *string   `json:"structural_hash"`
	SpecState        string    `json:"spec_state"`
}

// IngestRunSummary mirrors the aggregate counts returned by POST /api/v1/ingest/runs.
type IngestRunSummary struct {
	Total                       int `json:"total"`
	Passed                      int `json:"passed"`
	Skipped                     int `json:"skipped"`
	SkippedByManifest           int `json:"skipped_by_manifest"`
	QuarantinedKnown            int `json:"quarantined_known"`
	QuarantinedDrift            int `json:"quarantined_drift"`
	UnquarantinedFailures       int `json:"unquarantined_failures"`
	RegressionEscalatedFailures int `json:"regression_escalated_failures"`
	RunErrors                   int `json:"run_errors"`
}

// PolicyOverridesSummary mirrors non-default policy metadata returned by POST /api/v1/ingest/runs.
type PolicyOverridesSummary struct {
	NonDefaultKeys []string `json:"non_default_keys"`
	ConfigRevision string   `json:"config_revision,omitempty"`
}

// IngestRunResponse mirrors POST /api/v1/ingest/runs response payload.
type IngestRunResponse struct {
	RunID                 uuid.UUID              `json:"run_id"`
	RepoID                uuid.UUID              `json:"repo_id"`
	RepoGithubFullName    string                 `json:"repo_github_full_name"`
	CIVerdict             string                 `json:"ci_verdict"`
	ShadowMode            bool                   `json:"shadow_mode"`
	ShadowVerdict         *string                `json:"shadow_verdict,omitempty"`
	PendingApprovalsCount int                    `json:"pending_approvals_count,omitempty"`
	ManifestVersion       *string                `json:"manifest_version"`
	PolicyOverridesActive PolicyOverridesSummary `json:"policy_overrides_active"`
	Summary               IngestRunSummary       `json:"summary"`
	Results               []IngestResultItem     `json:"results"`
	RunErrors             []report.RunError      `json:"run_errors,omitempty"`
}

// SkipPlan describes the discovery-time exclusions applied to a test runner command.
type SkipPlan struct {
	Command                []string
	ExcludedItems          []ManifestItem
	DeferredItems          []ManifestItem // skip items not safely isolatable by CLI --grep-invert (e.g. single-project skip in multi-project run or filtered/sharded run)
	SkippedBecauseFiltered bool
	FilterReason           string
	GrepInvertExpr         string
}

// RunOutcome captures the full result of Execute(ctx, cfg).
type RunOutcome struct {
	ExitCode               int
	NativeExitCode         int
	FailOpen               bool
	FailOpenReason         string
	ManifestVersion        string
	SkippedByManifestCount int
	IngestResponse         *IngestRunResponse
	CheckRunPublished      bool
	CheckRunID             int64
}

// CheckRunAnnotation represents one GitHub Check Run annotation.
type CheckRunAnnotation struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	AnnotationLevel string `json:"annotation_level"` // notice | warning | failure
	Message         string `json:"message"`
	Title           string `json:"title,omitempty"`
}

// CheckRunOutput represents the output object of a GitHub Check Run.
type CheckRunOutput struct {
	Title       string               `json:"title"`
	Summary     string               `json:"summary"`
	Text        string               `json:"text,omitempty"`
	Annotations []CheckRunAnnotation `json:"annotations,omitempty"`
}

// CheckRunPayload represents the JSON body sent to POST /repos/{owner}/{repo}/check-runs.
type CheckRunPayload struct {
	Name       string         `json:"name"`
	HeadSHA    string         `json:"head_sha"`
	Status     string         `json:"status"`
	Conclusion string         `json:"conclusion,omitempty"`
	DetailsURL string         `json:"details_url,omitempty"`
	Output     CheckRunOutput `json:"output"`
}
