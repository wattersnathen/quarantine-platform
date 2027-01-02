package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/ownership"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

const (
	EffectivePassed                     = "PASSED"
	EffectiveSkipped                    = "SKIPPED"
	EffectiveSkippedByManifest          = "SKIPPED_BY_MANIFEST"
	EffectiveQuarantinedKnown           = "QUARANTINED_KNOWN"
	EffectiveQuarantinedDrift           = "QUARANTINED_DRIFT"
	EffectiveUnquarantinedFailure       = "UNQUARANTINED_FAILURE"
	EffectiveRegressionEscalatedFailure = "REGRESSION_ESCALATED_FAILURE"

	VerdictPass = "pass"
	VerdictFail = "fail"
)

// Service is the centralized domain service for test specs, quarantines, policy resolution,
// and CI run ingestion. Every database operation executes inside tenant.WithTenantTx
// and every state mutation passes through the centralized state machine (Invariants #3, #8, #9).
type Service struct {
	pool                             *pgxpool.Pool
	jobsMu                           sync.RWMutex
	jobs                             JobInserter
	ownerMu                          sync.RWMutex
	ownerClient                      github.OwnershipClient
	prClientMu                       sync.RWMutex
	prClient                         github.PullRequestClient
	checkRunMu                       sync.RWMutex
	checkRunClient                   github.CheckRunClient
	artifactPresigner                artifacts.Presigner
	integrationCipher                secrets.Cipher
	allowInsecureIntegrationLoopback bool
	telemetryMu                      sync.RWMutex
	metrics                          *telemetry.MetricsRegistry
	spanExporter                     telemetry.SpanExporter
}

// NewService creates a quarantine domain Service backed by the app_user pgxpool.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// NewServiceWithJobs creates a quarantine domain Service wired with a transactional
// River JobInserter (Invariant #9).
func NewServiceWithJobs(pool *pgxpool.Pool, jobs JobInserter) *Service {
	return &Service{
		pool: pool,
		jobs: jobs,
	}
}

// SetJobInserter attaches or updates the transactional River JobInserter.
func (s *Service) SetJobInserter(jobs JobInserter) {
	s.jobsMu.Lock()
	s.jobs = jobs
	s.jobsMu.Unlock()
}

func (s *Service) jobInserter() JobInserter {
	s.jobsMu.RLock()
	j := s.jobs
	s.jobsMu.RUnlock()
	return j
}

// SetMetricsRegistry attaches a low-cardinality Prometheus metrics registry.
func (s *Service) SetMetricsRegistry(reg *telemetry.MetricsRegistry) {
	s.telemetryMu.Lock()
	s.metrics = reg
	s.telemetryMu.Unlock()
}

func (s *Service) metricsRegistry() *telemetry.MetricsRegistry {
	s.telemetryMu.RLock()
	r := s.metrics
	s.telemetryMu.RUnlock()
	return r
}

// SetSpanExporter attaches an optional OTLP/HTTP span exporter.
func (s *Service) SetSpanExporter(exp telemetry.SpanExporter) {
	s.telemetryMu.Lock()
	s.spanExporter = exp
	s.telemetryMu.Unlock()
}

func (s *Service) spanExp() telemetry.SpanExporter {
	s.telemetryMu.RLock()
	e := s.spanExporter
	s.telemetryMu.RUnlock()
	return e
}

// FailureSignatureDTO is the API/domain representation of a stored Stage 1 signature.
type FailureSignatureDTO struct {
	ID                uuid.UUID `json:"id"`
	StructuralHash    string    `json:"structural_hash"`
	ErrorType         string    `json:"error_type"`
	NormalizedMessage string    `json:"normalized_message"`
	StackAnchor       []string  `json:"stack_anchor"`
	FailedLocator     string    `json:"failed_locator"`
	IsPrimary         bool      `json:"is_primary"`
	RulesRevision     string    `json:"rules_revision,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// DomainEventDTO is the API/domain representation of an audit event row.
type DomainEventDTO struct {
	Seq         int64           `json:"seq"`
	EventID     uuid.UUID       `json:"event_id"`
	EventType   string          `json:"event_type"`
	AggregateID uuid.UUID       `json:"aggregate_id"`
	ActorID     string          `json:"actor_id"`
	ActorType   string          `json:"actor_type"`
	Payload     json.RawMessage `json:"payload"`
	OccurredAt  time.Time       `json:"occurred_at"`
}

// QuarantineDetailDTO is the enriched view of a quarantine record + its test spec + signatures.
type QuarantineDetailDTO struct {
	ID                uuid.UUID             `json:"id"`
	OrgID             uuid.UUID             `json:"org_id"`
	RepoID            uuid.UUID             `json:"repo_id"`
	TestSpecID        uuid.UUID             `json:"test_spec_id"`
	TestKey           string                `json:"test_key"`
	Suite             string                `json:"suite"`
	FilePath          string                `json:"file_path"`
	CanonicalName     string                `json:"canonical_name"`
	VariantKey        string                `json:"variant_key"`
	Status            State                 `json:"status"`
	SpecCurrentState  State                 `json:"spec_current_state"`
	EnforcementMode   string                `json:"enforcement_mode"`
	ReasonSummary     string                `json:"reason_summary"`
	OwnerHandle       string                `json:"owner_handle"`
	OwnerTeam         string                `json:"owner_team"`
	OwnerSource       string                `json:"owner_source"`
	CreatedByActor    string                `json:"created_by_actor"`
	ApprovedByUser    *string               `json:"approved_by_user"`
	MaskedCIHits      int32                 `json:"masked_ci_hits"`
	SLADueAt          *time.Time            `json:"sla_due_at"`
	SLANotifiedTier   int16                 `json:"sla_notified_tier"`
	SLALastNotifiedAt *time.Time            `json:"sla_last_notified_at"`
	QuarantinedAt     *time.Time            `json:"quarantined_at"`
	ResolvedAt        *time.Time            `json:"resolved_at"`
	LastConfirmedAt   *time.Time            `json:"last_confirmed_at"`
	ConsecutivePasses int32                 `json:"consecutive_passes"`
	FixPRURL          string                `json:"fix_pr_url"`
	AutonomyOrigin    string                `json:"autonomy_origin"`
	RevertedByUser    *string               `json:"reverted_by_user"`
	RevertedAt        *time.Time            `json:"reverted_at"`
	RevertReason      string                `json:"revert_reason"`
	Signatures        []FailureSignatureDTO `json:"signatures"`
	Events            []DomainEventDTO      `json:"events,omitempty"`
	CreatedAt         time.Time             `json:"created_at"`
	UpdatedAt         time.Time             `json:"updated_at"`
}

// ManifestItem is a single server-issued directive entry in GET /repos/{id}/quarantine-manifest.
type ManifestItem struct {
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
	TestSpecID         uuid.UUID `json:"test_spec_id"`
	TestKey            string    `json:"test_key"`
	Suite              string    `json:"suite"`
	FilePath           string    `json:"file_path"`
	DescribeHierarchy  []string  `json:"describe_hierarchy"`
	TestTitle          string    `json:"test_title"`
	CanonicalName      string    `json:"canonical_name"`
	VariantKey         string    `json:"variant_key"`
	CurrentState       State     `json:"current_state"`
	EnforcementMode    string    `json:"enforcement_mode"`
}

// ManifestResponse is returned by GET /api/v1/repos/{id}/quarantine-manifest.
type ManifestResponse struct {
	RepoID             uuid.UUID      `json:"repo_id"`
	RepoGithubFullName string         `json:"repo_github_full_name"`
	ManifestVersion    string         `json:"manifest_version"`
	ShadowMode         bool           `json:"shadow_mode"`
	GeneratedAt        time.Time      `json:"generated_at"`
	Items              []ManifestItem `json:"items"`
}

// CreateQuarantineInput captures parameters for POST /api/v1/quarantines.
type CreateQuarantineInput struct {
	Action          string // "quarantine" (default) | "propose"
	TestSpecID      *uuid.UUID
	RepoID          *uuid.UUID
	Identity        *fingerprint.TestIdentity
	EnforcementMode string // optional; defaults from resolved policy
	ReasonSummary   string
	OwnerHandle     string
	Failure         *fingerprint.FailureInput
}

// TransitionQuarantineInput captures parameters for PATCH /api/v1/quarantines/{id}.
type TransitionQuarantineInput struct {
	RecordID              uuid.UUID
	ExpectedFromState     *State
	ExpectedRecoveryCycle *int32
	TargetState           *State
	EnforcementMode       *string
	ReasonSummary         *string
	OwnerHandle           *string
	FixPRURL              *string
	AppendFailure         *fingerprint.FailureInput
}

// ListQuarantinesFilter filters GET /api/v1/quarantines.
type ListQuarantinesFilter struct {
	RepoID     *uuid.UUID
	Status     *string
	ActiveOnly bool
}

// IngestRunInput captures parameters for POST /api/v1/ingest/runs.
type IngestRunInput struct {
	RepoID            uuid.UUID
	RunType           string
	GithubRunID       string
	Branch            string
	CommitSHA         string
	PRNumber          *int32
	ManifestVersion   string
	RerunJobID        *uuid.UUID
	RerunExecutionKey string
	NativeExitCode    *int
	Observations      []report.TestObservation
	RunErrors         []report.RunError
}

// IngestResultItem is the server-authoritative evaluation for one test observation.
type IngestResultItem struct {
	TestSpecID       uuid.UUID                      `json:"test_spec_id"`
	TestKey          string                         `json:"test_key"`
	FilePath         string                         `json:"file_path"`
	CanonicalName    string                         `json:"canonical_name"`
	VariantKey       string                         `json:"variant_key"`
	RawOutcome       string                         `json:"raw_outcome"`
	EffectiveOutcome string                         `json:"effective_outcome"`
	StructuralHash   *string                        `json:"structural_hash"`
	SpecState        State                          `json:"spec_state"`
	SpecPolicy       *policy.ResolvedPolicySnapshot `json:"spec_policy,omitempty"`
}

// IngestRunSummary aggregates per-run outcomes.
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

// PolicyOverridesSummary highlights active non-default policy keys for CI logging.
type PolicyOverridesSummary struct {
	NonDefaultKeys []string `json:"non_default_keys"`
	ConfigRevision string   `json:"config_revision,omitempty"`
}

// IngestRunResponse is returned by POST /api/v1/ingest/runs.
type IngestRunResponse struct {
	RunID                 uuid.UUID                     `json:"run_id"`
	RepoID                uuid.UUID                     `json:"repo_id"`
	RepoGithubFullName    string                        `json:"repo_github_full_name"`
	CIVerdict             string                        `json:"ci_verdict"`
	ShadowMode            bool                          `json:"shadow_mode"`
	ShadowVerdict         *string                       `json:"shadow_verdict,omitempty"`
	PendingApprovalsCount int                           `json:"pending_approvals_count"`
	ManifestVersion       *string                       `json:"manifest_version"`
	RerunJobID            *uuid.UUID                    `json:"rerun_job_id,omitempty"`
	PolicyOverridesActive PolicyOverridesSummary        `json:"policy_overrides_active"`
	ResolvedPolicy        policy.ResolvedPolicySnapshot `json:"resolved_policy"`
	Summary               IngestRunSummary              `json:"summary"`
	Results               []IngestResultItem            `json:"results"`
	RunErrors             []report.RunError             `json:"run_errors,omitempty"`
}

// GetEffectivePolicy loads the organization and repository inside WithTenantTx and resolves
// the deterministic policy snapshot with per-field provenance (Invariant #7).
func (s *Service) GetEffectivePolicy(ctx context.Context, repoID uuid.UUID) (policy.ResolvedPolicySnapshot, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return policy.ResolvedPolicySnapshot{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return policy.ResolvedPolicySnapshot{}, ErrRecordScopeMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return policy.ResolvedPolicySnapshot{}, ErrRepoScopeMismatch
	}

	var snap policy.ResolvedPolicySnapshot
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var rErr error
		snap, rErr = resolveRepoPolicyTx(ctx, q, tc.OrgID, repoID)
		return rErr
	})
	return snap, err
}

// GetQuarantineManifest returns active quarantined specs for a repository along with
// a deterministic manifest_version hash suitable for ETag caching and skip-mode reporting.
func (s *Service) GetQuarantineManifest(ctx context.Context, repoID uuid.UUID, modeFilter string) (ManifestResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ManifestResponse{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return ManifestResponse{}, ErrRecordScopeMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return ManifestResponse{}, ErrRepoScopeMismatch
	}

	var modeParam pgtype.Text
	if modeFilter != "" {
		if modeFilter != policy.ModeSoftFail && modeFilter != policy.ModeSkip {
			return ManifestResponse{}, ErrInvalidEnforcementMode
		}
		modeParam = pgtype.Text{String: modeFilter, Valid: true}
	}

	var resp ManifestResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		resolvedPolicy, repo, err := resolveRepoPolicyWithRepoTx(ctx, q, tc.OrgID, repoID)
		if err != nil {
			return err
		}

		// Shadow Mode (Slice 6B): never instruct CI clients to skip tests; return an empty
		// manifest with shadow_mode=true so the full suite executes natively.
		if resolvedPolicy.Effective.ShadowMode {
			h := sha256.New()
			h.Write([]byte(tc.OrgID.String() + ":" + repoID.String() + ":" + modeFilter + ":shadow"))
			version := "mv1_" + hex.EncodeToString(h.Sum(nil))[:24]
			if err := q.InsertManifestSnapshotIfAbsent(ctx, sqlcdb.InsertManifestSnapshotIfAbsentParams{
				OrgID:           tc.OrgID,
				RepoID:          repoID,
				ManifestVersion: version,
				SpecKeys:        []byte("[]"),
			}); err != nil {
				return err
			}
			resp = ManifestResponse{
				RepoID:             repoID,
				RepoGithubFullName: repo.GithubFullName,
				ManifestVersion:    version,
				ShadowMode:         true,
				GeneratedAt:        time.Now().UTC(),
				Items:              []ManifestItem{},
			}
			return nil
		}

		rows, err := q.ListRepoQuarantineManifest(ctx, sqlcdb.ListRepoQuarantineManifestParams{
			OrgID:           tc.OrgID,
			RepoID:          repoID,
			EnforcementMode: modeParam,
		})
		if err != nil {
			return err
		}

		items := make([]ManifestItem, 0, len(rows))
		skipSpecKeys := make([]string, 0, len(rows))
		h := sha256.New()
		h.Write([]byte(tc.OrgID.String() + ":" + repoID.String() + ":" + modeFilter))
		for _, row := range rows {
			items = append(items, ManifestItem{
				QuarantineRecordID: row.QuarantineRecordID,
				TestSpecID:         row.TestSpecID,
				TestKey:            row.TestKey,
				Suite:              row.Suite,
				FilePath:           row.FilePath,
				DescribeHierarchy:  nonNilStringSlice(row.DescribeHierarchy),
				TestTitle:          row.TestTitle,
				CanonicalName:      row.CanonicalName,
				VariantKey:         row.VariantKey,
				CurrentState:       State(row.CurrentState),
				EnforcementMode:    row.EnforcementMode,
			})
			if row.EnforcementMode == policy.ModeSkip {
				skipSpecKeys = append(skipSpecKeys, row.TestKey)
			}
			fmt.Fprintf(h, "\n%s|%s|%s|%s|%d",
				row.QuarantineRecordID,
				row.TestKey,
				row.CurrentState,
				row.EnforcementMode,
				row.UpdatedAt.UnixNano(),
			)
		}

		version := "mv1_" + hex.EncodeToString(h.Sum(nil))[:24]
		skipKeysBytes, err := json.Marshal(skipSpecKeys)
		if err != nil {
			return err
		}
		if err := q.InsertManifestSnapshotIfAbsent(ctx, sqlcdb.InsertManifestSnapshotIfAbsentParams{
			OrgID:           tc.OrgID,
			RepoID:          repoID,
			ManifestVersion: version,
			SpecKeys:        skipKeysBytes,
		}); err != nil {
			return err
		}

		resp = ManifestResponse{
			RepoID:             repoID,
			RepoGithubFullName: repo.GithubFullName,
			ManifestVersion:    version,
			GeneratedAt:        time.Now().UTC(),
			Items:              items,
		}
		return nil
	})
	return resp, err
}

// CreateOrProposeQuarantine creates a new quarantine record (either direct QUARANTINED
// for authorized humans or PROPOSED_QUARANTINE for humans/agents) through the centralized
// state machine, atomically updating test_specs, inserting primary failure_signature,
// and writing domain_events inside a single WithTenantTx.
func (s *Service) CreateOrProposeQuarantine(ctx context.Context, in CreateQuarantineInput) (QuarantineDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return QuarantineDetailDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return QuarantineDetailDTO{}, ErrRecordScopeMismatch
	}

	action := strings.TrimSpace(in.Action)
	if action == "" {
		action = "quarantine"
	}
	var targetState State
	switch action {
	case "quarantine":
		targetState = StateQuarantined
	case "propose":
		targetState = StateProposedQuarantine
	default:
		return QuarantineDetailDTO{}, fmt.Errorf("%w: unsupported action %q", ErrInvalidState, action)
	}

	reason := strings.TrimSpace(in.ReasonSummary)
	if reason == "" {
		return QuarantineDetailDTO{}, fmt.Errorf("%w: reason_summary is required", ErrValidation)
	}

	if in.EnforcementMode != "" && in.EnforcementMode != policy.ModeSoftFail && in.EnforcementMode != policy.ModeSkip {
		return QuarantineDetailDTO{}, ErrInvalidEnforcementMode
	}

	var detail QuarantineDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// 1. Determine repo_id first so lock order is strictly canonical:
		// repositories FOR UPDATE (when activating budget) -> test_specs FOR UPDATE -> quarantine_records.
		var repoID uuid.UUID
		if in.TestSpecID != nil {
			meta, err := q.GetTestSpecRepoByID(ctx, sqlcdb.GetTestSpecRepoByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.TestSpecID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			repoID = meta.RepoID
		} else {
			if in.RepoID == nil || in.Identity == nil {
				return fmt.Errorf("%w: either test_spec_id or (repo_id + identity) is required", ErrValidation)
			}
			repoID = *in.RepoID
		}

		if !tc.AllowsRepo(repoID) {
			return ErrRepoScopeMismatch
		}

		// Serialize repository budget checks and fingerprint-rule migrations before acquiring spec locks.
		// Proposals take FOR SHARE so concurrent proposals never block each other while serializing
		// cleanly with concurrent UpdateRepositoryPolicy / UpdateOrganizationPolicy migrations (FOR NO KEY UPDATE).
		if targetState == StateQuarantined {
			if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
				OrgID: tc.OrgID,
				ID:    repoID,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
		} else {
			if _, err := q.LockRepositoryForShare(ctx, sqlcdb.LockRepositoryForShareParams{
				OrgID: tc.OrgID,
				ID:    repoID,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
		}

		var spec sqlcdb.TestSpec
		if in.TestSpecID != nil {
			var err error
			spec, err = q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
				OrgID: tc.OrgID,
				ID:    *in.TestSpecID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
		} else {
			var err error
			spec, err = upsertSpecTx(ctx, q, tc.OrgID, repoID, *in.Identity)
			if err != nil {
				return err
			}
			spec, err = q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
				OrgID: tc.OrgID,
				ID:    spec.ID,
			})
			if err != nil {
				return err
			}
		}

		// 2. Validate state transition & agent/human RBAC through the centralized state machine.
		fromState := State(spec.CurrentState)
		if err := ValidateTransition(fromState, targetState, tc); err != nil {
			return err
		}

		// Enforce human-override repropose cooldown for agent proposals so rejected/reverted
		// specs cannot be immediately re-proposed in a loop.
		now := time.Now().UTC()
		if targetState == StateProposedQuarantine && tc.IsAgent() &&
			spec.ReproposeCooldownUntil != nil && now.Before(*spec.ReproposeCooldownUntil) {
			return fmt.Errorf("%w: active until %s", ErrReproposeCooldownActive, spec.ReproposeCooldownUntil.UTC().Format(time.RFC3339))
		}

		// Ensure no active record already exists for this spec.
		if _, err := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: spec.ID,
		}); err == nil {
			return ErrActiveQuarantineExists
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		// 3. Resolve spec-aware repo policy (provenance recorded on domain_event).
		resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		enforcementMode := in.EnforcementMode
		if enforcementMode == "" {
			enforcementMode = resolvedPolicy.Effective.DefaultEnforcementMode
		}

		// Enforce active quarantine budget when activating quarantine.
		if targetState == StateQuarantined {
			activeCount, err := q.CountActiveQuarantinesByRepo(ctx, sqlcdb.CountActiveQuarantinesByRepoParams{
				OrgID:  tc.OrgID,
				RepoID: spec.RepoID,
			})
			if err != nil {
				return err
			}
			if int(activeCount) >= resolvedPolicy.Effective.MaxQuarantinedSpecs {
				return fmt.Errorf("%w: active=%d limit=%d", ErrBudgetExceeded, activeCount, resolvedPolicy.Effective.MaxQuarantinedSpecs)
			}
		}

		// 4. Create quarantine_record + update test_specs.current_state atomically.
		var quarantinedAt, slaDueAt *time.Time
		var approvedBy pgtype.Text
		if targetState == StateQuarantined {
			quarantinedAt = &now
			due := now.Add(time.Duration(resolvedPolicy.Effective.SLADays) * 24 * time.Hour)
			slaDueAt = &due
			approvedBy = pgtype.Text{String: tc.ActorID, Valid: true}
		}

		ownerHandle := strings.TrimSpace(in.OwnerHandle)
		ownerSource := ""
		if ownerHandle != "" {
			ownerSource = ownership.SourceManual
		}

		autonomyOrigin := AutonomyOriginHuman
		if tc.IsAgent() {
			autonomyOrigin = AutonomyOriginAgentProposal
		}

		rec, err := q.CreateQuarantineRecord(ctx, sqlcdb.CreateQuarantineRecordParams{
			OrgID:           tc.OrgID,
			TestSpecID:      spec.ID,
			Status:          string(targetState),
			EnforcementMode: enforcementMode,
			ReasonSummary:   reason,
			OwnerHandle:     ownerHandle,
			CreatedByActor:  tc.ActorID,
			ApprovedByUser:  approvedBy,
			SlaDueAt:        slaDueAt,
			QuarantinedAt:   quarantinedAt,
			ResolvedAt:      nil,
			OwnerSource:     ownerSource,
			AutonomyOrigin:  autonomyOrigin,
		})
		if err != nil {
			return err
		}

		spec, err = q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
			OrgID:        tc.OrgID,
			ID:           spec.ID,
			CurrentState: string(targetState),
		})
		if err != nil {
			return err
		}

		// 5. Optional primary Stage 1 failure signature computed server-side under active repo rules.
		var primaryHash string
		if in.Failure != nil && hasFailureSignal(*in.Failure) {
			compiledFP, _ := fingerprint.CompileStage1Options(resolvedPolicy.Effective.FingerprintOptions())
			fp := fingerprint.ComputeStage1WithCompiled(*in.Failure, compiledFP)
			primaryHash = fp.StructuralHash
			if _, err := insertSignatureTx(ctx, q, tc.OrgID, rec.ID, fp, true, compiledFP.Revision(), in.Failure); err != nil {
				return err
			}
		}

		// 5b. Create unified PENDING approval_requests row when entering PROPOSED_QUARANTINE.
		var approvalReqID *uuid.UUID
		if targetState == StateProposedQuarantine {
			expiresAt := now.Add(time.Duration(resolvedPolicy.Effective.ProposalTTLHours) * time.Hour)
			arRow, arErr := createApprovalRequestTx(
				ctx, q, tx,
				tc.OrgID, spec.RepoID, rec.ID, spec.ID,
				ApprovalTypeQuarantineProposal,
				tc.ActorID, tc.ActorType,
				rec.RecoveryCycle,
				map[string]any{
					"source":                  "api_proposal",
					"reason_summary":          reason,
					"primary_structural_hash": primaryHash,
					"resolved_policy":         resolvedPolicy,
				},
				&expiresAt,
			)
			if arErr != nil {
				return arErr
			}
			if arRow.ID != uuid.Nil {
				idCopy := arRow.ID
				approvalReqID = &idCopy
			}
		}

		// 6. Atomic domain_events audit row with full resolved_policy provenance (Invariants #7 & #9).
		eventPayload, err := json.Marshal(map[string]any{
			"quarantine_record_id":    rec.ID,
			"test_spec_id":            spec.ID,
			"repo_id":                 spec.RepoID,
			"approval_request_id":     approvalReqID,
			"from_state":              fromState,
			"to_state":                targetState,
			"enforcement_mode":        enforcementMode,
			"reason_summary":          reason,
			"primary_structural_hash": primaryHash,
			"resolved_policy":         resolvedPolicy,
		})
		if err != nil {
			return err
		}
		evType := eventTypeForTransition(fromState, targetState)
		ev, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   evType,
			AggregateID: rec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     eventPayload,
		})
		if err != nil {
			return err
		}

		if err := recordAnalyticsLifecycleTransitionTx(ctx, q, tc.OrgID, spec.RepoID, targetState, nil, quarantinedAt, nil); err != nil {
			return err
		}

		if err := enqueueIntegrationNotificationsTx(ctx, q, tx, s.jobInserter(), tc.OrgID, integrationNotificationInput{
			EventType:      evType,
			RecordID:       rec.ID,
			IdempotencyKey: fmt.Sprintf("%s:%s", evType, ev.EventID),
		}); err != nil {
			return err
		}

		// Enqueue async CODEOWNERS + git blame resolution when no explicit manual owner was supplied
		// and a configured ownership client + River queue are attached (strictly outside DB tx — Invariant #12).
		if ownerHandle == "" && s.hasJobInserter() && github.OwnershipClientConfigured(s.ownershipClient()) {
			if err := s.enqueueTx(ctx, tx, ResolveOwnershipArgs{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				Force:              false,
			}, nil); err != nil {
				return fmt.Errorf("enqueue ownership resolve job: %w", err)
			}
		}

		detail, err = loadQuarantineDetailTx(ctx, q, tc.OrgID, rec.ID, true)
		return err
	})

	return detail, err
}

// TransitionQuarantine transitions and/or updates a quarantine record strictly through
// the centralized state machine inside a single WithTenantTx (Invariants #8 & #9).
func (s *Service) TransitionQuarantine(ctx context.Context, in TransitionQuarantineInput) (QuarantineDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return QuarantineDetailDTO{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(in.RecordID) {
		return QuarantineDetailDTO{}, ErrRecordScopeMismatch
	}

	if in.EnforcementMode != nil {
		m := strings.TrimSpace(*in.EnforcementMode)
		if m != policy.ModeSoftFail && m != policy.ModeSkip {
			return QuarantineDetailDTO{}, ErrInvalidEnforcementMode
		}
	}

	var detail QuarantineDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// 1. Non-locking metadata lookup to establish canonical lock order:
		// repositories FOR UPDATE (when activating budget) -> test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
		meta, err := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    in.RecordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if !tc.AllowsRepo(meta.RepoID) {
			return ErrRepoScopeMismatch
		}

		if in.TargetState != nil && *in.TargetState == StateQuarantined {
			if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
				OrgID: tc.OrgID,
				ID:    meta.RepoID,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
		}

		spec, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    meta.TestSpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		rec, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.RecordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if rec.TestSpecID != spec.ID {
			return ErrNotFound
		}

		if rec.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}

		fromState := State(rec.Status)
		if in.ExpectedFromState != nil && fromState != *in.ExpectedFromState {
			return fmt.Errorf("%w: expected record in state %s (current=%s)", ErrInvalidTransition, *in.ExpectedFromState, fromState)
		}
		if in.ExpectedRecoveryCycle != nil && rec.RecoveryCycle != *in.ExpectedRecoveryCycle {
			return fmt.Errorf("%w: expected recovery_cycle %d (current=%d)", ErrInvalidTransition, *in.ExpectedRecoveryCycle, rec.RecoveryCycle)
		}
		toState := fromState
		stateChanged := false

		if in.TargetState != nil && *in.TargetState != fromState {
			toState = *in.TargetState
			if err := ValidateTransition(fromState, toState, tc); err != nil {
				return err
			}
			stateChanged = true
		}

		// Security guard: changing enforcement_mode or appending known failure signatures
		// alters CI masking / skip directives and therefore requires human approval authority,
		// even when target_state is omitted or unchanged.
		if in.EnforcementMode != nil && strings.TrimSpace(*in.EnforcementMode) != rec.EnforcementMode {
			if err := ValidateApprovalAuthority(tc, "change enforcement_mode"); err != nil {
				return err
			}
		}
		if in.AppendFailure != nil && hasFailureSignal(*in.AppendFailure) {
			if err := ValidateApprovalAuthority(tc, "append failure signature"); err != nil {
				return err
			}
		}

		resolvedPolicy, repoRow, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		// Validate & canonicalize optional fix_pr_url strictly against this repository's GitHub pull request path.
		nextFixPRURL := rec.FixPrUrl
		if in.FixPRURL != nil {
			trimmedPR := strings.TrimSpace(*in.FixPRURL)
			if trimmedPR != "" {
				canonicalPR, err := normalizeRepoFixPRURL(trimmedPR, repoRow.GithubFullName)
				if err != nil {
					return fmt.Errorf("%w: fix_pr_url %v", ErrValidation, err)
				}
				nextFixPRURL = canonicalPR
			} else {
				nextFixPRURL = ""
			}
		}

		// Slice 2A verification gate: CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE requires a
		// verified BURN_IN rerun_jobs row in the CURRENT recovery_cycle meeting
		// resolved_policy.burn_in_runs with zero failures.
		if stateChanged && fromState == StateCandidateRecovery && toState == StateProposedUnquarantine {
			verified, err := q.HasVerifiedBurnInForRecord(ctx, sqlcdb.HasVerifiedBurnInForRecordParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				PassedIterations:   int32(resolvedPolicy.Effective.BurnInRuns),
				RecoveryCycle:      rec.RecoveryCycle,
			})
			if err != nil {
				return err
			}
			if !verified {
				return fmt.Errorf("%w: requires >= %d passing BURN_IN iterations in recovery cycle %d with 0 failures",
					ErrBurnInNotVerified, resolvedPolicy.Effective.BurnInRuns, rec.RecoveryCycle)
			}
		}

		// Enforce approval_requests TTL on PATCH / Slack approval paths as well so expired
		// proposals cannot bypass proposal_ttl_hours before ProposalExpireSweepWorker runs.
		if stateChanged && fromState == StateProposedQuarantine && toState == StateQuarantined {
			pendingApproval, aErr := q.GetPendingApprovalByRecordAndTypeForUpdate(ctx, sqlcdb.GetPendingApprovalByRecordAndTypeForUpdateParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				RequestType:        ApprovalTypeQuarantineProposal,
			})
			if aErr == nil {
				if pendingApproval.ExpiresAt != nil && !time.Now().UTC().Before(*pendingApproval.ExpiresAt) {
					return ErrApprovalRequestExpired
				}
			} else if !errors.Is(aErr, pgx.ErrNoRows) {
				return aErr
			}
		}

		// Budget check if moving from PROPOSED_QUARANTINE / REGRESSION_ESCALATED into QUARANTINED.
		if stateChanged && toState == StateQuarantined && !IsActiveQuarantineState(fromState) {
			activeCount, err := q.CountActiveQuarantinesByRepo(ctx, sqlcdb.CountActiveQuarantinesByRepoParams{
				OrgID:  tc.OrgID,
				RepoID: spec.RepoID,
			})
			if err != nil {
				return err
			}
			if int(activeCount) >= resolvedPolicy.Effective.MaxQuarantinedSpecs {
				return fmt.Errorf("%w: active=%d limit=%d", ErrBudgetExceeded, activeCount, resolvedPolicy.Effective.MaxQuarantinedSpecs)
			}
		}

		nextMode := rec.EnforcementMode
		if in.EnforcementMode != nil {
			nextMode = strings.TrimSpace(*in.EnforcementMode)
		}
		nextReason := rec.ReasonSummary
		if in.ReasonSummary != nil && strings.TrimSpace(*in.ReasonSummary) != "" {
			nextReason = strings.TrimSpace(*in.ReasonSummary)
		}
		nextOwner := rec.OwnerHandle
		nextOwnerSource := rec.OwnerSource
		if in.OwnerHandle != nil {
			nextOwner = strings.TrimSpace(*in.OwnerHandle)
			if nextOwner != "" {
				nextOwnerSource = ownership.SourceManual
			} else {
				nextOwnerSource = ""
			}
		}

		approvedBy := rec.ApprovedByUser
		quarantinedAt := rec.QuarantinedAt
		slaDueAt := rec.SlaDueAt
		resolvedAt := rec.ResolvedAt
		nextRecoveryCycle := rec.RecoveryCycle
		now := time.Now().UTC()

		if stateChanged {
			if toState == StateQuarantined && quarantinedAt == nil {
				quarantinedAt = &now
				due := now.Add(time.Duration(resolvedPolicy.Effective.SLADays) * 24 * time.Hour)
				slaDueAt = &due
			}
			if toState == StateQuarantined && !approvedBy.Valid {
				approvedBy = pgtype.Text{String: tc.ActorID, Valid: true}
			}
			if toState == StateCandidateRecovery && fromState != StateCandidateRecovery {
				nextRecoveryCycle++
			}
			if IsTerminalRecordState(toState) {
				resolvedAt = &now
			}
		}

		_, err = q.UpdateQuarantineRecordTransition(ctx, sqlcdb.UpdateQuarantineRecordTransitionParams{
			OrgID:           tc.OrgID,
			ID:              rec.ID,
			Status:          string(toState),
			EnforcementMode: nextMode,
			ReasonSummary:   nextReason,
			OwnerHandle:     nextOwner,
			ApprovedByUser:  approvedBy,
			SlaDueAt:        slaDueAt,
			QuarantinedAt:   quarantinedAt,
			ResolvedAt:      resolvedAt,
			RecoveryCycle:   nextRecoveryCycle,
			OwnerSource:     nextOwnerSource,
			FixPrUrl:        nextFixPRURL,
		})
		if err != nil {
			return err
		}

		if stateChanged {
			if _, err := q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
				OrgID:        tc.OrgID,
				ID:           spec.ID,
				CurrentState: string(toState),
			}); err != nil {
				return err
			}
			if IsTerminalRecordState(toState) {
				if err := q.RevokeAgentScopedTokensByRecord(ctx, sqlcdb.RevokeAgentScopedTokensByRecordParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
				}); err != nil {
					return err
				}
			}
			// If abandoning CANDIDATE_RECOVERY (e.g. returning to QUARANTINED or DRIFT_DETECTED),
			// cancel any active BURN_IN job for the abandoned cycle so future cycles aren't blocked.
			if fromState == StateCandidateRecovery && toState != StateProposedUnquarantine {
				if err := q.CancelStaleActiveBurnInJobs(ctx, sqlcdb.CancelStaleActiveBurnInJobsParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RecoveryCycle:      rec.RecoveryCycle,
				}); err != nil {
					return err
				}
			}
			// Keep unified approval_requests consistent when transitions resolve or create proposals via PATCH/Slack.
			decisionSurface := "api"
			if strings.HasPrefix(tc.ActorID, "slack:") {
				decisionSurface = "slack"
			}
			switch {
			case fromState == StateProposedQuarantine && toState == StateQuarantined:
				if err := q.ResolvePendingApprovalByRecordAndType(ctx, sqlcdb.ResolvePendingApprovalByRecordAndTypeParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RequestType:        ApprovalTypeQuarantineProposal,
					Decision:           ApprovalDecisionApproved,
					DecidedByUser:      pgtype.Text{String: tc.ActorID, Valid: true},
					DecisionSurface:    decisionSurface,
					DecisionNotes:      fmt.Sprintf("Approved via %s transition", decisionSurface),
				}); err != nil {
					return err
				}
				if err := recordProposalHumanFeedbackTx(ctx, q, tc.OrgID, spec.RepoID, rec, spec.ID, "approved", decisionSurface, fmt.Sprintf("Approved via %s transition", decisionSurface), tc.ActorID); err != nil {
					return err
				}
			case fromState == StateProposedQuarantine && toState == StateHealthy:
				rejectNote := fmt.Sprintf("Rejected via %s transition", decisionSurface)
				if in.ReasonSummary != nil && strings.TrimSpace(*in.ReasonSummary) != "" {
					rejectNote = strings.TrimSpace(*in.ReasonSummary)
				}
				if err := q.ResolvePendingApprovalByRecordAndType(ctx, sqlcdb.ResolvePendingApprovalByRecordAndTypeParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RequestType:        ApprovalTypeQuarantineProposal,
					Decision:           ApprovalDecisionRejected,
					DecidedByUser:      pgtype.Text{String: tc.ActorID, Valid: true},
					DecisionSurface:    decisionSurface,
					DecisionNotes:      rejectNote,
				}); err != nil {
					return err
				}
				var cooldownUntil *time.Time
				if resolvedPolicy.Effective.ReproposeCooldownHours > 0 {
					cd := now.Add(time.Duration(resolvedPolicy.Effective.ReproposeCooldownHours) * time.Hour)
					cooldownUntil = &cd
				}
				if err := q.SetTestSpecReproposeCooldown(ctx, sqlcdb.SetTestSpecReproposeCooldownParams{
					OrgID:                   tc.OrgID,
					ID:                      spec.ID,
					ReproposeCooldownUntil:  cooldownUntil,
					LastHumanOverrideReason: truncateError(rejectNote, 1000),
					LastHumanOverrideBy:     pgtype.Text{String: tc.ActorID, Valid: true},
				}); err != nil {
					return err
				}
				if err := recordProposalHumanFeedbackTx(ctx, q, tc.OrgID, spec.RepoID, rec, spec.ID, "rejected", decisionSurface, rejectNote, tc.ActorID); err != nil {
					return err
				}
			case fromState == StateProposedUnquarantine && toState == StateHealthy:
				if err := q.ResolvePendingApprovalByRecordAndType(ctx, sqlcdb.ResolvePendingApprovalByRecordAndTypeParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RequestType:        ApprovalTypeUnquarantineProposal,
					Decision:           ApprovalDecisionApproved,
					DecidedByUser:      pgtype.Text{String: tc.ActorID, Valid: true},
					DecisionSurface:    decisionSurface,
					DecisionNotes:      fmt.Sprintf("Approved unquarantine via %s transition", decisionSurface),
				}); err != nil {
					return err
				}
			case fromState == StateProposedUnquarantine && toState == StateQuarantined:
				if err := q.ResolvePendingApprovalByRecordAndType(ctx, sqlcdb.ResolvePendingApprovalByRecordAndTypeParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RequestType:        ApprovalTypeUnquarantineProposal,
					Decision:           ApprovalDecisionRejected,
					DecidedByUser:      pgtype.Text{String: tc.ActorID, Valid: true},
					DecisionSurface:    decisionSurface,
					DecisionNotes:      fmt.Sprintf("Rejected unquarantine via %s transition", decisionSurface),
				}); err != nil {
					return err
				}
			case fromState == StateProposedUnquarantine && toState == StateDriftDetected:
				if err := q.ExpirePendingApprovalsByRecord(ctx, sqlcdb.ExpirePendingApprovalsByRecordParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					DecisionSurface:    "system_ttl",
					DecisionNotes:      "Superseded by drift detection",
				}); err != nil {
					return err
				}
			case fromState == StateCandidateRecovery && toState == StateProposedUnquarantine:
				if _, err := createApprovalRequestTx(
					ctx, q, tx,
					tc.OrgID, spec.RepoID, rec.ID, spec.ID,
					ApprovalTypeUnquarantineProposal,
					tc.ActorID, tc.ActorType,
					nextRecoveryCycle,
					map[string]any{
						"source":          "manual_burn_in_proposal",
						"recovery_cycle":  nextRecoveryCycle,
						"resolved_policy": resolvedPolicy,
					},
					nil,
				); err != nil {
					return err
				}
			}

			// If exiting DIAGNOSING via manual PATCH transition, close any active drift incidents
			// on this record so none are left stranded in an un-actionable OPEN/DIAGNOSING state.
			if fromState == StateDiagnosing && toState != StateDiagnosing {
				var resAction pgtype.Text
				if toState == StateRegressionEscalated {
					resAction = pgtype.Text{String: string(DriftActionEscalateRegression), Valid: true}
				}
				if err := q.ResolveAllActiveDriftIncidentsByRecord(ctx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					ResolutionAction:   resAction,
					ResolutionNotes:    fmt.Sprintf("Resolved via quarantine state transition %s -> %s", fromState, toState),
					FixPrUrl:           "",
					ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
					ExcludeID:          nil,
				}); err != nil {
					return err
				}
			}
		}

		var appendedHash string
		if in.AppendFailure != nil && hasFailureSignal(*in.AppendFailure) {
			compiledFP, _ := fingerprint.CompileStage1Options(resolvedPolicy.Effective.FingerprintOptions())
			fp := fingerprint.ComputeStage1WithCompiled(*in.AppendFailure, compiledFP)
			appendedHash = fp.StructuralHash
			if _, err := insertSignatureTx(ctx, q, tc.OrgID, rec.ID, fp, false, compiledFP.Revision(), in.AppendFailure); err != nil {
				return err
			}
		}

		eventType := "quarantine.updated"
		if stateChanged {
			eventType = eventTypeForTransition(fromState, toState)
		}
		payload, err := json.Marshal(map[string]any{
			"quarantine_record_id":    rec.ID,
			"test_spec_id":            spec.ID,
			"from_state":              fromState,
			"to_state":                toState,
			"enforcement_mode":        nextMode,
			"owner_handle":            nextOwner,
			"fix_pr_url":              nextFixPRURL,
			"appended_signature_hash": appendedHash,
			"resolved_policy":         resolvedPolicy,
		})
		if err != nil {
			return err
		}
		ev, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   eventType,
			AggregateID: rec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		if err != nil {
			return err
		}

		if stateChanged {
			if err := recordAnalyticsLifecycleTransitionTx(ctx, q, tc.OrgID, spec.RepoID, toState, rec.QuarantinedAt, quarantinedAt, resolvedAt); err != nil {
				return err
			}
			if err := enqueueIntegrationNotificationsTx(ctx, q, tx, s.jobInserter(), tc.OrgID, integrationNotificationInput{
				EventType:      eventType,
				RecordID:       rec.ID,
				IdempotencyKey: fmt.Sprintf("%s:%s", eventType, ev.EventID),
			}); err != nil {
				return err
			}
		}

		detail, err = loadQuarantineDetailTx(ctx, q, tc.OrgID, rec.ID, true)
		return err
	})

	return detail, err
}

// GetQuarantineDetail fetches a single quarantine record + signatures + audit events in tenant scope.
func (s *Service) GetQuarantineDetail(ctx context.Context, recordID uuid.UUID) (QuarantineDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return QuarantineDetailDTO{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return QuarantineDetailDTO{}, ErrRecordScopeMismatch
	}

	var detail QuarantineDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		d, err := loadQuarantineDetailTx(ctx, q, tc.OrgID, recordID, true)
		if err != nil {
			return err
		}
		if !tc.AllowsRepo(d.RepoID) {
			return ErrRepoScopeMismatch
		}
		detail = d
		return nil
	})
	return detail, err
}

// ListQuarantines lists quarantine records in the authenticated organization.
func (s *Service) ListQuarantines(ctx context.Context, f ListQuarantinesFilter) ([]QuarantineDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}

	repoFilter := f.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return nil, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	var statusParam pgtype.Text
	if f.Status != nil && strings.TrimSpace(*f.Status) != "" {
		st := State(strings.TrimSpace(*f.Status))
		if !ValidState(st) {
			return nil, ErrInvalidState
		}
		statusParam = pgtype.Text{String: string(st), Valid: true}
	}

	var out []QuarantineDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListQuarantines(ctx, sqlcdb.ListQuarantinesParams{
			OrgID:      tc.OrgID,
			RepoID:     repoFilter,
			Status:     statusParam,
			ActiveOnly: f.ActiveOnly,
		})
		if err != nil {
			return err
		}
		out = make([]QuarantineDetailDTO, 0, len(rows))
		for _, r := range rows {
			if !tc.AllowsQuarantineRecord(r.ID) {
				continue
			}
			sigs, err := listSignaturesDTOTx(ctx, q, tc.OrgID, r.ID)
			if err != nil {
				return err
			}
			out = append(out, toQuarantineDetailDTO(
				r.ID, r.OrgID, r.RepoID, r.TestSpecID, r.TestKey, r.Suite, r.FilePath,
				r.CanonicalName, r.VariantKey, r.Status, r.SpecCurrentState,
				r.EnforcementMode, r.ReasonSummary, r.OwnerHandle, r.OwnerTeam, r.OwnerSource, r.CreatedByActor,
				r.ApprovedByUser, r.MaskedCiHits, r.SlaDueAt, r.SlaNotifiedTier, r.SlaLastNotifiedAt,
				r.QuarantinedAt, r.ResolvedAt, r.LastConfirmedAt, r.ConsecutivePasses, r.FixPrUrl,
				r.AutonomyOrigin, r.RevertedByUser, r.RevertedAt, r.RevertReason,
				r.CreatedAt, r.UpdatedAt, sigs, nil,
			))
		}
		return nil
	})
	return out, err
}

// IngestRun ingests raw test observations, authoritatively computes canonical test_key
// and Stage 1 structural_hash server-side, evaluates policy & quarantine signatures with
// zero synchronous external API calls, persists test_runs + test_run_results + domain_events
// atomically, and returns the single authoritative ci_verdict (Invariants #6, #7, #9, #12).
func (s *Service) IngestRun(ctx context.Context, in IngestRunInput) (IngestRunResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return IngestRunResponse{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsRepo(in.RepoID) {
		return IngestRunResponse{}, ErrRepoScopeMismatch
	}
	if len(in.Observations) == 0 && len(in.RunErrors) == 0 {
		return IngestRunResponse{}, fmt.Errorf("%w: at least one test observation or run error is required", ErrValidation)
	}

	runType := strings.TrimSpace(in.RunType)
	if runType == "" {
		runType = "ci"
	}
	switch runType {
	case "ci", "quarantine_rerun", "burn_in", "diagnose":
	default:
		return IngestRunResponse{}, fmt.Errorf("%w: invalid run_type %q", ErrValidation, runType)
	}

	hasManifestSkips := false
	for i, obs := range in.Observations {
		if strings.TrimSpace(obs.FilePath) == "" || strings.TrimSpace(obs.TestTitle) == "" {
			return IngestRunResponse{}, fmt.Errorf("%w: observation[%d] requires file_path and test_title", ErrValidation, i)
		}
		if !report.ValidOutcome(string(obs.RawOutcome)) {
			return IngestRunResponse{}, fmt.Errorf("%w: observation[%d] has invalid raw_outcome %q", ErrValidation, i, obs.RawOutcome)
		}
		if obs.DurationMs < 0 || obs.DurationMs > math.MaxInt32 {
			return IngestRunResponse{}, fmt.Errorf("%w: observation[%d] duration_ms must be between 0 and %d", ErrValidation, i, math.MaxInt32)
		}
		if obs.RetryCount < 0 || obs.RetryCount > math.MaxInt32 {
			return IngestRunResponse{}, fmt.Errorf("%w: observation[%d] retry_count must be between 0 and %d", ErrValidation, i, math.MaxInt32)
		}
		if obs.RawOutcome == report.OutcomeSkippedByManifest {
			hasManifestSkips = true
		}
	}
	if hasManifestSkips && strings.TrimSpace(in.ManifestVersion) == "" {
		return IngestRunResponse{}, fmt.Errorf("%w: manifest_version is required when reporting skipped_by_manifest observations", ErrValidation)
	}
	if in.RerunJobID != nil && strings.TrimSpace(in.RerunExecutionKey) == "" {
		return IngestRunResponse{}, fmt.Errorf("%w: rerun_execution_key is required when reporting rerun_job_id", ErrValidation)
	}

	var resp IngestRunResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// 1a. Validate optional rerun_job_id belongs to (org_id, repo_id) under RLS (fail closed).
		// Checked before resolving policy so BURN_IN runs can take FOR SHARE locks on
		// organizations -> repositories in strict top-down canonical order (Invariant #25),
		// serializing auto-unquarantine cleanly with concurrent PauseOrgAutonomy / PauseRepoAutonomy.
		var boundRerun *sqlcdb.RerunJob
		if in.RerunJobID != nil {
			rj, err := q.GetRerunJobByID(ctx, sqlcdb.GetRerunJobByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.RerunJobID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if rj.RepoID != in.RepoID {
				return fmt.Errorf("%w: rerun_job_id does not belong to repository %s", ErrValidation, in.RepoID)
			}
			boundRerun = &rj
			if RerunMode(rj.Mode) == RerunModeBurnIn {
				if _, err := q.LockOrganizationForShare(ctx, tc.OrgID); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return ErrNotFound
					}
					return err
				}
			}
		}

		// Acquire FOR SHARE on the repository before upserting test_specs so concurrent CI runs
		// proceed in parallel without blocking one another, while serializing cleanly against
		// rare repository fingerprint-rule migrations (FOR NO KEY UPDATE) and preventing AB-BA
		// spec-order deadlocks (Invariant #25).
		if _, err := q.LockRepositoryForShare(ctx, sqlcdb.LockRepositoryForShareParams{
			OrgID: tc.OrgID,
			ID:    in.RepoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// 1. Resolve repository & effective policy snapshot with provenance.
		// Final resolvedPolicyBytes is marshaled after evaluating observations so any
		// per-spec overrides affecting CI verdicts are persisted on test_runs.resolved_policy (Invariant #7).
		resolvedPolicy, orgRow, repoRow, err := resolveSpecPolicyWithOrgRepoTx(ctx, q, tc.OrgID, in.RepoID, nil)
		if err != nil {
			return err
		}
		compiledFP, _ := fingerprint.CompileStage1Options(resolvedPolicy.Effective.FingerprintOptions())

		// 1b. If any observation claims skipped_by_manifest, load the exact server-issued
		// manifest snapshot for (org_id, repo_id, manifest_version) so clients cannot
		// self-authorize skips (Invariant #6).
		var allowedSkipKeys map[string]bool
		if hasManifestSkips {
			snapRow, err := q.GetManifestSnapshotByVersion(ctx, sqlcdb.GetManifestSnapshotByVersionParams{
				OrgID:           tc.OrgID,
				RepoID:          in.RepoID,
				ManifestVersion: strings.TrimSpace(in.ManifestVersion),
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("%w: unknown manifest_version %q for repository", ErrValidation, in.ManifestVersion)
				}
				return err
			}
			var keys []string
			if err := json.Unmarshal(snapRow.SpecKeys, &keys); err != nil {
				return err
			}
			allowedSkipKeys = make(map[string]bool, len(keys))
			for _, k := range keys {
				allowedSkipKeys[k] = true
			}
		}

		// 2. Pre-evaluate every observation server-side so test_runs is written with the
		// authoritative ci_verdict in the same atomic transaction.
		type evaluatedObs struct {
			obs                 report.TestObservation
			spec                sqlcdb.TestSpec
			effectiveOutcome    string
			structuralHash      pgtype.Text
			fp                  *fingerprint.Stage1Fingerprint
			quarantineRecordID  *uuid.UUID
			originRecoveryCycle int32
			fingerprintMiss     bool
			shadowWouldSkip     bool
			specPolicy          policy.ResolvedPolicySnapshot
		}

		evaluated := make([]evaluatedObs, 0, len(in.Observations))
		summary := IngestRunSummary{
			Total:     len(in.Observations),
			RunErrors: len(in.RunErrors),
		}
		isShadowRun := resolvedPolicy.Effective.ShadowMode && boundRerun == nil && runType == "ci"
		ciVerdict := VerdictPass
		nativeVerdict := VerdictPass
		if len(in.RunErrors) > 0 {
			ciVerdict = VerdictFail
			nativeVerdict = VerdictFail
		}
		if in.NativeExitCode != nil && *in.NativeExitCode != 0 {
			nativeVerdict = VerdictFail
		}
		shadowWouldSkipCount := 0
		shadowMaskedSoftFailCount := 0
		shadowDriftUnevaluatedCount := 0

		var tally rerunTally
		if len(in.RunErrors) > 0 {
			tally.RunErrorCount = int32(len(in.RunErrors))
			tally.RunErrorSummary = in.RunErrors[0].Message
		}
		passedQuarantinedSpecs := make(map[uuid.UUID]uuid.UUID) // quarantine_record_id -> test_spec_id
		failedQuarantinedRecs := make(map[uuid.UUID]bool)       // records with failure/drift/flaky in this run

		defaultBranchRun := isDefaultBranchRun(in.Branch, repoRow.DefaultBranch)
		touchedDefaultSpecs := make(map[uuid.UUID]struct{})

		for _, obs := range in.Observations {
			id := fingerprint.TestIdentity{
				Suite:             obs.Suite,
				FilePath:          obs.FilePath,
				DescribeHierarchy: obs.DescribeHierarchy,
				TestTitle:         obs.TestTitle,
				Variant:           obs.Variant,
			}
			spec, err := upsertSpecTx(ctx, q, tc.OrgID, in.RepoID, id)
			if err != nil {
				return err
			}
			specPolicy := resolveSnapshotFromRows(orgRow, repoRow, &policy.SpecMatchContext{
				FilePath: spec.FilePath,
				Suite:    spec.Suite,
				Variant:  spec.VariantKey,
			})

			// Record default-branch observation timestamp when the spec actually executed on the
			// repository's default branch (excludes native skipped and manifest-skipped observations).
			if obs.RawOutcome != report.OutcomeSkipped && obs.RawOutcome != report.OutcomeSkippedByManifest && defaultBranchRun {
				if _, seen := touchedDefaultSpecs[spec.ID]; !seen {
					if err := q.TouchTestSpecDefaultBranchSeen(ctx, sqlcdb.TouchTestSpecDefaultBranchSeenParams{
						OrgID: tc.OrgID,
						ID:    spec.ID,
					}); err != nil {
						return err
					}
					touchedDefaultSpecs[spec.ID] = struct{}{}
				}
			}

			// Re-introducing a RETIRED spec in a live test run restores it to HEALTHY through
			// the centralized state machine while preserving closed historical quarantine_records.
			if obs.RawOutcome != report.OutcomeSkippedByManifest && State(spec.CurrentState) == StateRetired && CanTransition(StateRetired, StateHealthy) {
				spec, err = q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
					OrgID:        tc.OrgID,
					ID:           spec.ID,
					CurrentState: string(StateHealthy),
				})
				if err != nil {
					return err
				}
				reintroPayload, err := json.Marshal(map[string]any{
					"test_spec_id": spec.ID,
					"repo_id":      in.RepoID,
					"from_state":   StateRetired,
					"to_state":     StateHealthy,
					"trigger":      "spec_reintroduced_in_run",
				})
				if err != nil {
					return err
				}
				if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
					OrgID:       tc.OrgID,
					EventType:   "quarantine.spec.reintroduced",
					AggregateID: spec.ID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     reintroPayload,
				}); err != nil {
					return err
				}
			}

			ev := evaluatedObs{
				obs:        obs,
				spec:       spec,
				specPolicy: specPolicy,
			}

			switch {
			case obs.RawOutcome == report.OutcomePassed || obs.RawOutcome == report.OutcomeFlaky:
				ev.effectiveOutcome = EffectivePassed
				summary.Passed++

				activeRec, matchedSpecState, err := findApplicableQuarantineTx(ctx, q, tc.OrgID, in.RepoID, spec, id)
				if err != nil {
					return err
				}
				// When a concrete browser variant (e.g. chromium) runs on the default branch and
				// matches a wildcard quarantine (variant = "*"), also refresh the wildcard spec's
				// last_seen_on_default_branch_at so it is never falsely auto-retired.
				if defaultBranchRun && activeRec != nil && activeRec.TestSpecID != spec.ID {
					if _, seen := touchedDefaultSpecs[activeRec.TestSpecID]; !seen {
						if err := q.TouchTestSpecDefaultBranchSeen(ctx, sqlcdb.TouchTestSpecDefaultBranchSeenParams{
							OrgID: tc.OrgID,
							ID:    activeRec.TestSpecID,
						}); err != nil {
							return err
						}
						touchedDefaultSpecs[activeRec.TestSpecID] = struct{}{}
					}
				}
				matchesBoundRerun := boundRerun != nil && (spec.ID == boundRerun.TestSpecID || (activeRec != nil && activeRec.ID == boundRerun.QuarantineRecordID))

				if obs.RawOutcome == report.OutcomePassed {
					// Strictly clean pass (zero failed attempts): eligible for burn-in / recovery credit.
					if isShadowRun && activeRec != nil && IsActiveQuarantineState(matchedSpecState) && activeRec.EnforcementMode == policy.ModeSkip {
						ev.shadowWouldSkip = true
						shadowWouldSkipCount++
					}
					if matchesBoundRerun {
						tally.recordCleanPass(obs.Variant)
					} else if !isShadowRun && boundRerun == nil && activeRec != nil && matchedSpecState == StateQuarantined {
						passedQuarantinedSpecs[activeRec.ID] = activeRec.TestSpecID
					}
				} else {
					if isShadowRun && activeRec != nil && IsActiveQuarantineState(matchedSpecState) && activeRec.EnforcementMode == policy.ModeSkip {
						ev.shadowWouldSkip = true
						shadowWouldSkipCount++
					}
					// OutcomeFlaky passed only on retry: keep CI verdict green, but NEVER credit as
					// a clean recovery pass and fail bound burn-in / reset passive consecutive passes.
					if matchesBoundRerun {
						tally.Failed++
						tally.SawKnownFailure = true
						if activeRec != nil && activeRec.ID == boundRerun.QuarantineRecordID {
							tally.BoundResetConsecutive = true
						}
					}
					if activeRec != nil {
						failedQuarantinedRecs[activeRec.ID] = true
						if !isShadowRun && (boundRerun == nil || activeRec.ID != boundRerun.QuarantineRecordID) {
							if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
								OrgID: tc.OrgID,
								ID:    activeRec.ID,
							}); err != nil {
								return err
							}
						}
					}
				}

			case obs.RawOutcome == report.OutcomeSkippedByManifest:
				authorized := allowedSkipKeys[spec.TestKey]
				if !authorized && strings.TrimSpace(id.Variant) != "" && strings.TrimSpace(id.Variant) != "*" {
					wildcardID := id
					wildcardID.Variant = "*"
					authorized = allowedSkipKeys[fingerprint.ComputeTestKey(tc.OrgID, in.RepoID, wildcardID)]
				}
				if !authorized {
					return fmt.Errorf("%w: skipped_by_manifest observation %q (%s) is not listed in issued skip manifest %q",
						ErrValidation, spec.CanonicalName, spec.VariantKey, in.ManifestVersion)
				}
				ev.effectiveOutcome = EffectiveSkippedByManifest
				summary.SkippedByManifest++

			case obs.RawOutcome == report.OutcomeSkipped:
				ev.effectiveOutcome = EffectiveSkipped
				summary.Skipped++

			case obs.RawOutcome.IsFailure():
				nativeVerdict = VerdictFail
				failInput := fingerprint.FailureInput{
					ErrorType:     obs.ErrorType,
					ErrorMessage:  obs.ErrorMessage,
					StackTrace:    obs.StackTrace,
					FailedLocator: obs.FailedLocator,
				}
				fp := fingerprint.ComputeStage1WithCompiled(failInput, compiledFP)
				ev.fp = &fp
				ev.structuralHash = pgtype.Text{String: fp.StructuralHash, Valid: true}

				specState := State(spec.CurrentState)
				activeRec, matchedSpecState, err := findApplicableQuarantineTx(ctx, q, tc.OrgID, in.RepoID, spec, id)
				if err != nil {
					return err
				}
				if defaultBranchRun && activeRec != nil && activeRec.TestSpecID != spec.ID {
					if _, seen := touchedDefaultSpecs[activeRec.TestSpecID]; !seen {
						if err := q.TouchTestSpecDefaultBranchSeen(ctx, sqlcdb.TouchTestSpecDefaultBranchSeenParams{
							OrgID: tc.OrgID,
							ID:    activeRec.TestSpecID,
						}); err != nil {
							return err
						}
						touchedDefaultSpecs[activeRec.TestSpecID] = struct{}{}
					}
				}
				if matchedSpecState != "" {
					specState = matchedSpecState
				}

				switch {
				case specState == StateRegressionEscalated:
					ev.effectiveOutcome = EffectiveRegressionEscalatedFailure
					summary.RegressionEscalatedFailures++
					ciVerdict = VerdictFail
					if activeRec != nil {
						failedQuarantinedRecs[activeRec.ID] = true
					}
					if boundRerun != nil && (spec.ID == boundRerun.TestSpecID || (activeRec != nil && activeRec.ID == boundRerun.QuarantineRecordID)) {
						tally.Failed++
					}

				case activeRec != nil && IsActiveQuarantineState(specState):
					recID := activeRec.ID
					ev.quarantineRecordID = &recID
					ev.originRecoveryCycle = activeRec.RecoveryCycle
					failedQuarantinedRecs[activeRec.ID] = true
					matched, err := hasMatchingFailureSignatureTx(ctx, q, tc.OrgID, activeRec.ID, failInput, fp.StructuralHash, compiledFP)
					if err != nil {
						return err
					}
					if matched {
						ev.effectiveOutcome = EffectiveQuarantinedKnown
						summary.QuarantinedKnown++
						if isShadowRun {
							if activeRec.EnforcementMode == policy.ModeSkip {
								ev.shadowWouldSkip = true
								shadowWouldSkipCount++
							} else {
								shadowMaskedSoftFailCount++
							}
						} else if boundRerun != nil && (spec.ID == boundRerun.TestSpecID || activeRec.ID == boundRerun.QuarantineRecordID) {
							tally.Failed++
							tally.SawKnownFailure = true
							if activeRec.ID == boundRerun.QuarantineRecordID {
								tally.BoundMaskedHits++
							} else if err := q.IncrementQuarantineMaskedCIHits(ctx, sqlcdb.IncrementQuarantineMaskedCIHitsParams{
								OrgID: tc.OrgID,
								ID:    activeRec.ID,
							}); err != nil {
								return err
							}
						} else if err := q.IncrementQuarantineMaskedCIHits(ctx, sqlcdb.IncrementQuarantineMaskedCIHitsParams{
							OrgID: tc.OrgID,
							ID:    activeRec.ID,
						}); err != nil {
							return err
						}
					} else {
						ev.effectiveOutcome = EffectiveQuarantinedDrift
						ev.fingerprintMiss = true
						summary.QuarantinedDrift++
						if isShadowRun {
							if activeRec.EnforcementMode == policy.ModeSkip {
								// In active enforcement mode this skip-mode spec would be excluded
								// by the manifest (SKIPPED_BY_MANIFEST) and would never block CI.
								ev.shadowWouldSkip = true
								shadowWouldSkipCount++
							} else {
								shadowDriftUnevaluatedCount++
								if specPolicy.Effective.DriftBlocksCI {
									ciVerdict = VerdictFail
								}
							}
						} else {
							if specPolicy.Effective.DriftBlocksCI {
								ciVerdict = VerdictFail
							}
							if boundRerun != nil && (spec.ID == boundRerun.TestSpecID || activeRec.ID == boundRerun.QuarantineRecordID) {
								tally.Failed++
								tally.SawDriftFailure = true
								if activeRec.ID == boundRerun.QuarantineRecordID {
									tally.BoundResetConsecutive = true
								} else if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
									OrgID: tc.OrgID,
									ID:    activeRec.ID,
								}); err != nil {
									return err
								}
							} else if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
								OrgID: tc.OrgID,
								ID:    activeRec.ID,
							}); err != nil {
								return err
							}
						}
					}

				default:
					ev.effectiveOutcome = EffectiveUnquarantinedFailure
					summary.UnquarantinedFailures++
					ciVerdict = VerdictFail
					if boundRerun != nil && spec.ID == boundRerun.TestSpecID {
						tally.Failed++
						tally.SawDriftFailure = true
					}
				}
			}

			evaluated = append(evaluated, ev)
		}

		// Retain any per-spec policy snapshots that fired during evaluation so test_runs.resolved_policy
		// and the response always explain spec-overridden CI verdicts (Invariant #7).
		var specPoliciesApplied map[string]policy.ResolvedPolicySnapshot
		for _, ev := range evaluated {
			if ev.specPolicy.HasSpecOverride() {
				if specPoliciesApplied == nil {
					specPoliciesApplied = make(map[string]policy.ResolvedPolicySnapshot)
				}
				specPoliciesApplied[ev.spec.ID.String()] = ev.specPolicy
			}
		}
		if len(specPoliciesApplied) > 0 {
			resolvedPolicy.SpecOverridesApplied = specPoliciesApplied
		}
		resolvedPolicyBytes, err := json.Marshal(resolvedPolicy)
		if err != nil {
			return err
		}

		// 3. Persist test_runs with authoritative ci_verdict + resolved_policy snapshot.
		var ghRunID pgtype.Text
		if strings.TrimSpace(in.GithubRunID) != "" {
			ghRunID = pgtype.Text{String: strings.TrimSpace(in.GithubRunID), Valid: true}
		}
		var prNum pgtype.Int4
		if in.PRNumber != nil {
			prNum = pgtype.Int4{Int32: *in.PRNumber, Valid: true}
		}
		var manifestVer pgtype.Text
		var manifestVerPtr *string
		if mv := strings.TrimSpace(in.ManifestVersion); mv != "" {
			manifestVer = pgtype.Text{String: mv, Valid: true}
			manifestVerPtr = &mv
		}

		var rerunExecKey pgtype.Text
		if rk := strings.TrimSpace(in.RerunExecutionKey); rk != "" {
			rerunExecKey = pgtype.Text{String: rk, Valid: true}
		}

		// In Shadow Mode, mirror the native test-runner exit code in authoritative ci_verdict
		// while preserving the counterfactual platform verdict in shadow_verdict.
		var shadowVerdictParam pgtype.Text
		var shadowVerdictPtr *string
		if isShadowRun {
			sv := ciVerdict
			shadowVerdictParam = pgtype.Text{String: sv, Valid: true}
			shadowVerdictPtr = &sv
			ciVerdict = nativeVerdict
		}

		run, err := q.CreateTestRun(ctx, sqlcdb.CreateTestRunParams{
			OrgID:             tc.OrgID,
			RepoID:            in.RepoID,
			RunType:           runType,
			GithubRunID:       ghRunID,
			Branch:            strings.TrimSpace(in.Branch),
			CommitSha:         strings.TrimSpace(in.CommitSHA),
			PrNumber:          prNum,
			ManifestVersion:   manifestVer,
			CiVerdict:         ciVerdict,
			ResolvedPolicy:    resolvedPolicyBytes,
			RerunJobID:        in.RerunJobID,
			RerunExecutionKey: rerunExecKey,
			ShadowMode:        isShadowRun,
			ShadowVerdict:     shadowVerdictParam,
		})
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && in.RerunJobID != nil {
				return ErrDuplicateRerunExecution
			}
			return err
		}

		// 4. Persist test_run_results and emit spec.failure.ingested events atomically.
		resultItems := make([]IngestResultItem, 0, len(evaluated))
		claimedArtifactIDs := make(map[uuid.UUID]struct{})
		for _, ev := range evaluated {
			var attachIDs []uuid.UUID
			normalizedArtifacts := make([]report.AttachmentRef, 0, len(ev.obs.Artifacts))
			for _, att := range ev.obs.Artifacts {
				rawID := strings.TrimSpace(att.ArtifactID)
				if rawID == "" {
					// Legacy Tier 0 local attachment reference (no presigned artifact ID).
					normalizedArtifacts = append(normalizedArtifacts, report.AttachmentRef{
						Name:        strings.TrimSpace(att.Name),
						Filename:    strings.TrimSpace(att.Filename),
						ContentType: strings.TrimSpace(att.ContentType),
						Path:        strings.TrimSpace(att.Path),
						SizeBytes:   att.SizeBytes,
					})
					continue
				}
				artID, parseErr := uuid.Parse(rawID)
				if parseErr != nil || artID == uuid.Nil {
					return fmt.Errorf("%w: invalid artifact_id %q", ErrValidation, rawID)
				}
				if _, dup := claimedArtifactIDs[artID]; dup {
					return fmt.Errorf("%w: duplicate artifact_id %s in run", ErrValidation, artID)
				}
				artRow, artErr := q.GetArtifactByID(ctx, sqlcdb.GetArtifactByIDParams{
					OrgID: tc.OrgID,
					ID:    artID,
				})
				if artErr != nil {
					if errors.Is(artErr, pgx.ErrNoRows) {
						return fmt.Errorf("%w: artifact %s not found in organization", ErrValidation, artID)
					}
					return artErr
				}
				if artRow.RepoID != in.RepoID {
					return fmt.Errorf("%w: artifact %s does not belong to repo %s", ErrValidation, artID, in.RepoID)
				}
				if artRow.Status != "PENDING" || artRow.TestRunResultID != nil {
					return fmt.Errorf("%w: artifact %s is already attached", ErrValidation, artID)
				}
				if artRow.TestRunID != nil && *artRow.TestRunID != run.ID {
					return fmt.Errorf("%w: artifact %s belongs to a different test run", ErrValidation, artID)
				}

				claimedArtifactIDs[artID] = struct{}{}
				attachIDs = append(attachIDs, artID)
				// Store strictly server-verified artifact metadata on test_run_results.
				normalizedArtifacts = append(normalizedArtifacts, report.AttachmentRef{
					ArtifactID:  artRow.ID.String(),
					Name:        artRow.Name,
					Filename:    artRow.Filename,
					ContentType: artRow.ContentType,
					SizeBytes:   artRow.SizeBytes,
				})
			}

			artBytes := []byte("[]")
			if len(normalizedArtifacts) > 0 {
				if b, mErr := json.Marshal(normalizedArtifacts); mErr == nil {
					artBytes = b
				}
			}
			diagBytes := []byte("{}")
			if len(ev.obs.DiagnosticContext) > 0 {
				if b, mErr := json.Marshal(ev.obs.DiagnosticContext); mErr == nil {
					diagBytes = b
				}
			}

			errType := ev.obs.ErrorType
			failedLocator := ev.obs.FailedLocator
			if ev.fp != nil {
				if errType == "" {
					errType = ev.fp.ErrorType
				}
				if failedLocator == "" {
					failedLocator = ev.fp.FailedLocator
				}
			}

			resRow, err := q.CreateTestRunResult(ctx, sqlcdb.CreateTestRunResultParams{
				OrgID:             tc.OrgID,
				TestRunID:         run.ID,
				TestSpecID:        ev.spec.ID,
				RawOutcome:        string(ev.obs.RawOutcome),
				EffectiveOutcome:  ev.effectiveOutcome,
				StructuralHash:    ev.structuralHash,
				ErrorType:         errType,
				ErrorMessage:      ev.obs.ErrorMessage,
				StackTrace:        ev.obs.StackTrace,
				FailedLocator:     failedLocator,
				ArtifactUrls:      artBytes,
				DiagnosticContext: diagBytes,
				DurationMs:        int32(ev.obs.DurationMs),
				RetryCount:        int32(ev.obs.RetryCount),
				ShadowWouldSkip:   ev.shadowWouldSkip,
			})
			if err != nil {
				return err
			}

			for _, artID := range attachIDs {
				runIDCopy := run.ID
				resIDCopy := resRow.ID
				if _, attachErr := q.AttachArtifactToResult(ctx, sqlcdb.AttachArtifactToResultParams{
					OrgID:           tc.OrgID,
					ID:              artID,
					RepoID:          in.RepoID,
					TestRunID:       &runIDCopy,
					TestRunResultID: &resIDCopy,
				}); attachErr != nil {
					if errors.Is(attachErr, pgx.ErrNoRows) {
						return fmt.Errorf("%w: artifact %s could not be attached (already attached or invalid)", ErrValidation, artID)
					}
					return attachErr
				}
			}

			if ev.obs.RawOutcome.IsFailure() {
				failPayload, err := json.Marshal(map[string]any{
					"test_run_id":          run.ID,
					"test_run_result_id":   resRow.ID,
					"test_spec_id":         ev.spec.ID,
					"quarantine_record_id": ev.quarantineRecordID,
					"effective_outcome":    ev.effectiveOutcome,
					"structural_hash":      ev.structuralHash.String,
					"fingerprint_miss":     ev.fingerprintMiss,
					"resolved_policy":      ev.specPolicy,
				})
				if err != nil {
					return err
				}
				if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
					OrgID:       tc.OrgID,
					EventType:   "spec.failure.ingested",
					AggregateID: ev.spec.ID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     failPayload,
				}); err != nil {
					return err
				}

				// Stage 2 async drift triage (Invariants #9, #12, #23, #24):
				// On Stage 1 fingerprint miss for an actively quarantined spec, atomically enqueue
				// DriftClassifyArgs with OriginRecoveryCycle inside this same WithTenantTx
				// (failing closed with ErrJobQueueUnavailable if the queue is unconfigured).
				// In Shadow Mode, never invoke external LLMs or mutate live drift state.
				if !isShadowRun && ev.fingerprintMiss && ev.quarantineRecordID != nil {
					originCycle := ev.originRecoveryCycle
					if err := s.enqueueTx(ctx, tx, DriftClassifyArgs{
						OrgID:               tc.OrgID,
						QuarantineRecordID:  *ev.quarantineRecordID,
						TestRunResultID:     resRow.ID,
						OriginRecoveryCycle: &originCycle,
					}, nil); err != nil {
						return fmt.Errorf("enqueue drift classify job: %w", err)
					}
				}

				// Built-in Agent Proposal & Evidence-Based Autonomy trigger (Invariants #9, #12, #17):
				// On organic PR CI unquarantined failures for a HEALTHY spec outside human cooldown,
				// check via the org_id-leading partial index whether distinct failing PRs with the
				// same Stage 1 structural_hash reached the effective PR threshold and atomically
				// enqueue ProposalEvaluateArgs (zero sync GitHub/LLM calls in ingestion).
				autoEnabled := ev.specPolicy.Effective.AutoProposeEnabled ||
					ev.specPolicy.Effective.AutoQuarantineMode == policy.AutoQuarantineModeSoftFail
				inCooldown := ev.spec.ReproposeCooldownUntil != nil && time.Now().UTC().Before(*ev.spec.ReproposeCooldownUntil)
				if boundRerun == nil &&
					runType == "ci" &&
					in.PRNumber != nil && *in.PRNumber > 0 &&
					ev.effectiveOutcome == EffectiveUnquarantinedFailure &&
					State(ev.spec.CurrentState) == StateHealthy &&
					autoEnabled &&
					!inCooldown &&
					ev.structuralHash.Valid && strings.TrimSpace(ev.structuralHash.String) != "" &&
					s.hasJobInserter() &&
					github.PullRequestClientConfigured(s.getPullRequestClient()) {
					wantAutoSoftFail := ev.specPolicy.Effective.AutoQuarantineMode == policy.AutoQuarantineModeSoftFail &&
						!ev.spec.HumanLocked &&
						!ev.specPolicy.Effective.AutonomyPaused &&
						!ev.specPolicy.Effective.RequireHumanApproval &&
						ev.specPolicy.Effective.AllowAutoQuarantine
					minPRs := ev.specPolicy.Effective.AutoProposeMinDistinctPRs
					winHours := ev.specPolicy.Effective.AutoProposeWindowHours
					if wantAutoSoftFail {
						minPRs = ev.specPolicy.Effective.AutoQuarantineMinDistinctPRs
						winHours = ev.specPolicy.Effective.AutoQuarantineWindowHours
					}
					windowStart := time.Now().UTC().Add(-time.Duration(winHours) * time.Hour)
					distinctPRs, cErr := q.CountDistinctFailingPRsForSpecHash(ctx, sqlcdb.CountDistinctFailingPRsForSpecHashParams{
						OrgID:          tc.OrgID,
						TestSpecID:     ev.spec.ID,
						StructuralHash: ev.structuralHash,
						CreatedAt:      windowStart,
					})
					if cErr != nil {
						return cErr
					}
					if int(distinctPRs) >= minPRs {
						if err := s.enqueueTx(ctx, tx, ProposalEvaluateArgs{
							OrgID:           tc.OrgID,
							TestSpecID:      ev.spec.ID,
							TestRunResultID: resRow.ID,
						}, nil); err != nil {
							return fmt.Errorf("enqueue proposal evaluate job: %w", err)
						}
					}
				}
			}

			var hashPtr *string
			if ev.structuralHash.Valid {
				h := ev.structuralHash.String
				hashPtr = &h
			}
			var specPolicyPtr *policy.ResolvedPolicySnapshot
			if ev.specPolicy.HasSpecOverride() {
				copied := ev.specPolicy
				specPolicyPtr = &copied
			}
			resultItems = append(resultItems, IngestResultItem{
				TestSpecID:       ev.spec.ID,
				TestKey:          ev.spec.TestKey,
				FilePath:         ev.spec.FilePath,
				CanonicalName:    ev.spec.CanonicalName,
				VariantKey:       ev.spec.VariantKey,
				RawOutcome:       string(ev.obs.RawOutcome),
				EffectiveOutcome: ev.effectiveOutcome,
				StructuralHash:   hashPtr,
				SpecState:        State(ev.spec.CurrentState),
				SpecPolicy:       specPolicyPtr,
			})
		}

		// 4b. Apply deliberate re-run tallying or passive consecutive-pass recovery detection
		// atomically inside the same WithTenantTx (zero synchronous external HTTP calls — Invariant #12).
		updatedSpecStates := make(map[uuid.UUID]State)
		if boundRerun != nil && (tally.PassedTotal > 0 || tally.Failed > 0 || tally.RunErrorCount > 0 || tally.BoundMaskedHits > 0 || tally.BoundResetConsecutive) {
			rerunPolicy := resolvedPolicy
			if boundSpec, sErr := q.GetTestSpecDetailByID(ctx, sqlcdb.GetTestSpecDetailByIDParams{
				OrgID: tc.OrgID,
				ID:    boundRerun.TestSpecID,
			}); sErr == nil {
				rerunPolicy = resolveSnapshotFromRows(orgRow, repoRow, &policy.SpecMatchContext{
					FilePath: boundSpec.FilePath,
					Suite:    boundSpec.Suite,
					Variant:  boundSpec.VariantKey,
				})
			}
			nextState, err := s.applyRerunIngestionTx(ctx, q, tx, tc, boundRerun.ID, repoRow, rerunPolicy, in.GithubRunID, tally)
			if err != nil {
				return err
			}
			if nextState != "" {
				updatedSpecStates[boundRerun.TestSpecID] = nextState
			}
		} else if boundRerun == nil && len(passedQuarantinedSpecs) > 0 {
			for recID, specID := range passedQuarantinedSpecs {
				if failedQuarantinedRecs[recID] {
					// Record also had a known failure, drift failure, or flaky outcome in this same run.
					continue
				}
				specLocked, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
					OrgID: tc.OrgID,
					ID:    specID,
				})
				if err != nil {
					return err
				}
				recLocked, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
					OrgID: tc.OrgID,
					ID:    recID,
				})
				if err != nil {
					return err
				}
				if recLocked.ResolvedAt != nil || State(recLocked.Status) != StateQuarantined {
					continue
				}
				passes, err := q.IncrementQuarantineConsecutivePasses(ctx, sqlcdb.IncrementQuarantineConsecutivePassesParams{
					OrgID: tc.OrgID,
					ID:    recLocked.ID,
				})
				if err != nil {
					return err
				}
				specPolicy := resolveSnapshotFromRows(orgRow, repoRow, &policy.SpecMatchContext{
					FilePath: specLocked.FilePath,
					Suite:    specLocked.Suite,
					Variant:  specLocked.VariantKey,
				})
				// Only trigger automatic Burn-In when the background River queue is attached so
				// ordinary CI ingestion never fails when running without River configured.
				if int(passes) >= specPolicy.Effective.RecoveryPassThreshold && s.hasJobInserter() {
					specAfter, err := s.triggerRecoveryBurnInTx(ctx, q, tx, tc, recLocked, specLocked, repoRow, specPolicy, "consecutive_passes")
					if err != nil {
						return err
					}
					updatedSpecStates[specAfter.ID] = State(specAfter.CurrentState)
				}
			}
		}
		for i := range resultItems {
			if st, ok := updatedSpecStates[resultItems[i].TestSpecID]; ok {
				resultItems[i].SpecState = st
			}
		}

		// 5. Emit run.ingested audit event with policy provenance summary.
		runEventPayload, err := json.Marshal(map[string]any{
			"test_run_id":             run.ID,
			"repo_id":                 in.RepoID,
			"rerun_job_id":            in.RerunJobID,
			"ci_verdict":              ciVerdict,
			"shadow_mode":             isShadowRun,
			"shadow_verdict":          shadowVerdictPtr,
			"manifest_version":        manifestVerPtr,
			"summary":                 summary,
			"run_errors":              in.RunErrors,
			"policy_non_default_keys": resolvedPolicy.NonDefaultKeys,
			"policy_config_revision":  resolvedPolicy.ConfigRevision,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "run.ingested",
			AggregateID: run.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     runEventPayload,
		}); err != nil {
			return err
		}

		// 6. Atomically update daily CI or Shadow ROI analytics rollup (strictly leaf-ordered inside WithTenantTx).
		if isShadowRun {
			wouldUnblock := int32(0)
			if nativeVerdict == VerdictFail &&
				shadowVerdictPtr != nil &&
				*shadowVerdictPtr == VerdictPass &&
				(shadowMaskedSoftFailCount+shadowWouldSkipCount+shadowDriftUnevaluatedCount) > 0 {
				wouldUnblock = 1
			}
			if err := q.UpsertAnalyticsDailyShadowMetrics(ctx, sqlcdb.UpsertAnalyticsDailyShadowMetricsParams{
				OrgID:                       tc.OrgID,
				RepoID:                      in.RepoID,
				BucketDate:                  pgtype.Date{Time: utcDayFloor(run.CreatedAt), Valid: true},
				ShadowRunsTotal:             1,
				ShadowRunsWouldUnblock:      wouldUnblock,
				ShadowMaskedKnownFailures:   int32(shadowMaskedSoftFailCount),
				ShadowSkippedWouldCount:     int32(shadowWouldSkipCount),
				ShadowDriftUnevaluatedCount: int32(shadowDriftUnevaluatedCount),
			}); err != nil {
				return err
			}
		} else {
			if err := recordAnalyticsDailyRunTx(ctx, q, tc.OrgID, in.RepoID, runType, boundRerun != nil, ciVerdict, summary, run.CreatedAt); err != nil {
				return err
			}
		}

		pendingApprovalsCount, err := q.CountPendingApprovalsByRepo(ctx, sqlcdb.CountPendingApprovalsByRepoParams{
			OrgID:  tc.OrgID,
			RepoID: in.RepoID,
		})
		if err != nil {
			return err
		}

		// 7. Optionally enqueue async GitHub App Check Run publish inside the same WithTenantTx
		// (zero synchronous GitHub HTTP calls in ingestion — Invariants #9, #12).
		if err := s.maybeEnqueueGitHubCheckRunTx(ctx, q, tx, tc.OrgID, repoRow, run); err != nil {
			return fmt.Errorf("enqueue github check run publish: %w", err)
		}

		resp = IngestRunResponse{
			RunID:                 run.ID,
			RepoID:                in.RepoID,
			RepoGithubFullName:    repoRow.GithubFullName,
			CIVerdict:             ciVerdict,
			ShadowMode:            isShadowRun,
			ShadowVerdict:         shadowVerdictPtr,
			PendingApprovalsCount: int(pendingApprovalsCount),
			ManifestVersion:       manifestVerPtr,
			RerunJobID:            in.RerunJobID,
			PolicyOverridesActive: PolicyOverridesSummary{
				NonDefaultKeys: resolvedPolicy.NonDefaultKeys,
				ConfigRevision: resolvedPolicy.ConfigRevision,
			},
			ResolvedPolicy: resolvedPolicy,
			Summary:        summary,
			Results:        resultItems,
			RunErrors:      in.RunErrors,
		}
		return nil
	})

	return resp, err
}

func resolveRepoPolicyTx(ctx context.Context, q *sqlcdb.Queries, orgID, repoID uuid.UUID) (policy.ResolvedPolicySnapshot, error) {
	snap, _, err := resolveRepoPolicyWithRepoTx(ctx, q, orgID, repoID)
	return snap, err
}

func resolveRepoPolicyWithRepoTx(ctx context.Context, q *sqlcdb.Queries, orgID, repoID uuid.UUID) (policy.ResolvedPolicySnapshot, sqlcdb.Repository, error) {
	return resolveSpecPolicyWithRepoTx(ctx, q, orgID, repoID, nil)
}

func isDefaultBranchRun(branch, defaultBranch string) bool {
	b := strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if b == "" {
		return false
	}
	def := strings.TrimPrefix(strings.TrimSpace(defaultBranch), "refs/heads/")
	if def == "" {
		def = "main"
	}
	return b == def
}

func upsertSpecTx(ctx context.Context, q *sqlcdb.Queries, orgID, repoID uuid.UUID, id fingerprint.TestIdentity) (sqlcdb.TestSpec, error) {
	suite := strings.TrimSpace(id.Suite)
	if suite == "" {
		suite = "default"
	}
	normFile := fingerprint.NormalizeFilePath(id.FilePath)
	describeParts := make([]string, 0, len(id.DescribeHierarchy))
	for _, d := range id.DescribeHierarchy {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			describeParts = append(describeParts, trimmed)
		}
	}
	testTitle := strings.TrimSpace(id.TestTitle)
	canonicalName := fingerprint.CanonicalName(describeParts, testTitle)
	variant := strings.TrimSpace(id.Variant)
	testKey := fingerprint.ComputeTestKey(orgID, repoID, id)

	return q.UpsertTestSpec(ctx, sqlcdb.UpsertTestSpecParams{
		OrgID:             orgID,
		RepoID:            repoID,
		TestKey:           testKey,
		Suite:             suite,
		FilePath:          normFile,
		DescribeHierarchy: describeParts,
		TestTitle:         testTitle,
		CanonicalName:     canonicalName,
		VariantKey:        variant,
		OwnerTeam:         "",
	})
}

func findApplicableQuarantineTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	spec sqlcdb.TestSpec,
	id fingerprint.TestIdentity,
) (*sqlcdb.QuarantineRecord, State, error) {
	rec, err := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
		OrgID:      orgID,
		TestSpecID: spec.ID,
	})
	if err == nil {
		return &rec, State(spec.CurrentState), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, "", err
	}

	// Playwright project wildcard fallback: a quarantine with variant = "*" applies across all browser projects.
	if strings.TrimSpace(id.Variant) != "" && strings.TrimSpace(id.Variant) != "*" {
		wildcardID := id
		wildcardID.Variant = "*"
		wildcardKey := fingerprint.ComputeTestKey(orgID, repoID, wildcardID)
		wSpec, err := q.GetTestSpecByKey(ctx, sqlcdb.GetTestSpecByKeyParams{
			OrgID:   orgID,
			TestKey: wildcardKey,
		})
		if err == nil {
			wRec, rErr := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
				OrgID:      orgID,
				TestSpecID: wSpec.ID,
			})
			if rErr == nil {
				return &wRec, State(wRec.Status), nil
			}
			if !errors.Is(rErr, pgx.ErrNoRows) {
				return nil, "", rErr
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, "", err
		}
	}

	return nil, State(spec.CurrentState), nil
}

type storedSignatureRawEvidence struct {
	ErrorType     string `json:"error_type,omitempty"`
	ErrorMessage  string `json:"error_message,omitempty"`
	StackTrace    string `json:"stack_trace,omitempty"`
	FailedLocator string `json:"failed_locator,omitempty"`
}

func encodeRawEvidenceJSON(raw *fingerprint.FailureInput) []byte {
	if raw == nil || !hasFailureSignal(*raw) {
		return nil
	}
	ev := storedSignatureRawEvidence{
		ErrorType:     truncateError(strings.ReplaceAll(raw.ErrorType, "\x00", ""), 256),
		ErrorMessage:  truncateError(strings.ReplaceAll(raw.ErrorMessage, "\x00", ""), 4096),
		StackTrace:    truncateError(strings.ReplaceAll(raw.StackTrace, "\x00", ""), 8192),
		FailedLocator: truncateError(strings.ReplaceAll(raw.FailedLocator, "\x00", ""), 512),
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil
	}
	return b
}

func decodeRawEvidenceJSON(raw []byte) (fingerprint.FailureInput, bool) {
	if len(raw) == 0 {
		return fingerprint.FailureInput{}, false
	}
	var ev storedSignatureRawEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fingerprint.FailureInput{}, false
	}
	in := fingerprint.FailureInput{
		ErrorType:     ev.ErrorType,
		ErrorMessage:  ev.ErrorMessage,
		StackTrace:    ev.StackTrace,
		FailedLocator: ev.FailedLocator,
	}
	if !hasFailureSignal(in) {
		return fingerprint.FailureInput{}, false
	}
	return in, true
}

func insertSignatureTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, recordID uuid.UUID,
	fp fingerprint.Stage1Fingerprint,
	isPrimary bool,
	rulesRevision string,
	rawInput *fingerprint.FailureInput,
) (sqlcdb.UpsertFailureSignatureRow, error) {
	anchorBytes, err := json.Marshal(nonNilStringSlice(fp.StackAnchor))
	if err != nil {
		return sqlcdb.UpsertFailureSignatureRow{}, err
	}
	return q.UpsertFailureSignature(ctx, sqlcdb.UpsertFailureSignatureParams{
		OrgID:              orgID,
		QuarantineRecordID: recordID,
		StructuralHash:     fp.StructuralHash,
		ErrorType:          fp.ErrorType,
		NormalizedMessage:  fp.NormalizedMessage,
		StackAnchor:        anchorBytes,
		FailedLocator:      fp.FailedLocator,
		IsPrimary:          isPrimary,
		RulesRevision:      strings.TrimSpace(rulesRevision),
		RawEvidence:        encodeRawEvidenceJSON(rawInput),
	})
}

// hasMatchingFailureSignatureTx checks active-revision validity strictly (`activeRev = ANY(valid_revisions)`)
// so obsolete custom-rule signatures can never mask distinct failures after rule removal, while
// preserving fallback matching for:
//   - default-rule baseline signatures (`” = ANY(valid_revisions)`) when custom rules are enabled, and
//   - pre-Slice-9A Go signatures (ComputeStage1LegacyGoCompat) stored under `” = ANY(valid_revisions)`.
func hasMatchingFailureSignatureTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, recordID uuid.UUID,
	rawInput fingerprint.FailureInput,
	activeHash string,
	compiledFP fingerprint.CompiledStage1Options,
) (bool, error) {
	activeRev := compiledFP.Revision()
	matched, err := q.HasMatchingFailureSignatureForRevision(ctx, sqlcdb.HasMatchingFailureSignatureForRevisionParams{
		OrgID:              orgID,
		QuarantineRecordID: recordID,
		StructuralHash:     activeHash,
		Column4:            activeRev,
	})
	if err != nil || matched {
		return matched, err
	}
	if !compiledFP.IsEmpty() {
		legacyFP := fingerprint.ComputeStage1(rawInput)
		if legacyFP.StructuralHash != activeHash {
			matched, err = q.HasMatchingLegacyFailureSignature(ctx, sqlcdb.HasMatchingLegacyFailureSignatureParams{
				OrgID:              orgID,
				QuarantineRecordID: recordID,
				StructuralHash:     legacyFP.StructuralHash,
			})
			if err != nil || matched {
				return matched, err
			}
		}
	}
	if legacyGoFP, ok := fingerprint.ComputeStage1LegacyGoCompat(rawInput); ok && legacyGoFP.StructuralHash != activeHash {
		return q.HasMatchingLegacyFailureSignature(ctx, sqlcdb.HasMatchingLegacyFailureSignatureParams{
			OrgID:              orgID,
			QuarantineRecordID: recordID,
			StructuralHash:     legacyGoFP.StructuralHash,
		})
	}
	return false, nil
}

func loadQuarantineDetailTx(ctx context.Context, q *sqlcdb.Queries, orgID, recordID uuid.UUID, includeEvents bool) (QuarantineDetailDTO, error) {
	row, err := q.GetQuarantineDetailByID(ctx, sqlcdb.GetQuarantineDetailByIDParams{
		OrgID: orgID,
		ID:    recordID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return QuarantineDetailDTO{}, ErrNotFound
		}
		return QuarantineDetailDTO{}, err
	}

	sigs, err := listSignaturesDTOTx(ctx, q, orgID, recordID)
	if err != nil {
		return QuarantineDetailDTO{}, err
	}

	var events []DomainEventDTO
	if includeEvents {
		evRows, err := q.ListDomainEventsByAggregate(ctx, sqlcdb.ListDomainEventsByAggregateParams{
			OrgID:       orgID,
			AggregateID: recordID,
			Limit:       50,
		})
		if err != nil {
			return QuarantineDetailDTO{}, err
		}
		events = make([]DomainEventDTO, 0, len(evRows))
		for _, e := range evRows {
			payload := json.RawMessage(`{}`)
			if len(e.Payload) > 0 {
				payload = json.RawMessage(e.Payload)
			}
			events = append(events, DomainEventDTO{
				Seq:         e.Seq,
				EventID:     e.EventID,
				EventType:   e.EventType,
				AggregateID: e.AggregateID,
				ActorID:     e.ActorID,
				ActorType:   e.ActorType,
				Payload:     payload,
				OccurredAt:  e.OccurredAt,
			})
		}
	}

	return toQuarantineDetailDTO(
		row.ID, row.OrgID, row.RepoID, row.TestSpecID, row.TestKey, row.Suite, row.FilePath,
		row.CanonicalName, row.VariantKey, row.Status, row.SpecCurrentState,
		row.EnforcementMode, row.ReasonSummary, row.OwnerHandle, row.OwnerTeam, row.OwnerSource, row.CreatedByActor,
		row.ApprovedByUser, row.MaskedCiHits, row.SlaDueAt, row.SlaNotifiedTier, row.SlaLastNotifiedAt,
		row.QuarantinedAt, row.ResolvedAt, row.LastConfirmedAt, row.ConsecutivePasses, row.FixPrUrl,
		row.AutonomyOrigin, row.RevertedByUser, row.RevertedAt, row.RevertReason,
		row.CreatedAt, row.UpdatedAt, sigs, events,
	), nil
}

func listSignaturesDTOTx(ctx context.Context, q *sqlcdb.Queries, orgID, recordID uuid.UUID) ([]FailureSignatureDTO, error) {
	rows, err := q.ListFailureSignaturesByRecord(ctx, sqlcdb.ListFailureSignaturesByRecordParams{
		OrgID:              orgID,
		QuarantineRecordID: recordID,
	})
	if err != nil {
		return nil, err
	}
	out := make([]FailureSignatureDTO, 0, len(rows))
	for _, r := range rows {
		var anchor []string
		if len(r.StackAnchor) > 0 {
			_ = json.Unmarshal(r.StackAnchor, &anchor)
		}
		out = append(out, FailureSignatureDTO{
			ID:                r.ID,
			StructuralHash:    r.StructuralHash,
			ErrorType:         r.ErrorType,
			NormalizedMessage: r.NormalizedMessage,
			StackAnchor:       nonNilStringSlice(anchor),
			FailedLocator:     r.FailedLocator,
			IsPrimary:         r.IsPrimary,
			RulesRevision:     r.RulesRevision,
			CreatedAt:         r.CreatedAt,
		})
	}
	return out, nil
}

func toQuarantineDetailDTO(
	id, orgID, repoID, specID uuid.UUID,
	testKey, suite, filePath, canonicalName, variantKey, status, specState, mode, reason, owner, ownerTeam, ownerSource, createdBy string,
	approvedBy pgtype.Text,
	maskedHits int32,
	slaDue *time.Time,
	slaNotifiedTier int16,
	slaLastNotifiedAt *time.Time,
	quarantinedAt, resolvedAt, lastConfirmedAt *time.Time,
	consecutivePasses int32,
	fixPRURL string,
	autonomyOrigin string,
	revertedBy pgtype.Text,
	revertedAt *time.Time,
	revertReason string,
	createdAt, updatedAt time.Time,
	sigs []FailureSignatureDTO,
	events []DomainEventDTO,
) QuarantineDetailDTO {
	var approvedPtr *string
	if approvedBy.Valid {
		v := approvedBy.String
		approvedPtr = &v
	}
	var revertedByPtr *string
	if revertedBy.Valid {
		v := revertedBy.String
		revertedByPtr = &v
	}
	if strings.TrimSpace(autonomyOrigin) == "" {
		autonomyOrigin = AutonomyOriginHuman
	}
	if sigs == nil {
		sigs = []FailureSignatureDTO{}
	}
	return QuarantineDetailDTO{
		ID:                id,
		OrgID:             orgID,
		RepoID:            repoID,
		TestSpecID:        specID,
		TestKey:           testKey,
		Suite:             suite,
		FilePath:          filePath,
		CanonicalName:     canonicalName,
		VariantKey:        variantKey,
		Status:            State(status),
		SpecCurrentState:  State(specState),
		EnforcementMode:   mode,
		ReasonSummary:     reason,
		OwnerHandle:       owner,
		OwnerTeam:         ownerTeam,
		OwnerSource:       ownerSource,
		CreatedByActor:    createdBy,
		ApprovedByUser:    approvedPtr,
		MaskedCIHits:      maskedHits,
		SLADueAt:          slaDue,
		SLANotifiedTier:   slaNotifiedTier,
		SLALastNotifiedAt: slaLastNotifiedAt,
		QuarantinedAt:     quarantinedAt,
		ResolvedAt:        resolvedAt,
		LastConfirmedAt:   lastConfirmedAt,
		ConsecutivePasses: consecutivePasses,
		FixPRURL:          fixPRURL,
		AutonomyOrigin:    autonomyOrigin,
		RevertedByUser:    revertedByPtr,
		RevertedAt:        revertedAt,
		RevertReason:      revertReason,
		Signatures:        sigs,
		Events:            events,
		CreatedAt:         createdAt,
		UpdatedAt:         updatedAt,
	}
}

func hasFailureSignal(f fingerprint.FailureInput) bool {
	return strings.TrimSpace(f.ErrorType) != "" ||
		strings.TrimSpace(f.ErrorMessage) != "" ||
		strings.TrimSpace(f.StackTrace) != "" ||
		strings.TrimSpace(f.FailedLocator) != ""
}

func nonNilStringSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
