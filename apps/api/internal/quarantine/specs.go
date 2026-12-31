package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

// ListSpecsFilter filters GET /api/v1/specs.
type ListSpecsFilter struct {
	RepoID *uuid.UUID
	State  *string
	Search string
	Limit  int32
	Offset int32
}

// ListSpecsPage is the paginated response for GET /api/v1/specs.
type ListSpecsPage struct {
	Items      []TestSpecSummary `json:"items"`
	HasMore    bool              `json:"has_more"`
	NextOffset *int32            `json:"next_offset"`
}

// TestSpecSummary represents a tracked test specification with active quarantine
// and latest execution metadata.
type TestSpecSummary struct {
	ID                        uuid.UUID  `json:"id"`
	OrgID                     uuid.UUID  `json:"org_id"`
	RepoID                    uuid.UUID  `json:"repo_id"`
	RepoGithubFullName        string     `json:"repo_github_full_name"`
	TestKey                   string     `json:"test_key"`
	Suite                     string     `json:"suite"`
	FilePath                  string     `json:"file_path"`
	DescribeHierarchy         []string   `json:"describe_hierarchy"`
	TestTitle                 string     `json:"test_title"`
	CanonicalName             string     `json:"canonical_name"`
	VariantKey                string     `json:"variant_key"`
	OwnerTeam                 string     `json:"owner_team"`
	OwnerSource               string     `json:"owner_source"`
	CurrentState              State      `json:"current_state"`
	LastSeenAt                time.Time  `json:"last_seen_at"`
	LastSeenOnDefaultBranchAt *time.Time `json:"last_seen_on_default_branch_at"`
	HumanLocked               bool       `json:"human_locked"`
	HumanLockReason           string     `json:"human_lock_reason"`
	HumanLockedBy             *string    `json:"human_locked_by"`
	HumanLockedAt             *time.Time `json:"human_locked_at"`
	ReproposeCooldownUntil    *time.Time `json:"repropose_cooldown_until"`
	LastHumanOverrideReason   string     `json:"last_human_override_reason"`
	LastHumanOverrideBy       *string    `json:"last_human_override_by"`
	LastHumanOverrideAt       *time.Time `json:"last_human_override_at"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
	ActiveQuarantineID        *uuid.UUID `json:"active_quarantine_id"`
	ActiveEnforcementMode     *string    `json:"active_enforcement_mode"`
	ActiveMaskedCIHits        *int32     `json:"active_masked_ci_hits"`
	ActiveSLADueAt            *time.Time `json:"active_sla_due_at"`
	LatestRawOutcome          *string    `json:"latest_raw_outcome"`
	LatestEffectiveOutcome    *string    `json:"latest_effective_outcome"`
	LatestRunAt               *time.Time `json:"latest_run_at"`
}

// SpecRunResult represents a single observed execution of a spec inside a test run.
type SpecRunResult struct {
	ID                uuid.UUID              `json:"id"`
	TestRunID         uuid.UUID              `json:"test_run_id"`
	TestSpecID        uuid.UUID              `json:"test_spec_id"`
	RawOutcome        string                 `json:"raw_outcome"`
	EffectiveOutcome  string                 `json:"effective_outcome"`
	StructuralHash    *string                `json:"structural_hash"`
	ErrorType         string                 `json:"error_type"`
	ErrorMessage      string                 `json:"error_message"`
	StackTrace        string                 `json:"stack_trace"`
	FailedLocator     string                 `json:"failed_locator"`
	ArtifactURLs      []report.AttachmentRef `json:"artifact_urls"`
	DiagnosticContext map[string]any         `json:"diagnostic_context"`
	DurationMs        int32                  `json:"duration_ms"`
	RetryCount        int32                  `json:"retry_count"`
	RunType           string                 `json:"run_type"`
	GithubRunID       *string                `json:"github_run_id"`
	Branch            string                 `json:"branch"`
	CommitSHA         string                 `json:"commit_sha"`
	PRNumber          *int32                 `json:"pr_number"`
	CIVerdict         string                 `json:"ci_verdict"`
	CreatedAt         time.Time              `json:"created_at"`
}

// TestSpecDetail is returned by GET /api/v1/specs/{id}.
type TestSpecDetail struct {
	Spec              TestSpecSummary       `json:"spec"`
	ActiveQuarantine  *QuarantineDetailDTO  `json:"active_quarantine"`
	QuarantineHistory []QuarantineDetailDTO `json:"quarantine_history"`
	RecentResults     []SpecRunResult       `json:"recent_results"`
}

const (
	DefaultFlakeRadarDays  = 14
	MinFlakeRadarDays      = 1
	MaxFlakeRadarDays      = 90
	DefaultFlakeRadarLimit = 25
	MaxFlakeRadarLimit     = 100
)

// FlakeRadarFilter filters GET /api/v1/specs/flake-radar.
type FlakeRadarFilter struct {
	RepoID *uuid.UUID
	Days   int
	Limit  int32
}

// FlakeRadarItem represents a noisy HEALTHY spec ranked on the pre-quarantine Flake Radar.
type FlakeRadarItem struct {
	ID                     uuid.UUID  `json:"id"`
	RepoID                 uuid.UUID  `json:"repo_id"`
	RepoGithubFullName     string     `json:"repo_github_full_name"`
	TestKey                string     `json:"test_key"`
	Suite                  string     `json:"suite"`
	FilePath               string     `json:"file_path"`
	CanonicalName          string     `json:"canonical_name"`
	VariantKey             string     `json:"variant_key"`
	OwnerTeam              string     `json:"owner_team"`
	CurrentState           State      `json:"current_state"`
	HumanLocked            bool       `json:"human_locked"`
	ReproposeCooldownUntil *time.Time `json:"repropose_cooldown_until"`
	TotalRuns              int32      `json:"total_runs"`
	FailedRuns             int32      `json:"failed_runs"`
	FlakyPasses            int32      `json:"flaky_passes"`
	TotalRetries           int32      `json:"total_retries"`
	DistinctFailingPRs     int32      `json:"distinct_failing_prs"`
	FailRatePct            float64    `json:"fail_rate_pct"`
	FlakeRatePct           float64    `json:"flake_rate_pct"`
	LatestErrorType        string     `json:"latest_error_type"`
	LatestErrorMessage     string     `json:"latest_error_message"`
	LastFailedAt           *time.Time `json:"last_failed_at"`
	LastSeenAt             time.Time  `json:"last_seen_at"`
}

// FlakeRadarResponse is returned by GET /api/v1/specs/flake-radar.
type FlakeRadarResponse struct {
	WindowDays  int              `json:"window_days"`
	RepoID      *uuid.UUID       `json:"repo_id"`
	GeneratedAt time.Time        `json:"generated_at"`
	Items       []FlakeRadarItem `json:"items"`
}

// ListFlakeRadar returns pre-quarantine noisy HEALTHY specs ranked by distinct failing PRs,
// failure/flaky retry frequency, and total retries within the lookback window.
func (s *Service) ListFlakeRadar(ctx context.Context, filter FlakeRadarFilter) (FlakeRadarResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return FlakeRadarResponse{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return FlakeRadarResponse{}, ErrRecordScopeMismatch
	}

	repoFilter := filter.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return FlakeRadarResponse{}, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	days := filter.Days
	if days == 0 {
		days = DefaultFlakeRadarDays
	}
	if days < MinFlakeRadarDays || days > MaxFlakeRadarDays {
		return FlakeRadarResponse{}, fmt.Errorf("%w: days must be between %d and %d", ErrValidation, MinFlakeRadarDays, MaxFlakeRadarDays)
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultFlakeRadarLimit
	}
	if limit > MaxFlakeRadarLimit {
		limit = MaxFlakeRadarLimit
	}

	now := time.Now().UTC()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)

	var resp FlakeRadarResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListFlakeRadarSpecs(ctx, sqlcdb.ListFlakeRadarSpecsParams{
			OrgID:     tc.OrgID,
			CreatedAt: since,
			Limit:     limit,
			RepoID:    repoFilter,
		})
		if err != nil {
			return err
		}

		items := make([]FlakeRadarItem, 0, len(rows))
		for _, r := range rows {
			var failPct, flakePct float64
			if r.TotalRuns > 0 {
				failPct = math.Round((float64(r.FailedRuns)*1000.0)/float64(r.TotalRuns)) / 10.0
				flakePct = math.Round((float64(r.FailedRuns+r.FlakyPasses)*1000.0)/float64(r.TotalRuns)) / 10.0
			}
			var lastFailed *time.Time
			if !r.LastFailedAt.IsZero() {
				t := r.LastFailedAt
				lastFailed = &t
			}
			items = append(items, FlakeRadarItem{
				ID:                     r.ID,
				RepoID:                 r.RepoID,
				RepoGithubFullName:     r.RepoGithubFullName,
				TestKey:                r.TestKey,
				Suite:                  r.Suite,
				FilePath:               r.FilePath,
				CanonicalName:          r.CanonicalName,
				VariantKey:             r.VariantKey,
				OwnerTeam:              r.OwnerTeam,
				CurrentState:           State(r.CurrentState),
				HumanLocked:            r.HumanLocked,
				ReproposeCooldownUntil: r.ReproposeCooldownUntil,
				TotalRuns:              r.TotalRuns,
				FailedRuns:             r.FailedRuns,
				FlakyPasses:            r.FlakyPasses,
				TotalRetries:           r.TotalRetries,
				DistinctFailingPRs:     r.DistinctFailingPrs,
				FailRatePct:            failPct,
				FlakeRatePct:           flakePct,
				LatestErrorType:        r.LatestErrorType,
				LatestErrorMessage:     r.LatestErrorMessage,
				LastFailedAt:           lastFailed,
				LastSeenAt:             r.LastSeenAt,
			})
		}

		resp = FlakeRadarResponse{
			WindowDays:  days,
			RepoID:      repoFilter,
			GeneratedAt: now,
			Items:       items,
		}
		return nil
	})
	return resp, err
}

// ListSpecs returns paginated observed specs in the authenticated tenant ordered with DRIFT_DETECTED first.
func (s *Service) ListSpecs(ctx context.Context, filter ListSpecsFilter) (ListSpecsPage, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ListSpecsPage{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return ListSpecsPage{}, ErrRecordScopeMismatch
	}

	repoFilter := filter.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return ListSpecsPage{}, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	var stateParam pgtype.Text
	if filter.State != nil && *filter.State != "" {
		if !ValidState(State(*filter.State)) {
			return ListSpecsPage{}, ErrInvalidState
		}
		stateParam = pgtype.Text{String: *filter.State, Valid: true}
	}

	var searchParam pgtype.Text
	if trimmed := strings.TrimSpace(filter.Search); trimmed != "" {
		searchParam = pgtype.Text{String: escapeILIKEPattern(trimmed), Valid: true}
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 200 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var page ListSpecsPage
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListTestSpecs(ctx, sqlcdb.ListTestSpecsParams{
			OrgID:  tc.OrgID,
			Limit:  limit + 1,
			Offset: offset,
			RepoID: repoFilter,
			State:  stateParam,
			Search: searchParam,
		})
		if err != nil {
			return err
		}

		hasMore := len(rows) > int(limit)
		if hasMore {
			rows = rows[:limit]
		}

		items := make([]TestSpecSummary, 0, len(rows))
		for _, r := range rows {
			items = append(items, TestSpecSummary{
				ID:                        r.ID,
				OrgID:                     r.OrgID,
				RepoID:                    r.RepoID,
				RepoGithubFullName:        r.RepoGithubFullName,
				TestKey:                   r.TestKey,
				Suite:                     r.Suite,
				FilePath:                  r.FilePath,
				DescribeHierarchy:         nonNilStringSlice(r.DescribeHierarchy),
				TestTitle:                 r.TestTitle,
				CanonicalName:             r.CanonicalName,
				VariantKey:                r.VariantKey,
				OwnerTeam:                 r.OwnerTeam,
				OwnerSource:               r.OwnerSource,
				CurrentState:              State(r.CurrentState),
				LastSeenAt:                r.LastSeenAt,
				LastSeenOnDefaultBranchAt: r.LastSeenOnDefaultBranchAt,
				HumanLocked:               r.HumanLocked,
				HumanLockReason:           r.HumanLockReason,
				HumanLockedBy:             pgTextPtr(r.HumanLockedBy),
				HumanLockedAt:             r.HumanLockedAt,
				ReproposeCooldownUntil:    r.ReproposeCooldownUntil,
				LastHumanOverrideReason:   r.LastHumanOverrideReason,
				LastHumanOverrideBy:       pgTextPtr(r.LastHumanOverrideBy),
				LastHumanOverrideAt:       r.LastHumanOverrideAt,
				CreatedAt:                 r.CreatedAt,
				UpdatedAt:                 r.UpdatedAt,
				ActiveQuarantineID:        r.ActiveQuarantineID,
				ActiveEnforcementMode:     pgTextPtr(r.ActiveEnforcementMode),
				ActiveMaskedCIHits:        pgInt4Ptr(r.ActiveMaskedCiHits),
				ActiveSLADueAt:            r.ActiveSlaDueAt,
				LatestRawOutcome:          pgTextPtr(r.LatestRawOutcome),
				LatestEffectiveOutcome:    pgTextPtr(r.LatestEffectiveOutcome),
				LatestRunAt:               r.LatestRunAt,
			})
		}

		var nextOffset *int32
		if hasMore {
			n := offset + limit
			nextOffset = &n
		}
		page = ListSpecsPage{
			Items:      items,
			HasMore:    hasMore,
			NextOffset: nextOffset,
		}
		return nil
	})
	return page, err
}

// GetSpecDetail returns a single test spec with its active quarantine, historical quarantine records,
// signatures, audit events, and recent run results timeline.
func (s *Service) GetSpecDetail(ctx context.Context, specID uuid.UUID) (TestSpecDetail, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return TestSpecDetail{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return TestSpecDetail{}, ErrRecordScopeMismatch
	}

	var detail TestSpecDetail
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		specRow, err := q.GetTestSpecDetailByID(ctx, sqlcdb.GetTestSpecDetailByIDParams{
			OrgID: tc.OrgID,
			ID:    specID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !tc.AllowsRepo(specRow.RepoID) {
			return ErrRepoScopeMismatch
		}

		qRows, err := q.ListQuarantinesBySpecID(ctx, sqlcdb.ListQuarantinesBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: specID,
		})
		if err != nil {
			return err
		}

		history := make([]QuarantineDetailDTO, 0, len(qRows))
		var active *QuarantineDetailDTO
		for _, qr := range qRows {
			// Include audit events for both active and resolved historical records (Invariant #10).
			item, err := loadQuarantineDetailTx(ctx, q, tc.OrgID, qr.ID, true)
			if err != nil {
				return err
			}
			history = append(history, item)
			if qr.ResolvedAt == nil && active == nil {
				copied := item
				active = &copied
			}
		}

		resRows, err := q.ListRecentResultsBySpecID(ctx, sqlcdb.ListRecentResultsBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: specID,
			Limit:      30,
		})
		if err != nil {
			return err
		}

		results := make([]SpecRunResult, 0, len(resRows))
		for _, rr := range resRows {
			results = append(results, toSpecRunResult(rr))
		}

		summary := toTestSpecSummaryFromDetail(specRow, active, results)

		detail = TestSpecDetail{
			Spec:              summary,
			ActiveQuarantine:  active,
			QuarantineHistory: history,
			RecentResults:     results,
		}
		return nil
	})
	return detail, err
}

func toTestSpecSummaryFromDetail(specRow sqlcdb.GetTestSpecDetailByIDRow, active *QuarantineDetailDTO, results []SpecRunResult) TestSpecSummary {
	summary := TestSpecSummary{
		ID:                        specRow.ID,
		OrgID:                     specRow.OrgID,
		RepoID:                    specRow.RepoID,
		RepoGithubFullName:        specRow.RepoGithubFullName,
		TestKey:                   specRow.TestKey,
		Suite:                     specRow.Suite,
		FilePath:                  specRow.FilePath,
		DescribeHierarchy:         nonNilStringSlice(specRow.DescribeHierarchy),
		TestTitle:                 specRow.TestTitle,
		CanonicalName:             specRow.CanonicalName,
		VariantKey:                specRow.VariantKey,
		OwnerTeam:                 specRow.OwnerTeam,
		OwnerSource:               specRow.OwnerSource,
		CurrentState:              State(specRow.CurrentState),
		LastSeenAt:                specRow.LastSeenAt,
		LastSeenOnDefaultBranchAt: specRow.LastSeenOnDefaultBranchAt,
		HumanLocked:               specRow.HumanLocked,
		HumanLockReason:           specRow.HumanLockReason,
		HumanLockedBy:             pgTextPtr(specRow.HumanLockedBy),
		HumanLockedAt:             specRow.HumanLockedAt,
		ReproposeCooldownUntil:    specRow.ReproposeCooldownUntil,
		LastHumanOverrideReason:   specRow.LastHumanOverrideReason,
		LastHumanOverrideBy:       pgTextPtr(specRow.LastHumanOverrideBy),
		LastHumanOverrideAt:       specRow.LastHumanOverrideAt,
		CreatedAt:                 specRow.CreatedAt,
		UpdatedAt:                 specRow.UpdatedAt,
	}
	if active != nil {
		idCopy := active.ID
		modeCopy := active.EnforcementMode
		hitsCopy := active.MaskedCIHits
		summary.ActiveQuarantineID = &idCopy
		summary.ActiveEnforcementMode = &modeCopy
		summary.ActiveMaskedCIHits = &hitsCopy
		summary.ActiveSLADueAt = active.SLADueAt
	}
	if len(results) > 0 {
		rawCopy := results[0].RawOutcome
		effCopy := results[0].EffectiveOutcome
		tCopy := results[0].CreatedAt
		summary.LatestRawOutcome = &rawCopy
		summary.LatestEffectiveOutcome = &effCopy
		summary.LatestRunAt = &tCopy
	}
	return summary
}

func toSpecRunResult(rr sqlcdb.ListRecentResultsBySpecIDRow) SpecRunResult {
	artifactList := []report.AttachmentRef{}
	if len(rr.ArtifactUrls) > 0 {
		var decoded []report.AttachmentRef
		if jsonErr := json.Unmarshal(rr.ArtifactUrls, &decoded); jsonErr == nil && decoded != nil {
			artifactList = decoded
		}
	}
	diagCtx := map[string]any{}
	if len(rr.DiagnosticContext) > 0 {
		var decoded map[string]any
		if jsonErr := json.Unmarshal(rr.DiagnosticContext, &decoded); jsonErr == nil && decoded != nil {
			diagCtx = decoded
		}
	}
	return SpecRunResult{
		ID:                rr.ID,
		TestRunID:         rr.TestRunID,
		TestSpecID:        rr.TestSpecID,
		RawOutcome:        rr.RawOutcome,
		EffectiveOutcome:  rr.EffectiveOutcome,
		StructuralHash:    pgTextPtr(rr.StructuralHash),
		ErrorType:         rr.ErrorType,
		ErrorMessage:      rr.ErrorMessage,
		StackTrace:        rr.StackTrace,
		FailedLocator:     rr.FailedLocator,
		ArtifactURLs:      artifactList,
		DiagnosticContext: diagCtx,
		DurationMs:        rr.DurationMs,
		RetryCount:        rr.RetryCount,
		RunType:           rr.RunType,
		GithubRunID:       pgTextPtr(rr.GithubRunID),
		Branch:            rr.Branch,
		CommitSHA:         rr.CommitSha,
		PRNumber:          pgInt4Ptr(rr.PrNumber),
		CIVerdict:         rr.CiVerdict,
		CreatedAt:         rr.CreatedAt,
	}
}

func pgTextPtr(v pgtype.Text) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func pgInt4Ptr(v pgtype.Int4) *int32 {
	if !v.Valid {
		return nil
	}
	n := v.Int32
	return &n
}

func escapeILIKEPattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
