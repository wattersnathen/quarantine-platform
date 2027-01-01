package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// PauseAutonomyInput toggles the Pause Autonomy kill-switch at org or repo scope
// without erasing saved autonomy template or override settings.
type PauseAutonomyInput struct {
	Paused bool
	Reason string
}

// RevertQuarantineInput captures parameters for POST /api/v1/quarantines/{id}/revert (1-click Undo).
type RevertQuarantineInput struct {
	RecordID uuid.UUID
	Reason   string
	Surface  string // "api" | "web"
}

// RevertQuarantineResponse is returned by POST /api/v1/quarantines/{id}/revert.
type RevertQuarantineResponse struct {
	Detail        QuarantineDetailDTO `json:"detail"`
	CooldownUntil *time.Time          `json:"cooldown_until"`
}

// UpdateSpecHumanLockInput captures parameters for PUT /api/v1/specs/{id}/human-lock.
type UpdateSpecHumanLockInput struct {
	SpecID      uuid.UUID
	HumanLocked bool
	Reason      string
}

// ShadowROISummaryInput filters GET /api/v1/analytics/shadow-roi.
type ShadowROISummaryInput struct {
	Days   int
	RepoID *uuid.UUID
}

// ShadowROIMetricsDTO summarizes counterfactual Shadow Mode ROI & autonomy execution counts.
type ShadowROIMetricsDTO struct {
	ShadowRunsTotal             int64   `json:"shadow_runs_total"`
	ShadowRunsWouldUnblock      int64   `json:"shadow_runs_would_unblock"`
	ShadowWouldUnblockRatePct   float64 `json:"shadow_would_unblock_rate_pct"`
	ShadowMaskedKnownFailures   int64   `json:"shadow_masked_known_failures"`
	ShadowSkippedWouldCount     int64   `json:"shadow_skipped_would_count"`
	ShadowTotalNoiseSaved       int64   `json:"shadow_total_noise_saved"`
	ShadowDriftUnevaluatedCount int64   `json:"shadow_drift_unevaluated_count"`
	Stage2DriftEvaluated        bool    `json:"stage2_drift_evaluated"`
	Stage2DriftNote             string  `json:"stage2_drift_note"`
	WouldAutoQuarantineCount    int64   `json:"would_auto_quarantine_count"`
	WouldAutoUnquarantineCount  int64   `json:"would_auto_unquarantine_count"`
	AutoQuarantinesActivated    int64   `json:"auto_quarantines_activated"`
	AutoQuarantinesReverted     int64   `json:"auto_quarantines_reverted"`
	AutoUnquarantinesCompleted  int64   `json:"auto_unquarantines_completed"`
}

// ShadowROIDailyPointDTO is one UTC day bucket in GET /api/v1/analytics/shadow-roi.
type ShadowROIDailyPointDTO struct {
	Date                        string `json:"date"`
	ShadowRunsTotal             int64  `json:"shadow_runs_total"`
	ShadowRunsWouldUnblock      int64  `json:"shadow_runs_would_unblock"`
	ShadowMaskedKnownFailures   int64  `json:"shadow_masked_known_failures"`
	ShadowSkippedWouldCount     int64  `json:"shadow_skipped_would_count"`
	ShadowDriftUnevaluatedCount int64  `json:"shadow_drift_unevaluated_count"`
	AutoQuarantinesActivated    int64  `json:"auto_quarantines_activated"`
	AutoQuarantinesReverted     int64  `json:"auto_quarantines_reverted"`
	AutoUnquarantinesCompleted  int64  `json:"auto_unquarantines_completed"`
}

// ShadowROIRepoRollupDTO breaks down shadow & autonomy metrics by repository.
type ShadowROIRepoRollupDTO struct {
	RepoID                      uuid.UUID `json:"repo_id"`
	GithubFullName              string    `json:"github_full_name"`
	ShadowModeActive            bool      `json:"shadow_mode_active"`
	AutonomyTemplate            string    `json:"autonomy_template"`
	AutonomyPaused              bool      `json:"autonomy_paused"`
	ShadowRunsTotal             int64     `json:"shadow_runs_total"`
	ShadowRunsWouldUnblock      int64     `json:"shadow_runs_would_unblock"`
	ShadowMaskedKnownFailures   int64     `json:"shadow_masked_known_failures"`
	ShadowSkippedWouldCount     int64     `json:"shadow_skipped_would_count"`
	ShadowDriftUnevaluatedCount int64     `json:"shadow_drift_unevaluated_count"`
	AutoQuarantinesActivated    int64     `json:"auto_quarantines_activated"`
	AutoQuarantinesReverted     int64     `json:"auto_quarantines_reverted"`
	AutoUnquarantinesCompleted  int64     `json:"auto_unquarantines_completed"`
}

// ShadowROISummaryDTO is returned by GET /api/v1/analytics/shadow-roi.
type ShadowROISummaryDTO struct {
	WindowDays  int                      `json:"window_days"`
	FromDate    string                   `json:"from_date"`
	ToDate      string                   `json:"to_date"`
	RepoID      *uuid.UUID               `json:"repo_id,omitempty"`
	Summary     ShadowROIMetricsDTO      `json:"summary"`
	DailySeries []ShadowROIDailyPointDTO `json:"daily_series"`
	RepoRollups []ShadowROIRepoRollupDTO `json:"repo_rollups"`
	GeneratedAt time.Time                `json:"generated_at"`
}

// LLMHumanAgreementSummaryDTO aggregates Layer 3 human-agreement signals by (operation, model, prompt_version).
type LLMHumanAgreementSummaryDTO struct {
	LLMOperation           string  `json:"llm_operation"`
	Model                  string  `json:"model"`
	PromptVersion          string  `json:"prompt_version"`
	TotalFeedback          int64   `json:"total_feedback"`
	AgreedCount            int64   `json:"agreed_count"`
	DisagreedCount         int64   `json:"disagreed_count"`
	RevertedCount          int64   `json:"reverted_count"`
	AgreementRatePct       float64 `json:"agreement_rate_pct"`
	AvgAgreedConfidence    float64 `json:"avg_agreed_confidence"`
	AvgDisagreedConfidence float64 `json:"avg_disagreed_confidence"`
}

// PauseOrgAutonomy toggles the organization-wide Pause Autonomy kill-switch while
// preserving all existing organization policy settings and hard ceilings (Invariants #7 & #15).
func (s *Service) PauseOrgAutonomy(ctx context.Context, in PauseAutonomyInput) (OrganizationPolicyResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return OrganizationPolicyResult{}, tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "toggle organization autonomy pause"); err != nil {
		return OrganizationPolicyResult{}, err
	}
	if tc.RepoID != nil {
		return OrganizationPolicyResult{}, fmt.Errorf("%w: org-wide credentials are required to toggle organization autonomy pause", ErrRepoScopeMismatch)
	}

	reason := truncateError(strings.TrimSpace(in.Reason), 500)
	var result OrganizationPolicyResult
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.LockOrganizationForUpdate(ctx, tc.OrgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		updated, err := q.SetOrganizationAutonomyPaused(ctx, sqlcdb.SetOrganizationAutonomyPausedParams{
			ID:      tc.OrgID,
			Column2: in.Paused,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		snap := policy.Resolve(updated.PlanLimits, "org:"+updated.Slug, nil, "", nil)
		evType := "policy.autonomy.resumed"
		if in.Paused {
			evType = "policy.autonomy.paused"
		}
		evPayload, err := json.Marshal(map[string]any{
			"scope":           "org",
			"org_id":          updated.ID,
			"autonomy_paused": in.Paused,
			"reason":          reason,
			"resolved_policy": snap,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   evType,
			AggregateID: updated.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		result = OrganizationPolicyResult{
			Organization:   updated,
			ResolvedPolicy: snap,
		}
		return nil
	})
	return result, err
}

// PauseRepoAutonomy toggles the repository-level Pause Autonomy kill-switch while
// preserving saved policy rules and quarantine.yaml sync metadata (Invariants #7 & #15).
func (s *Service) PauseRepoAutonomy(ctx context.Context, repoID uuid.UUID, in PauseAutonomyInput) (EffectivePolicyWithBudget, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return EffectivePolicyWithBudget{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsRepo(repoID) {
		return EffectivePolicyWithBudget{}, ErrRepoScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "toggle repository autonomy pause"); err != nil {
		return EffectivePolicyWithBudget{}, err
	}

	reason := truncateError(strings.TrimSpace(in.Reason), 500)
	var out EffectivePolicyWithBudget
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		org, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		updated, err := q.SetRepositoryAutonomyPaused(ctx, sqlcdb.SetRepositoryAutonomyPausedParams{
			OrgID:   tc.OrgID,
			ID:      repoID,
			Column3: in.Paused,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		snap := resolveSnapshotFromRows(org, updated, nil)
		budget, err := computeRepoBudgetTx(ctx, q, tc.OrgID, repoID, snap.Effective.MaxQuarantinedSpecs)
		if err != nil {
			return err
		}

		evType := "policy.autonomy.resumed"
		if in.Paused {
			evType = "policy.autonomy.paused"
		}
		evPayload, err := json.Marshal(map[string]any{
			"scope":           "repo",
			"repo_id":         updated.ID,
			"autonomy_paused": in.Paused,
			"reason":          reason,
			"resolved_policy": snap,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   evType,
			AggregateID: updated.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		rid := updated.ID
		out = EffectivePolicyWithBudget{
			ResolvedPolicySnapshot: snap,
			Budget:                 budget,
			PolicyRevision:         ComputePolicyRevision(tc.OrgID, "repo", &rid, updated.PolicyConfig),
			QuarantineYAMLSHA:      updated.QuarantineYamlSha,
			QuarantineYAMLSyncedAt: updated.QuarantineYamlSyncedAt,
			QuarantineYAMLError:    updated.QuarantineYamlError,
		}
		return nil
	})
	return out, err
}

// SetSpecHumanLock pins or clears a per-spec human lock blocking automated quarantine
// activation and automated unquarantine after Burn-In (Invariants #7 & #15).
func (s *Service) SetSpecHumanLock(ctx context.Context, in UpdateSpecHumanLockInput) (TestSpecSummary, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return TestSpecSummary{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return TestSpecSummary{}, ErrRecordScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "update spec human lock"); err != nil {
		return TestSpecSummary{}, err
	}

	reason := truncateError(strings.TrimSpace(in.Reason), 500)
	var summary TestSpecSummary
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		specRow, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.SpecID,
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

		now := time.Now().UTC()
		var lockedBy pgtype.Text
		var lockedAt *time.Time
		lockReason := ""
		if in.HumanLocked {
			lockedBy = pgtype.Text{String: tc.ActorID, Valid: true}
			lockedAt = &now
			lockReason = reason
		}

		if _, err := q.UpdateTestSpecHumanLock(ctx, sqlcdb.UpdateTestSpecHumanLockParams{
			OrgID:           tc.OrgID,
			ID:              in.SpecID,
			HumanLocked:     in.HumanLocked,
			HumanLockReason: lockReason,
			HumanLockedBy:   lockedBy,
			HumanLockedAt:   lockedAt,
		}); err != nil {
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"test_spec_id":      specRow.ID,
			"repo_id":           specRow.RepoID,
			"human_locked":      in.HumanLocked,
			"human_lock_reason": lockReason,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "spec.human_lock.updated",
			AggregateID: specRow.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		detailRow, err := q.GetTestSpecDetailByID(ctx, sqlcdb.GetTestSpecDetailByIDParams{
			OrgID: tc.OrgID,
			ID:    in.SpecID,
		})
		if err != nil {
			return err
		}

		var active *QuarantineDetailDTO
		if activeRec, aErr := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: in.SpecID,
		}); aErr == nil {
			item, lErr := loadQuarantineDetailTx(ctx, q, tc.OrgID, activeRec.ID, false)
			if lErr != nil {
				return lErr
			}
			active = &item
		} else if !errors.Is(aErr, pgx.ErrNoRows) {
			return aErr
		}

		var latestResults []SpecRunResult
		if resRows, rErr := q.ListRecentResultsBySpecID(ctx, sqlcdb.ListRecentResultsBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: in.SpecID,
			Limit:      1,
		}); rErr == nil && len(resRows) > 0 {
			latestResults = []SpecRunResult{toSpecRunResult(resRows[0])}
		} else if rErr != nil {
			return rErr
		}

		summary = toTestSpecSummaryFromDetail(detailRow, active, latestResults)
		return nil
	})
	return summary, err
}

// RevertQuarantine performs a human-only 1-click Undo on an active policy-engine automated
// quarantine, transitioning it back to HEALTHY via the centralized ValidateRevertTransition
// guard, revoking scoped agent tokens, setting repropose_cooldown_until, excluding the record
// from MTTU, and recording Layer 3 human-agreement feedback atomically (Invariants #8, #9, #14, #15, #25).
func (s *Service) RevertQuarantine(ctx context.Context, in RevertQuarantineInput) (RevertQuarantineResponse, error) {
	return s.revertQuarantineInternal(ctx, in, nil)
}

func (s *Service) revertQuarantineInternal(ctx context.Context, in RevertQuarantineInput, hooks *checkRunWebhookTxHooks) (RevertQuarantineResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return RevertQuarantineResponse{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(in.RecordID) {
		return RevertQuarantineResponse{}, ErrRecordScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "revert automated quarantine"); err != nil {
		return RevertQuarantineResponse{}, err
	}

	surface := strings.ToLower(strings.TrimSpace(in.Surface))
	if surface == "" {
		surface = "api"
	}
	switch surface {
	case "api", "web", "slack":
	case DecisionSurfaceGitHubCheckRun:
		if hooks == nil {
			return RevertQuarantineResponse{}, fmt.Errorf("%w: surface must be api, web, or slack", ErrValidation)
		}
	default:
		return RevertQuarantineResponse{}, fmt.Errorf("%w: surface must be api, web, or slack", ErrValidation)
	}
	reason := truncateError(strings.TrimSpace(in.Reason), 1000)
	if reason == "" {
		reason = "Reverted automated quarantine via 1-click Undo"
	}

	var resp RevertQuarantineResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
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

		// Canonical lock order (Invariant #25): test_specs -> quarantine_records.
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
		if hooks != nil {
			inserted, dErr := q.InsertProcessedWebhookEvent(ctx, sqlcdb.InsertProcessedWebhookEventParams{
				OrgID:              tc.OrgID,
				Provider:           IntegrationProviderGitHub,
				ExternalTenantID:   hooks.ExternalTenantID,
				DedupeKey:          hooks.DedupeKey,
				QuarantineRecordID: &rec.ID,
			})
			if dErr != nil {
				return dErr
			}
			if inserted == 0 {
				return errWebhookDuplicateDelivery
			}
			if hooks.ExpectedState != nil && State(rec.Status) != *hooks.ExpectedState {
				return fmt.Errorf("%w: expected state %s (current=%s)", ErrInvalidTransition, *hooks.ExpectedState, rec.Status)
			}
			if hooks.ExpectedCycle != nil && rec.RecoveryCycle != *hooks.ExpectedCycle {
				return fmt.Errorf("%w: recovery_cycle %d does not match active cycle %d", ErrInvalidTransition, *hooks.ExpectedCycle, rec.RecoveryCycle)
			}
		}
		if rec.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}

		fromState := State(rec.Status)
		if err := ValidateRevertTransition(fromState, rec.AutonomyOrigin, tc); err != nil {
			return err
		}

		resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		now := time.Now().UTC()
		if _, err := q.RevertQuarantineRecord(ctx, sqlcdb.RevertQuarantineRecordParams{
			OrgID:          tc.OrgID,
			ID:             rec.ID,
			ResolvedAt:     &now,
			RevertedByUser: pgtype.Text{String: tc.ActorID, Valid: true},
			RevertReason:   reason,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrRecordAlreadyResolved
			}
			return err
		}

		if _, err := q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
			OrgID:        tc.OrgID,
			ID:           spec.ID,
			CurrentState: string(StateHealthy),
		}); err != nil {
			return err
		}

		// Revoke any scoped agent tokens bound to this record (Invariant #26).
		if err := q.RevokeAgentScopedTokensByRecord(ctx, sqlcdb.RevokeAgentScopedTokensByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
		}); err != nil {
			return err
		}

		// Clean up any pending approvals, active rerun jobs, or active drift incidents
		// tied to the reverted record (canonical lock order before analytics rollups).
		if err := q.CancelAllActiveRerunJobsByRecord(ctx, sqlcdb.CancelAllActiveRerunJobsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			ErrorMessage:       "cancelled because automated quarantine was reverted by human operator",
		}); err != nil {
			return err
		}
		if err := q.ExpirePendingApprovalsByRecord(ctx, sqlcdb.ExpirePendingApprovalsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			DecisionSurface:    surface,
			DecisionNotes:      "Closed because automated quarantine was reverted by human operator",
		}); err != nil {
			return err
		}
		if err := q.ResolveAllActiveDriftIncidentsByRecord(ctx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			ResolutionAction:   pgtype.Text{},
			ResolutionNotes:    "Closed because automated quarantine was reverted by human operator",
			FixPrUrl:           "",
			ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
			ExcludeID:          nil,
		}); err != nil {
			return err
		}

		// Apply human-override repropose cooldown on test_specs.
		var cooldownUntil *time.Time
		if resolvedPolicy.Effective.ReproposeCooldownHours > 0 {
			cd := now.Add(time.Duration(resolvedPolicy.Effective.ReproposeCooldownHours) * time.Hour)
			cooldownUntil = &cd
		}
		if err := q.SetTestSpecReproposeCooldown(ctx, sqlcdb.SetTestSpecReproposeCooldownParams{
			OrgID:                   tc.OrgID,
			ID:                      spec.ID,
			ReproposeCooldownUntil:  cooldownUntil,
			LastHumanOverrideReason: reason,
			LastHumanOverrideBy:     pgtype.Text{String: tc.ActorID, Valid: true},
		}); err != nil {
			return err
		}

		// Increment pre-computed auto_quarantines_reverted analytics rollup atomically.
		if err := q.UpsertAnalyticsDailyAutonomyMetrics(ctx, sqlcdb.UpsertAnalyticsDailyAutonomyMetricsParams{
			OrgID:                      tc.OrgID,
			RepoID:                     spec.RepoID,
			BucketDate:                 pgtype.Date{Time: utcDayFloor(now), Valid: true},
			AutoQuarantinesActivated:   0,
			AutoQuarantinesReverted:    1,
			AutoUnquarantinesCompleted: 0,
		}); err != nil {
			return err
		}

		// Record Layer 3 human-agreement feedback against originating pr_relevance_judge call if present.
		if err := recordProposalHumanFeedbackTx(ctx, q, tc.OrgID, spec.RepoID, rec, spec.ID, "reverted", surface, reason, tc.ActorID); err != nil {
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"quarantine_record_id": rec.ID,
			"test_spec_id":         spec.ID,
			"repo_id":              spec.RepoID,
			"from_state":           fromState,
			"to_state":             StateHealthy,
			"autonomy_origin":      rec.AutonomyOrigin,
			"revert_reason":        reason,
			"surface":              surface,
			"cooldown_until":       cooldownUntil,
			"resolved_policy":      resolvedPolicy,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "quarantine.autonomy.reverted",
			AggregateID: rec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		if hooks != nil {
			if err := s.bumpAndEnqueueCheckRunRefreshTx(ctx, q, tx, tc.OrgID, hooks.CheckRunID, hooks.ActionSummary); err != nil {
				return fmt.Errorf("enqueue check run refresh: %w", err)
			}
		}

		detail, err := loadQuarantineDetailTx(ctx, q, tc.OrgID, rec.ID, true)
		if err != nil {
			return err
		}
		resp = RevertQuarantineResponse{
			Detail:        detail,
			CooldownUntil: cooldownUntil,
		}
		return nil
	})
	return resp, err
}

// GetShadowROISummary returns tenant-isolated Shadow Mode ROI metrics and autonomy execution
// counts backed by pre-computed daily rollups and counterfactual domain events.
func (s *Service) GetShadowROISummary(ctx context.Context, in ShadowROISummaryInput) (ShadowROISummaryDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ShadowROISummaryDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return ShadowROISummaryDTO{}, ErrRecordScopeMismatch
	}

	days := in.Days
	if days == 0 {
		days = DefaultAnalyticsWindowDays
	}
	if days < MinAnalyticsWindowDays || days > MaxAnalyticsWindowDays {
		return ShadowROISummaryDTO{}, fmt.Errorf("%w: days must be between %d and %d", ErrValidation, MinAnalyticsWindowDays, MaxAnalyticsWindowDays)
	}

	repoFilter := in.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return ShadowROISummaryDTO{}, ErrRepoScopeMismatch
		}
		repoCopy := *tc.RepoID
		repoFilter = &repoCopy
	}

	var out ShadowROISummaryDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		now := time.Now().UTC()
		toDate := utcDayFloor(now)
		fromDate := toDate.AddDate(0, 0, -(days - 1))
		endExclusive := toDate.AddDate(0, 0, 1)

		orgRow, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		var scopedRepos []sqlcdb.Repository
		if repoFilter != nil {
			repoRow, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *repoFilter,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			scopedRepos = []sqlcdb.Repository{repoRow}
		} else {
			scopedRepos, err = q.ListRepositories(ctx, tc.OrgID)
			if err != nil {
				return err
			}
		}

		fromPG := pgtype.Date{Time: fromDate, Valid: true}
		toPG := pgtype.Date{Time: toDate, Valid: true}

		dailyRows, err := q.ListShadowROIDailySeries(ctx, sqlcdb.ListShadowROIDailySeriesParams{
			OrgID:        tc.OrgID,
			BucketDate:   fromPG,
			BucketDate_2: toPG,
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		repoRollups, err := q.ListShadowROIRepoRollups(ctx, sqlcdb.ListShadowROIRepoRollupsParams{
			OrgID:        tc.OrgID,
			BucketDate:   fromPG,
			BucketDate_2: toPG,
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		var repoIDText pgtype.Text
		if repoFilter != nil {
			repoIDText = pgtype.Text{String: repoFilter.String(), Valid: true}
		}
		shadowEvs, err := q.CountShadowAutonomyEvents(ctx, sqlcdb.CountShadowAutonomyEventsParams{
			OrgID:        tc.OrgID,
			OccurredAt:   fromDate,
			OccurredAt_2: endExclusive,
			RepoID:       repoIDText,
		})
		if err != nil {
			return err
		}

		byDate := make(map[string]sqlcdb.ListShadowROIDailySeriesRow, len(dailyRows))
		var summary ShadowROIMetricsDTO
		for _, r := range dailyRows {
			if r.BucketDate.Valid {
				byDate[r.BucketDate.Time.UTC().Format("2006-01-02")] = r
			}
			summary.ShadowRunsTotal += r.ShadowRunsTotal
			summary.ShadowRunsWouldUnblock += r.ShadowRunsWouldUnblock
			summary.ShadowMaskedKnownFailures += r.ShadowMaskedKnownFailures
			summary.ShadowSkippedWouldCount += r.ShadowSkippedWouldCount
			summary.ShadowDriftUnevaluatedCount += r.ShadowDriftUnevaluatedCount
			summary.AutoQuarantinesActivated += r.AutoQuarantinesActivated
			summary.AutoQuarantinesReverted += r.AutoQuarantinesReverted
			summary.AutoUnquarantinesCompleted += r.AutoUnquarantinesCompleted
		}
		summary.ShadowTotalNoiseSaved = summary.ShadowMaskedKnownFailures + summary.ShadowSkippedWouldCount
		summary.Stage2DriftEvaluated = false
		summary.Stage2DriftNote = "Stage 2 drift LLM classification is intentionally suppressed in Shadow Mode to avoid live state mutations and external LLM spend; shadow_drift_unevaluated_count reports Stage 1 signature mismatches observed during shadow runs."
		summary.WouldAutoQuarantineCount = shadowEvs.WouldAutoQuarantineCount
		summary.WouldAutoUnquarantineCount = shadowEvs.WouldAutoUnquarantineCount
		if summary.ShadowRunsTotal > 0 {
			summary.ShadowWouldUnblockRatePct = round1(float64(summary.ShadowRunsWouldUnblock) * 100.0 / float64(summary.ShadowRunsTotal))
		}

		dailySeries := make([]ShadowROIDailyPointDTO, 0, days)
		for d := 0; d < days; d++ {
			dateStr := fromDate.AddDate(0, 0, d).Format("2006-01-02")
			pt := ShadowROIDailyPointDTO{Date: dateStr}
			if row, ok := byDate[dateStr]; ok {
				pt.ShadowRunsTotal = row.ShadowRunsTotal
				pt.ShadowRunsWouldUnblock = row.ShadowRunsWouldUnblock
				pt.ShadowMaskedKnownFailures = row.ShadowMaskedKnownFailures
				pt.ShadowSkippedWouldCount = row.ShadowSkippedWouldCount
				pt.ShadowDriftUnevaluatedCount = row.ShadowDriftUnevaluatedCount
				pt.AutoQuarantinesActivated = row.AutoQuarantinesActivated
				pt.AutoQuarantinesReverted = row.AutoQuarantinesReverted
				pt.AutoUnquarantinesCompleted = row.AutoUnquarantinesCompleted
			}
			dailySeries = append(dailySeries, pt)
		}

		rollupByRepo := make(map[uuid.UUID]sqlcdb.ListShadowROIRepoRollupsRow, len(repoRollups))
		for _, r := range repoRollups {
			rollupByRepo[r.RepoID] = r
		}

		repoDTOs := make([]ShadowROIRepoRollupDTO, 0, len(scopedRepos))
		for _, repoRow := range scopedRepos {
			snap := resolveSnapshotFromRows(orgRow, repoRow, nil)
			rr := rollupByRepo[repoRow.ID]
			repoDTOs = append(repoDTOs, ShadowROIRepoRollupDTO{
				RepoID:                      repoRow.ID,
				GithubFullName:              repoRow.GithubFullName,
				ShadowModeActive:            snap.Effective.ShadowMode,
				AutonomyTemplate:            snap.Effective.AutonomyTemplate,
				AutonomyPaused:              snap.Effective.AutonomyPaused,
				ShadowRunsTotal:             rr.ShadowRunsTotal,
				ShadowRunsWouldUnblock:      rr.ShadowRunsWouldUnblock,
				ShadowMaskedKnownFailures:   rr.ShadowMaskedKnownFailures,
				ShadowSkippedWouldCount:     rr.ShadowSkippedWouldCount,
				ShadowDriftUnevaluatedCount: rr.ShadowDriftUnevaluatedCount,
				AutoQuarantinesActivated:    rr.AutoQuarantinesActivated,
				AutoQuarantinesReverted:     rr.AutoQuarantinesReverted,
				AutoUnquarantinesCompleted:  rr.AutoUnquarantinesCompleted,
			})
		}

		out = ShadowROISummaryDTO{
			WindowDays:  days,
			FromDate:    fromDate.Format("2006-01-02"),
			ToDate:      toDate.Format("2006-01-02"),
			RepoID:      repoFilter,
			Summary:     summary,
			DailySeries: dailySeries,
			RepoRollups: repoDTOs,
			GeneratedAt: now,
		}
		return nil
	})
	return out, err
}

// recordProposalHumanFeedbackTx records a Layer 3 human-agreement feedback row strictly bound
// to the exact originating pr_relevance_judge llm_usage_event_id persisted on rec.
func recordProposalHumanFeedbackTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	rec sqlcdb.QuarantineRecord,
	specID uuid.UUID,
	humanDecision, surface, notes, decidedBy string,
) error {
	if rec.LlmUsageEventID == nil || *rec.LlmUsageEventID == uuid.Nil {
		return nil
	}

	ev, err := q.GetLLMUsageEventByID(ctx, sqlcdb.GetLLMUsageEventByIDParams{
		OrgID: orgID,
		ID:    *rec.LlmUsageEventID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if ev.CircuitBroken || ev.Operation != "pr_relevance_judge" || strings.TrimSpace(ev.OutcomeVerdict) == "" {
		return nil
	}

	agreed := false
	switch strings.ToUpper(strings.TrimSpace(ev.OutcomeVerdict)) {
	case "UNRELATED":
		agreed = humanDecision == "approved"
	case "LIKELY_RELATED":
		agreed = humanDecision == "rejected" || humanDecision == "reverted"
	default:
		// UNCERTAIN appropriately deferred to human judgment.
		agreed = true
	}

	recIDCopy := rec.ID
	specIDCopy := specID
	evIDCopy := ev.ID
	return q.InsertLLMHumanFeedback(ctx, sqlcdb.InsertLLMHumanFeedbackParams{
		OrgID:              orgID,
		RepoID:             repoID,
		QuarantineRecordID: &recIDCopy,
		TestSpecID:         &specIDCopy,
		LlmUsageEventID:    &evIDCopy,
		LlmOperation:       ev.Operation,
		Model:              ev.Model,
		PromptVersion:      ev.PromptVersion,
		LlmVerdict:         ev.OutcomeVerdict,
		LlmConfidence:      ev.Confidence,
		HumanDecision:      humanDecision,
		AgreedWithLlm:      agreed,
		DecidedByUser:      decidedBy,
		DecisionSurface:    normalizeFeedbackSurface(surface),
		Notes:              truncateError(strings.TrimSpace(notes), 1000),
	})
}

// recordDriftHumanFeedbackTx records a Layer 3 human-agreement feedback row strictly bound
// to the exact originating drift_judge llm_usage_event_id persisted on inc.
func recordDriftHumanFeedbackTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID, recordID, specID uuid.UUID,
	inc sqlcdb.DriftIncident,
	action DriftResolutionAction,
	surface, notes, decidedBy string,
) error {
	var humanDecision string
	switch action {
	case DriftActionAppendSignature:
		humanDecision = "append_signature"
	case DriftActionEscalateRegression:
		humanDecision = "escalate_regression"
	default:
		return nil
	}

	if inc.LlmUsageEventID == nil || *inc.LlmUsageEventID == uuid.Nil {
		return nil
	}

	ev, err := q.GetLLMUsageEventByID(ctx, sqlcdb.GetLLMUsageEventByIDParams{
		OrgID: orgID,
		ID:    *inc.LlmUsageEventID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if ev.CircuitBroken || ev.Operation != "drift_judge" || strings.TrimSpace(ev.OutcomeVerdict) == "" {
		return nil
	}

	agreed := false
	switch strings.ToUpper(strings.TrimSpace(ev.OutcomeVerdict)) {
	case "SAME_FAILURE_SIGNATURE":
		agreed = humanDecision == "append_signature"
	case "NEW_FAILURE_SIGNATURE":
		agreed = humanDecision == "escalate_regression"
	default:
		// UNCERTAIN appropriately deferred to human review.
		agreed = true
	}

	recIDCopy := recordID
	specIDCopy := specID
	evIDCopy := ev.ID
	return q.InsertLLMHumanFeedback(ctx, sqlcdb.InsertLLMHumanFeedbackParams{
		OrgID:              orgID,
		RepoID:             repoID,
		QuarantineRecordID: &recIDCopy,
		TestSpecID:         &specIDCopy,
		LlmUsageEventID:    &evIDCopy,
		LlmOperation:       ev.Operation,
		Model:              ev.Model,
		PromptVersion:      ev.PromptVersion,
		LlmVerdict:         ev.OutcomeVerdict,
		LlmConfidence:      ev.Confidence,
		HumanDecision:      humanDecision,
		AgreedWithLlm:      agreed,
		DecidedByUser:      decidedBy,
		DecisionSurface:    normalizeFeedbackSurface(surface),
		Notes:              truncateError(strings.TrimSpace(notes), 1000),
	})
}

func normalizeFeedbackSurface(surface string) string {
	switch strings.ToLower(strings.TrimSpace(surface)) {
	case "web":
		return "web"
	case "slack":
		return "slack"
	default:
		return "api"
	}
}
