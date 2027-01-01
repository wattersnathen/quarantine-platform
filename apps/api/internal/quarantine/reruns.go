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
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// RerunMode identifies the purpose of a deliberate re-run job.
type RerunMode string

const (
	RerunModeHeartbeat RerunMode = "HEARTBEAT"
	RerunModeBurnIn    RerunMode = "BURN_IN"
	RerunModeDiagnose  RerunMode = "DIAGNOSE"
)

// RerunStatus tracks the lifecycle of a deliberate re-run job.
type RerunStatus string

const (
	RerunStatusPending    RerunStatus = "PENDING"
	RerunStatusDispatched RerunStatus = "DISPATCHED"
	RerunStatusRunning    RerunStatus = "RUNNING"
	RerunStatusPassed     RerunStatus = "PASSED"
	RerunStatusFailed     RerunStatus = "FAILED"
	RerunStatusCancelled  RerunStatus = "CANCELLED"
)

// JobInserter abstracts River's transactional InsertTx method so domain services
// enqueue jobs inside the exact same pgx.Tx as state & domain_events writes (Invariant #9).
type JobInserter interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// RerunJobDTO is the API/domain representation of a rerun_jobs row.
type RerunJobDTO struct {
	ID                  uuid.UUID   `json:"id"`
	OrgID               uuid.UUID   `json:"org_id"`
	RepoID              uuid.UUID   `json:"repo_id"`
	QuarantineRecordID  uuid.UUID   `json:"quarantine_record_id"`
	TestSpecID          uuid.UUID   `json:"test_spec_id"`
	Mode                RerunMode   `json:"mode"`
	TriggerReason       string      `json:"trigger_reason"`
	Ref                 string      `json:"ref"`
	RecoveryCycle       int32       `json:"recovery_cycle"`
	TargetIterations    int32       `json:"target_iterations"`
	PassedIterations    int32       `json:"passed_iterations"`
	FailedIterations    int32       `json:"failed_iterations"`
	GithubWorkflowRunID *string     `json:"github_workflow_run_id"`
	Status              RerunStatus `json:"status"`
	ErrorMessage        string      `json:"error_message"`
	CreatedByActor      string      `json:"created_by_actor"`
	DispatchedAt        *time.Time  `json:"dispatched_at"`
	CompletedAt         *time.Time  `json:"completed_at"`
	CreatedAt           time.Time   `json:"created_at"`
	UpdatedAt           time.Time   `json:"updated_at"`
}

// CreateRerunInput captures parameters for POST /api/v1/quarantines/{id}/reruns.
type CreateRerunInput struct {
	QuarantineRecordID uuid.UUID
	Mode               RerunMode
	Ref                string
	TargetIterations   *int32
	TriggerReason      string
}

// ValidRerunMode reports whether m is a supported deliberate re-run mode.
func ValidRerunMode(m RerunMode) bool {
	switch m {
	case RerunModeHeartbeat, RerunModeBurnIn, RerunModeDiagnose:
		return true
	default:
		return false
	}
}

// IsTerminalRerunStatus reports whether a rerun job has completed or been cancelled.
func IsTerminalRerunStatus(s RerunStatus) bool {
	switch s {
	case RerunStatusPassed, RerunStatusFailed, RerunStatusCancelled:
		return true
	default:
		return false
	}
}

// CreateRerun creates a deliberate HEARTBEAT, BURN_IN, or DIAGNOSE re-run job,
// optionally advances QUARANTINED/DIAGNOSING -> CANDIDATE_RECOVERY on BURN_IN via the
// centralized state machine, writes domain_events, and enqueues DispatchRerunArgs via
// River InsertTx inside a single atomic WithTenantTx transaction (Invariants #8, #9, #12).
func (s *Service) CreateRerun(ctx context.Context, in CreateRerunInput) (RerunJobDTO, error) {
	return s.createRerunInternal(ctx, in, nil)
}

func (s *Service) createRerunInternal(ctx context.Context, in CreateRerunInput, hooks *checkRunWebhookTxHooks) (RerunJobDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return RerunJobDTO{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(in.QuarantineRecordID) {
		return RerunJobDTO{}, ErrRecordScopeMismatch
	}
	if !ValidRerunMode(in.Mode) {
		return RerunJobDTO{}, ErrInvalidRerunMode
	}

	var dto RerunJobDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		meta, err := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    in.QuarantineRecordID,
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

		// Canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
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
			ID:    in.QuarantineRecordID,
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

		resolvedPolicy, repoRow, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		recState := State(rec.Status)
		switch in.Mode {
		case RerunModeBurnIn:
			switch recState {
			case StateQuarantined, StateDiagnosing:
				rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateCandidateRecovery, resolvedPolicy, map[string]any{
					"trigger": "burn_in_requested",
				})
				if err != nil {
					return err
				}
				if recState == StateDiagnosing {
					if err := q.ResolveAllActiveDriftIncidentsByRecord(ctx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
						OrgID:              tc.OrgID,
						QuarantineRecordID: rec.ID,
						ResolutionAction:   pgtype.Text{},
						ResolutionNotes:    "Resolved via BURN_IN recovery rerun requested from DIAGNOSING",
						FixPrUrl:           "",
						ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
						ExcludeID:          nil,
					}); err != nil {
						return err
					}
				}
			case StateCandidateRecovery:
				// Already in CANDIDATE_RECOVERY; proceed to create burn-in job (deduped below).
			default:
				return fmt.Errorf("%w: BURN_IN rerun requires QUARANTINED, DIAGNOSING, or CANDIDATE_RECOVERY state (current=%s)", ErrInvalidTransition, recState)
			}

		case RerunModeHeartbeat:
			if !IsActiveQuarantineState(recState) {
				return fmt.Errorf("%w: HEARTBEAT rerun requires an active quarantine state (current=%s)", ErrInvalidTransition, recState)
			}

		case RerunModeDiagnose:
			if !IsActiveQuarantineState(recState) && recState != StateRegressionEscalated {
				return fmt.Errorf("%w: DIAGNOSE rerun requires an active or escalated quarantine state (current=%s)", ErrInvalidTransition, recState)
			}
		}

		targetIter, err := resolveTargetIterations(in.Mode, in.TargetIterations, resolvedPolicy.Effective)
		if err != nil {
			return err
		}

		defaultBranch := strings.TrimSpace(repoRow.DefaultBranch)
		if defaultBranch == "" {
			defaultBranch = "main"
		}
		ref := strings.TrimSpace(in.Ref)
		if ref == "" {
			ref = defaultBranch
		} else if in.Mode != RerunModeDiagnose && ref != defaultBranch {
			// Recovery verification (BURN_IN) and HEARTBEAT must run on the repository's default branch
			// so recovery proposals cannot be verified against an arbitrary unmerged branch ref.
			return fmt.Errorf("%w: %s reruns must target repository default_branch %q (ref override is permitted only for DIAGNOSE)", ErrValidation, in.Mode, defaultBranch)
		}
		triggerReason := strings.TrimSpace(in.TriggerReason)
		if triggerReason == "" {
			triggerReason = "manual"
		}

		// Cancel any superseded active BURN_IN jobs from earlier recovery cycles so the
		// active-mode uniqueness index never blocks verification for the new cycle.
		if in.Mode == RerunModeBurnIn && rec.RecoveryCycle > 0 {
			if err := q.CancelStaleActiveBurnInJobs(ctx, sqlcdb.CancelStaleActiveBurnInJobsParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				RecoveryCycle:      rec.RecoveryCycle - 1,
			}); err != nil {
				return err
			}
		}

		jobRow, err := s.createRerunInTx(ctx, q, tx, tc, createRerunTxParams{
			RepoID:             spec.RepoID,
			QuarantineRecordID: rec.ID,
			TestSpecID:         spec.ID,
			Mode:               in.Mode,
			TriggerReason:      triggerReason,
			Ref:                ref,
			RecoveryCycle:      rec.RecoveryCycle,
			TargetIterations:   targetIter,
			ResolvedPolicy:     resolvedPolicy,
		})
		if err != nil {
			return err
		}

		if hooks != nil {
			if err := s.bumpAndEnqueueCheckRunRefreshTx(ctx, q, tx, tc.OrgID, hooks.CheckRunID, hooks.ActionSummary); err != nil {
				return fmt.Errorf("enqueue check run refresh: %w", err)
			}
		}

		dto = toRerunJobDTO(jobRow)
		return nil
	})
	return dto, err
}

// ListRerunsByQuarantine returns re-run jobs for a quarantine record in the authenticated org.
func (s *Service) ListRerunsByQuarantine(ctx context.Context, recordID uuid.UUID) ([]RerunJobDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return nil, ErrRecordScopeMismatch
	}

	var out []RerunJobDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		meta, err := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    recordID,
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

		rows, err := q.ListRerunJobsByRecord(ctx, sqlcdb.ListRerunJobsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recordID,
			Limit:              50,
		})
		if err != nil {
			return err
		}
		out = make([]RerunJobDTO, 0, len(rows))
		for _, r := range rows {
			out = append(out, toRerunJobDTO(r))
		}
		return nil
	})
	return out, err
}

// GetRerunJob fetches a single re-run job by ID in the authenticated organization.
func (s *Service) GetRerunJob(ctx context.Context, rerunID uuid.UUID) (RerunJobDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return RerunJobDTO{}, tenant.ErrMissingTenantContext
	}

	var dto RerunJobDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetRerunJobByID(ctx, sqlcdb.GetRerunJobByIDParams{
			OrgID: tc.OrgID,
			ID:    rerunID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !tc.AllowsRepo(row.RepoID) {
			return ErrRepoScopeMismatch
		}
		if !tc.AllowsQuarantineRecord(row.QuarantineRecordID) {
			return ErrRecordScopeMismatch
		}
		dto = toRerunJobDTO(row)
		return nil
	})
	return dto, err
}

type createRerunTxParams struct {
	RepoID             uuid.UUID
	QuarantineRecordID uuid.UUID
	TestSpecID         uuid.UUID
	Mode               RerunMode
	TriggerReason      string
	Ref                string
	RecoveryCycle      int32
	TargetIterations   int32
	ResolvedPolicy     policy.ResolvedPolicySnapshot
}

// createRerunInTx inserts rerun_jobs (inside a savepoint so 23505 never aborts an outer
// sweep transaction), writes a rerun.requested domain_event, and atomically enqueues
// DispatchRerunArgs on River via InsertTx within the caller's open WithTenantTx.
func (s *Service) createRerunInTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	tc tenant.Context,
	p createRerunTxParams,
) (sqlcdb.RerunJob, error) {
	if p.Mode == RerunModeHeartbeat || p.Mode == RerunModeBurnIn {
		if _, err := q.GetActiveRerunJobByRecordAndMode(ctx, sqlcdb.GetActiveRerunJobByRecordAndModeParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: p.QuarantineRecordID,
			Mode:               string(p.Mode),
		}); err == nil {
			return sqlcdb.RerunJob{}, ErrActiveRerunExists
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return sqlcdb.RerunJob{}, err
		}
	}

	// Execute INSERT inside a PostgreSQL savepoint so a concurrent 23505 conflict rolls back
	// only this statement and preserves the caller's enclosing transaction (e.g. heartbeat sweep).
	sp, err := tx.Begin(ctx)
	if err != nil {
		return sqlcdb.RerunJob{}, fmt.Errorf("begin rerun insert savepoint: %w", err)
	}
	jobRow, err := sqlcdb.New(sp).CreateRerunJob(ctx, sqlcdb.CreateRerunJobParams{
		OrgID:              tc.OrgID,
		RepoID:             p.RepoID,
		QuarantineRecordID: p.QuarantineRecordID,
		TestSpecID:         p.TestSpecID,
		Mode:               string(p.Mode),
		TriggerReason:      p.TriggerReason,
		Ref:                p.Ref,
		RecoveryCycle:      p.RecoveryCycle,
		TargetIterations:   p.TargetIterations,
		CreatedByActor:     tc.ActorID,
	})
	if err != nil {
		_ = sp.Rollback(ctx)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return sqlcdb.RerunJob{}, ErrActiveRerunExists
		}
		return sqlcdb.RerunJob{}, err
	}
	if err := sp.Commit(ctx); err != nil {
		return sqlcdb.RerunJob{}, fmt.Errorf("release rerun insert savepoint: %w", err)
	}

	eventPayload, err := json.Marshal(map[string]any{
		"rerun_job_id":         jobRow.ID,
		"quarantine_record_id": p.QuarantineRecordID,
		"test_spec_id":         p.TestSpecID,
		"repo_id":              p.RepoID,
		"mode":                 p.Mode,
		"trigger_reason":       p.TriggerReason,
		"ref":                  p.Ref,
		"recovery_cycle":       p.RecoveryCycle,
		"target_iterations":    p.TargetIterations,
		"resolved_policy":      p.ResolvedPolicy,
	})
	if err != nil {
		return sqlcdb.RerunJob{}, err
	}
	if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
		OrgID:       tc.OrgID,
		EventType:   "rerun.requested",
		AggregateID: p.QuarantineRecordID,
		ActorID:     tc.ActorID,
		ActorType:   tc.ActorType,
		Payload:     eventPayload,
	}); err != nil {
		return sqlcdb.RerunJob{}, err
	}

	// Transactional Outbox (Invariant #9): insert River job inside the exact same pgx.Tx.
	// Fails closed with ErrJobQueueUnavailable if no JobInserter is configured.
	if err := s.enqueueTx(ctx, tx, DispatchRerunArgs{
		OrgID:      tc.OrgID,
		RerunJobID: jobRow.ID,
	}, nil); err != nil {
		return sqlcdb.RerunJob{}, fmt.Errorf("enqueue rerun dispatch job: %w", err)
	}

	return jobRow, nil
}

func (s *Service) hasJobInserter() bool {
	s.jobsMu.RLock()
	ins := s.jobs
	s.jobsMu.RUnlock()
	return ins != nil
}

func (s *Service) enqueueTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) error {
	s.jobsMu.RLock()
	ins := s.jobs
	s.jobsMu.RUnlock()
	if ins == nil {
		return ErrJobQueueUnavailable
	}
	_, err := ins.InsertTx(ctx, tx, args, opts)
	return err
}

// transitionRecordSystemTx performs a centralized, validated state transition for both
// quarantine_records and test_specs plus an immutable domain_event inside an open WithTenantTx
// (Invariants #7, #8, #9). Entering CANDIDATE_RECOVERY increments recovery_cycle so
// historical passing Burn-In runs from earlier cycles can never authorize a new cycle.
func transitionRecordSystemTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	jobs JobInserter,
	tc tenant.Context,
	rec sqlcdb.QuarantineRecord,
	spec sqlcdb.TestSpec,
	toState State,
	resolvedPolicy policy.ResolvedPolicySnapshot,
	extra map[string]any,
) (sqlcdb.QuarantineRecord, sqlcdb.TestSpec, error) {
	fromState := State(rec.Status)
	if err := ValidateSystemTransition(fromState, toState); err != nil {
		return rec, spec, err
	}

	now := time.Now().UTC()
	resolvedAt := rec.ResolvedAt
	if IsTerminalRecordState(toState) && resolvedAt == nil {
		resolvedAt = &now
	}
	nextCycle := rec.RecoveryCycle
	if toState == StateCandidateRecovery && fromState != StateCandidateRecovery {
		nextCycle++
	}

	updatedRec, err := q.UpdateQuarantineRecordTransition(ctx, sqlcdb.UpdateQuarantineRecordTransitionParams{
		OrgID:           tc.OrgID,
		ID:              rec.ID,
		Status:          string(toState),
		EnforcementMode: rec.EnforcementMode,
		ReasonSummary:   rec.ReasonSummary,
		OwnerHandle:     rec.OwnerHandle,
		ApprovedByUser:  rec.ApprovedByUser,
		SlaDueAt:        rec.SlaDueAt,
		QuarantinedAt:   rec.QuarantinedAt,
		ResolvedAt:      resolvedAt,
		RecoveryCycle:   nextCycle,
		OwnerSource:     rec.OwnerSource,
		FixPrUrl:        rec.FixPrUrl,
	})
	if err != nil {
		return rec, spec, err
	}

	updatedSpec, err := q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
		OrgID:        tc.OrgID,
		ID:           spec.ID,
		CurrentState: string(toState),
	})
	if err != nil {
		return rec, spec, err
	}
	if IsTerminalRecordState(toState) {
		if err := q.RevokeAgentScopedTokensByRecord(ctx, sqlcdb.RevokeAgentScopedTokensByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
		}); err != nil {
			return rec, spec, err
		}
	}

	payloadMap := map[string]any{
		"quarantine_record_id": rec.ID,
		"test_spec_id":         spec.ID,
		"from_state":           fromState,
		"to_state":             toState,
		"recovery_cycle":       nextCycle,
		"resolved_policy":      resolvedPolicy,
	}
	evTypeOverride := ""
	for k, v := range extra {
		if k == "skip_slack_notify" {
			continue
		}
		if k == "event_type_override" {
			if s, ok := v.(string); ok {
				evTypeOverride = strings.TrimSpace(s)
			}
			continue
		}
		payloadMap[k] = v
	}
	payloadBytes, err := json.Marshal(payloadMap)
	if err != nil {
		return rec, spec, err
	}

	evType := eventTypeForTransition(fromState, toState)
	if evTypeOverride != "" {
		evType = evTypeOverride
	}

	// Expire any lingering PENDING approval requests if a system transition supersedes
	// PROPOSED_UNQUARANTINE (e.g., drift detected) or retires the spec.
	if (fromState == StateProposedUnquarantine && toState == StateDriftDetected) || toState == StateRetired {
		if err := q.ExpirePendingApprovalsByRecord(ctx, sqlcdb.ExpirePendingApprovalsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			DecisionSurface:    "system_ttl",
			DecisionNotes:      fmt.Sprintf("Superseded by system transition %s -> %s", fromState, toState),
		}); err != nil {
			return rec, spec, err
		}
	}
	ev, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
		OrgID:       tc.OrgID,
		EventType:   evType,
		AggregateID: rec.ID,
		ActorID:     tc.ActorID,
		ActorType:   tc.ActorType,
		Payload:     payloadBytes,
	})
	if err != nil {
		return rec, spec, err
	}

	if err := recordAnalyticsLifecycleTransitionTx(ctx, q, tc.OrgID, spec.RepoID, toState, rec.QuarantinedAt, rec.QuarantinedAt, resolvedAt); err != nil {
		return rec, spec, err
	}

	skipSlack, _ := extra["skip_slack_notify"].(bool)
	if !skipSlack || evType == "quarantine.unquarantined" {
		notif := integrationNotificationInput{
			EventType:      evType,
			RecordID:       rec.ID,
			IdempotencyKey: fmt.Sprintf("%s:%s", evType, ev.EventID),
		}
		if rawIncID, ok := extra["drift_incident_id"].(uuid.UUID); ok && rawIncID != uuid.Nil {
			incCopy := rawIncID
			notif.DriftIncidentID = &incCopy
		}
		switch v := extra["llm_verdict"].(type) {
		case string:
			notif.DriftVerdict = v
		case drift.Verdict:
			notif.DriftVerdict = string(v)
		}
		if s, ok := extra["diff_summary"].(string); ok {
			notif.DriftSummary = s
		}
		if err := enqueueIntegrationNotificationsTx(ctx, q, tx, jobs, tc.OrgID, notif); err != nil {
			return rec, spec, err
		}
	}

	return updatedRec, updatedSpec, nil
}

type rerunTally struct {
	PassedTotal           int32
	PassedByVariant       map[string]int32
	Failed                int32
	RunErrorCount         int32
	RunErrorSummary       string
	SawDriftFailure       bool
	SawKnownFailure       bool
	BoundMaskedHits       int32
	BoundResetConsecutive bool
}

func (t *rerunTally) recordCleanPass(variant string) {
	t.PassedTotal++
	if t.PassedByVariant == nil {
		t.PassedByVariant = make(map[string]int32)
	}
	key := strings.TrimSpace(variant)
	t.PassedByVariant[key]++
}

func (t *rerunTally) effectivePassedIterations(specVariantKey string) int32 {
	if t.PassedTotal == 0 {
		return 0
	}
	// For wildcard quarantines (variant = "*"), a single shard runs all Playwright projects
	// (e.g. chromium, firefox, webkit). Credit only the minimum clean-pass count across observed
	// variants in this shard so N projects in 1 repeat never over-credits N iterations!
	if strings.TrimSpace(specVariantKey) == "*" && len(t.PassedByVariant) > 1 {
		var minCount int32
		first := true
		for _, c := range t.PassedByVariant {
			if first || c < minCount {
				minCount = c
				first = false
			}
		}
		return minCount
	}
	return t.PassedTotal
}

// applyRerunIngestionTx tallies clean-pass, failure, and run-error outcomes for an originating
// rerun_job_id, updates rerun_jobs progress/status, and drives centralized state machine
// transitions (e.g. CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE when passed_iterations >= burn_in_runs
// with zero failures and zero run errors) atomically inside the ingest transaction.
func (s *Service) applyRerunIngestionTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	tc tenant.Context,
	rerunJobID uuid.UUID,
	repoRow sqlcdb.Repository,
	resolvedPolicy policy.ResolvedPolicySnapshot,
	githubRunID string,
	tally rerunTally,
) (State, error) {
	if tally.PassedTotal == 0 && tally.Failed == 0 && tally.RunErrorCount == 0 && tally.BoundMaskedHits == 0 && !tally.BoundResetConsecutive {
		return "", nil
	}

	// Non-locking lookup to establish canonical lock order:
	// test_specs FOR UPDATE -> quarantine_records FOR UPDATE -> rerun_jobs FOR UPDATE.
	meta, err := q.GetRerunJobByID(ctx, sqlcdb.GetRerunJobByIDParams{
		OrgID: tc.OrgID,
		ID:    rerunJobID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}

	spec, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
		OrgID: tc.OrgID,
		ID:    meta.TestSpecID,
	})
	if err != nil {
		return "", err
	}

	rec, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
		OrgID: tc.OrgID,
		ID:    meta.QuarantineRecordID,
	})
	if err != nil {
		return "", err
	}

	jobRow, err := q.GetRerunJobByIDForUpdate(ctx, sqlcdb.GetRerunJobByIDForUpdateParams{
		OrgID: tc.OrgID,
		ID:    rerunJobID,
	})
	if err != nil {
		return "", err
	}

	// Apply deferred record-level counters unconditionally AFTER locking spec -> record
	// in canonical order so wildcard bound-rerun ingestion can never deadlock with TransitionQuarantine.
	for i := int32(0); i < tally.BoundMaskedHits; i++ {
		if err := q.IncrementQuarantineMaskedCIHits(ctx, sqlcdb.IncrementQuarantineMaskedCIHitsParams{
			OrgID: tc.OrgID,
			ID:    rec.ID,
		}); err != nil {
			return "", err
		}
	}
	if tally.BoundResetConsecutive {
		if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
			OrgID: tc.OrgID,
			ID:    rec.ID,
		}); err != nil {
			return "", err
		}
	}

	if IsTerminalRerunStatus(RerunStatus(jobRow.Status)) || (tally.PassedTotal == 0 && tally.Failed == 0 && tally.RunErrorCount == 0) {
		return State(spec.CurrentState), nil
	}

	effectivePasses := tally.effectivePassedIterations(spec.VariantKey)
	totalFailures := tally.Failed + tally.RunErrorCount

	newPassed := jobRow.PassedIterations + effectivePasses
	newFailed := jobRow.FailedIterations + totalFailures
	policyRequired := jobRow.TargetIterations
	if RerunMode(jobRow.Mode) == RerunModeBurnIn && int32(resolvedPolicy.Effective.BurnInRuns) > policyRequired {
		policyRequired = int32(resolvedPolicy.Effective.BurnInRuns)
	}

	nextStatus := RerunStatusRunning
	var completedAt *time.Time
	now := time.Now().UTC()
	errMsg := ""

	// Any failure or run-level error fails the rerun immediately and prevents burn-in verification.
	if newFailed > 0 {
		nextStatus = RerunStatusFailed
		completedAt = &now
		if tally.RunErrorCount > 0 {
			errMsg = truncateError(tally.RunErrorSummary, 1000)
		}
	} else if newPassed >= jobRow.TargetIterations {
		// All planned matrix iterations completed cleanly. If burn_in_runs policy was raised
		// while this job was in flight, fail and release the slot so a fresh burn-in at the
		// higher threshold can run rather than wedging RUNNING forever.
		if newPassed < policyRequired {
			nextStatus = RerunStatusFailed
			completedAt = &now
			errMsg = fmt.Sprintf("burn_in_runs policy increased to %d while %d-iteration burn-in was in flight; new burn-in required", policyRequired, jobRow.TargetIterations)
		} else {
			nextStatus = RerunStatusPassed
			completedAt = &now
		}
	}

	jobRow, err = q.UpdateRerunJobProgress(ctx, sqlcdb.UpdateRerunJobProgressParams{
		OrgID:            tc.OrgID,
		ID:               jobRow.ID,
		PassedIterations: newPassed,
		FailedIterations: newFailed,
		Status:           string(nextStatus),
		Column6:          strings.TrimSpace(githubRunID),
		Column7:          errMsg,
		CompletedAt:      completedAt,
	})
	if err != nil {
		return "", err
	}

	// Record terminal rerun completion transitions through the centralized state machine.
	switch RerunMode(jobRow.Mode) {
	case RerunModeBurnIn:
		if rec.ResolvedAt != nil || State(rec.Status) != StateCandidateRecovery || jobRow.RecoveryCycle != rec.RecoveryCycle {
			return State(spec.CurrentState), nil
		}
		switch nextStatus {
		case RerunStatusFailed:
			target := StateQuarantined
			if tally.SawDriftFailure {
				target = StateDriftDetected
			}
			rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, target, resolvedPolicy, map[string]any{
				"rerun_job_id":      jobRow.ID,
				"passed_iterations": newPassed,
				"failed_iterations": newFailed,
				"run_errors":        tally.RunErrorCount,
				"trigger":           "burn_in_failed",
			})
			if err != nil {
				return "", err
			}
			if target == StateQuarantined {
				if err := q.TouchQuarantineHeartbeat(ctx, sqlcdb.TouchQuarantineHeartbeatParams{
					OrgID: tc.OrgID,
					ID:    rec.ID,
				}); err != nil {
					return "", err
				}
			} else {
				if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
					OrgID: tc.OrgID,
					ID:    rec.ID,
				}); err != nil {
					return "", err
				}
			}

		case RerunStatusPassed:
			canAutoUnquarantine := resolvedPolicy.Effective.AutoUnquarantineAfterBurnIn &&
				!spec.HumanLocked &&
				!resolvedPolicy.Effective.AutonomyPaused &&
				!resolvedPolicy.Effective.RequireHumanApproval

			rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateProposedUnquarantine, resolvedPolicy, map[string]any{
				"rerun_job_id":      jobRow.ID,
				"passed_iterations": newPassed,
				"required_burn_in":  policyRequired,
				"trigger":           "burn_in_passed",
				"skip_slack_notify": canAutoUnquarantine && !resolvedPolicy.Effective.ShadowMode,
			})
			if err != nil {
				return "", err
			}

			// Optional policy-driven auto-unquarantine after verified Burn-In passes,
			// strictly respecting per-spec human locks, Pause Autonomy kill-switch, and Shadow Mode.
			if canAutoUnquarantine && !resolvedPolicy.Effective.ShadowMode {
				rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateHealthy, resolvedPolicy, map[string]any{
					"rerun_job_id":      jobRow.ID,
					"passed_iterations": newPassed,
					"auto_unquarantine": true,
					"trigger":           "auto_unquarantine_after_burnin",
				})
				if err != nil {
					return "", err
				}
				if err := q.UpsertAnalyticsDailyAutonomyMetrics(ctx, sqlcdb.UpsertAnalyticsDailyAutonomyMetricsParams{
					OrgID:                      tc.OrgID,
					RepoID:                     spec.RepoID,
					BucketDate:                 pgtype.Date{Time: utcDayFloor(now), Valid: true},
					AutoQuarantinesActivated:   0,
					AutoQuarantinesReverted:    0,
					AutoUnquarantinesCompleted: 1,
				}); err != nil {
					return "", err
				}
			} else {
				if canAutoUnquarantine && resolvedPolicy.Effective.ShadowMode {
					shadowPayload, mErr := json.Marshal(map[string]any{
						"repo_id":              spec.RepoID,
						"quarantine_record_id": rec.ID,
						"test_spec_id":         spec.ID,
						"rerun_job_id":         jobRow.ID,
						"passed_iterations":    newPassed,
						"required_burn_in":     policyRequired,
						"recovery_cycle":       rec.RecoveryCycle,
						"resolved_policy":      resolvedPolicy,
					})
					if mErr != nil {
						return "", mErr
					}
					if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
						OrgID:       tc.OrgID,
						EventType:   "autonomy.shadow.would_unquarantine",
						AggregateID: rec.ID,
						ActorID:     "policy-engine",
						ActorType:   "system",
						Payload:     shadowPayload,
					}); err != nil {
						return "", err
					}
				}
				// Record a unified PENDING UNQUARANTINE_PROPOSAL in approval_requests scoped to this recovery_cycle.
				if _, err := createApprovalRequestTx(
					ctx, q, tx,
					tc.OrgID, spec.RepoID, rec.ID, spec.ID,
					ApprovalTypeUnquarantineProposal,
					tc.ActorID, tc.ActorType,
					rec.RecoveryCycle,
					map[string]any{
						"source":            "burn_in_passed",
						"rerun_job_id":      jobRow.ID,
						"passed_iterations": newPassed,
						"required_burn_in":  policyRequired,
						"recovery_cycle":    rec.RecoveryCycle,
						"human_locked":      spec.HumanLocked,
						"autonomy_paused":   resolvedPolicy.Effective.AutonomyPaused,
						"shadow_mode":       resolvedPolicy.Effective.ShadowMode,
						"resolved_policy":   resolvedPolicy,
					},
					nil,
				); err != nil {
					return "", err
				}
			}
		}

	case RerunModeHeartbeat:
		// Scope heartbeat effects to the same recovery_cycle so a delayed heartbeat from before
		// a recovery round-trip cannot mutate a successor quarantine phase.
		if rec.ResolvedAt != nil || State(rec.Status) != StateQuarantined || jobRow.RecoveryCycle != rec.RecoveryCycle {
			return State(spec.CurrentState), nil
		}
		switch nextStatus {
		case RerunStatusFailed:
			if tally.SawDriftFailure {
				rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateDriftDetected, resolvedPolicy, map[string]any{
					"rerun_job_id": jobRow.ID,
					"trigger":      "heartbeat_drift_detected",
				})
				if err != nil {
					return "", err
				}
				if err := q.ResetQuarantineConsecutivePasses(ctx, sqlcdb.ResetQuarantineConsecutivePassesParams{
					OrgID: tc.OrgID,
					ID:    rec.ID,
				}); err != nil {
					return "", err
				}
			} else {
				if err := q.TouchQuarantineHeartbeat(ctx, sqlcdb.TouchQuarantineHeartbeatParams{
					OrgID: tc.OrgID,
					ID:    rec.ID,
				}); err != nil {
					return "", err
				}
			}

		case RerunStatusPassed:
			passes, err := q.IncrementQuarantineConsecutivePasses(ctx, sqlcdb.IncrementQuarantineConsecutivePassesParams{
				OrgID: tc.OrgID,
				ID:    rec.ID,
			})
			if err != nil {
				return "", err
			}
			// A passing heartbeat on a skip-mode spec (which has no PR signal) or meeting
			// recovery_pass_threshold initiates CANDIDATE_RECOVERY + transactional BURN_IN dispatch.
			if rec.EnforcementMode == policy.ModeSkip || int(passes) >= resolvedPolicy.Effective.RecoveryPassThreshold {
				spec, err = s.triggerRecoveryBurnInTx(ctx, q, tx, tc, rec, spec, repoRow, resolvedPolicy, "heartbeat_passed")
				if err != nil {
					return "", err
				}
			}
		}
	}

	return State(spec.CurrentState), nil
}

// triggerRecoveryBurnInTx transitions QUARANTINED -> CANDIDATE_RECOVERY (incrementing
// recovery_cycle) and atomically creates a BURN_IN rerun_jobs row + River DispatchRerunArgs via InsertTx.
func (s *Service) triggerRecoveryBurnInTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	tc tenant.Context,
	rec sqlcdb.QuarantineRecord,
	spec sqlcdb.TestSpec,
	repoRow sqlcdb.Repository,
	resolvedPolicy policy.ResolvedPolicySnapshot,
	trigger string,
) (sqlcdb.TestSpec, error) {
	rec, spec, err := transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateCandidateRecovery, resolvedPolicy, map[string]any{
		"trigger": trigger,
	})
	if err != nil {
		return spec, err
	}

	// Cancel any stale in-flight BURN_IN jobs from earlier recovery cycles so the
	// active-mode uniqueness index never prevents creating verification work for this cycle.
	if rec.RecoveryCycle > 0 {
		if err := q.CancelStaleActiveBurnInJobs(ctx, sqlcdb.CancelStaleActiveBurnInJobsParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			RecoveryCycle:      rec.RecoveryCycle - 1,
		}); err != nil {
			return spec, err
		}
	}

	ref := strings.TrimSpace(repoRow.DefaultBranch)
	if ref == "" {
		ref = "main"
	}
	_, err = s.createRerunInTx(ctx, q, tx, tc, createRerunTxParams{
		RepoID:             spec.RepoID,
		QuarantineRecordID: rec.ID,
		TestSpecID:         spec.ID,
		Mode:               RerunModeBurnIn,
		TriggerReason:      trigger,
		Ref:                ref,
		RecoveryCycle:      rec.RecoveryCycle,
		TargetIterations:   int32(resolvedPolicy.Effective.BurnInRuns),
		ResolvedPolicy:     resolvedPolicy,
	})
	if err != nil && !errors.Is(err, ErrActiveRerunExists) {
		return spec, err
	}
	return spec, nil
}

func resolveTargetIterations(mode RerunMode, requested *int32, eff policy.EffectivePolicy) (int32, error) {
	if requested == nil {
		if mode == RerunModeBurnIn {
			return int32(eff.BurnInRuns), nil
		}
		return 1, nil
	}
	n := *requested
	if n < policy.MinBurnInRuns || n > policy.MaxBurnInRuns {
		return 0, fmt.Errorf("%w: target_iterations must be between %d and %d", ErrValidation, policy.MinBurnInRuns, policy.MaxBurnInRuns)
	}
	if mode == RerunModeBurnIn && int(n) < eff.BurnInRuns {
		return 0, fmt.Errorf("%w: BURN_IN target_iterations (%d) cannot be less than resolved_policy.burn_in_runs (%d)", ErrValidation, n, eff.BurnInRuns)
	}
	return n, nil
}

func toRerunJobDTO(r sqlcdb.RerunJob) RerunJobDTO {
	var ghRunPtr *string
	if r.GithubWorkflowRunID.Valid {
		s := r.GithubWorkflowRunID.String
		ghRunPtr = &s
	}
	return RerunJobDTO{
		ID:                  r.ID,
		OrgID:               r.OrgID,
		RepoID:              r.RepoID,
		QuarantineRecordID:  r.QuarantineRecordID,
		TestSpecID:          r.TestSpecID,
		Mode:                RerunMode(r.Mode),
		TriggerReason:       r.TriggerReason,
		Ref:                 r.Ref,
		RecoveryCycle:       r.RecoveryCycle,
		TargetIterations:    r.TargetIterations,
		PassedIterations:    r.PassedIterations,
		FailedIterations:    r.FailedIterations,
		GithubWorkflowRunID: ghRunPtr,
		Status:              RerunStatus(r.Status),
		ErrorMessage:        r.ErrorMessage,
		CreatedByActor:      r.CreatedByActor,
		DispatchedAt:        r.DispatchedAt,
		CompletedAt:         r.CompletedAt,
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
	}
}
