package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	ApprovalTypeQuarantineProposal   = "QUARANTINE_PROPOSAL"
	ApprovalTypeUnquarantineProposal = "UNQUARANTINE_PROPOSAL"

	ApprovalDecisionPending  = "PENDING"
	ApprovalDecisionApproved = "APPROVED"
	ApprovalDecisionRejected = "REJECTED"
	ApprovalDecisionExpired  = "EXPIRED"

	JobKindProposalEvaluate    = "proposal.evaluate"
	JobKindProposalExpireSweep = "proposal.expire_sweep"

	maxProposalCandidatePRs = 10
)

// ProposalEvaluateArgs carries tenant-scoped identity for async PR-diff relevance analysis
// and built-in agent quarantine proposal creation (strictly PROPOSED_QUARANTINE + approval_requests).
type ProposalEvaluateArgs struct {
	OrgID           uuid.UUID `json:"org_id" river:"unique"`
	TestSpecID      uuid.UUID `json:"test_spec_id" river:"unique"`
	TestRunResultID uuid.UUID `json:"test_run_result_id" river:"unique"`
}

func (ProposalEvaluateArgs) Kind() string { return JobKindProposalEvaluate }

func (ProposalEvaluateArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 4,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// ProposalExpireSweepArgs triggers a tenant-isolated periodic sweep expiring stale
// PROPOSED_QUARANTINE approval requests past expires_at (PROPOSED_QUARANTINE -> HEALTHY).
type ProposalExpireSweepArgs struct{}

func (ProposalExpireSweepArgs) Kind() string { return JobKindProposalExpireSweep }

func (ProposalExpireSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 3,
	}
}

// ApprovalRequestDTO is the enriched API/domain representation of an approval_requests row.
type ApprovalRequestDTO struct {
	ID                  uuid.UUID       `json:"id"`
	OrgID               uuid.UUID       `json:"org_id"`
	RepoID              uuid.UUID       `json:"repo_id"`
	RepoGithubFullName  string          `json:"repo_github_full_name"`
	QuarantineRecordID  uuid.UUID       `json:"quarantine_record_id"`
	TestSpecID          uuid.UUID       `json:"test_spec_id"`
	RequestType         string          `json:"request_type"`
	ProposedByActor     string          `json:"proposed_by_actor"`
	ProposedByActorType string          `json:"proposed_by_actor_type"`
	RecoveryCycle       int32           `json:"recovery_cycle"`
	EvidencePayload     json.RawMessage `json:"evidence_payload"`
	Decision            string          `json:"decision"`
	DecidedByUser       *string         `json:"decided_by_user"`
	DecisionSurface     string          `json:"decision_surface"`
	DecisionNotes       string          `json:"decision_notes"`
	ExpiresAt           *time.Time      `json:"expires_at"`
	DecidedAt           *time.Time      `json:"decided_at"`
	QuarantineStatus    State           `json:"quarantine_status"`
	EnforcementMode     string          `json:"enforcement_mode"`
	ReasonSummary       string          `json:"reason_summary"`
	OwnerHandle         string          `json:"owner_handle"`
	OwnerTeam           string          `json:"owner_team"`
	TestKey             string          `json:"test_key"`
	Suite               string          `json:"suite"`
	FilePath            string          `json:"file_path"`
	CanonicalName       string          `json:"canonical_name"`
	VariantKey          string          `json:"variant_key"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// ListApprovalsFilter filters GET /api/v1/approvals.
type ListApprovalsFilter struct {
	RepoID      *uuid.UUID
	Decision    string // "PENDING" (default), "APPROVED", "REJECTED", "EXPIRED", or "all"
	RequestType string // "" (all), "QUARANTINE_PROPOSAL", "UNQUARANTINE_PROPOSAL"
	Limit       int32
	Offset      int32
}

// DecideApprovalInput captures POST /api/v1/quarantines/{id}/approvals/{approval_id}.
type DecideApprovalInput struct {
	QuarantineRecordID uuid.UUID
	ApprovalRequestID  uuid.UUID
	Decision           string // "approve" | "reject"
	EnforcementMode    *string
	Notes              string
	Surface            string // "api" (default) | "web" | "slack"
}

// DecideApprovalResponse is returned by POST /api/v1/quarantines/{id}/approvals/{approval_id}.
type DecideApprovalResponse struct {
	Approval ApprovalRequestDTO  `json:"approval"`
	Detail   QuarantineDetailDTO `json:"detail"`
}

// ListApprovals returns tenant-scoped HITL approval requests for the Approvals Inbox.
func (s *Service) ListApprovals(ctx context.Context, f ListApprovalsFilter) ([]ApprovalRequestDTO, error) {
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

	var decisionParam pgtype.Text
	decTrim := strings.TrimSpace(f.Decision)
	if decTrim == "" {
		decisionParam = pgtype.Text{String: ApprovalDecisionPending, Valid: true}
	} else if !strings.EqualFold(decTrim, "all") {
		upper := strings.ToUpper(decTrim)
		switch upper {
		case ApprovalDecisionPending, ApprovalDecisionApproved, ApprovalDecisionRejected, ApprovalDecisionExpired:
			decisionParam = pgtype.Text{String: upper, Valid: true}
		default:
			return nil, fmt.Errorf("%w: invalid decision filter %q", ErrValidation, decTrim)
		}
	}

	var typeParam pgtype.Text
	if rt := strings.TrimSpace(f.RequestType); rt != "" {
		upper := strings.ToUpper(rt)
		switch upper {
		case ApprovalTypeQuarantineProposal, ApprovalTypeUnquarantineProposal:
			typeParam = pgtype.Text{String: upper, Valid: true}
		default:
			return nil, ErrInvalidApprovalRequestType
		}
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var items []ApprovalRequestDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListApprovalRequests(ctx, sqlcdb.ListApprovalRequestsParams{
			OrgID:              tc.OrgID,
			Limit:              limit,
			Offset:             offset,
			RepoID:             repoFilter,
			QuarantineRecordID: tc.QuarantineRecordID,
			Decision:           decisionParam,
			RequestType:        typeParam,
		})
		if err != nil {
			return err
		}
		items = make([]ApprovalRequestDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toApprovalRequestDTOFromList(r))
		}
		return nil
	})
	return items, err
}

// ListApprovalsByQuarantine lists all approval requests (pending and historical) for a quarantine record.
func (s *Service) ListApprovalsByQuarantine(ctx context.Context, recordID uuid.UUID) ([]ApprovalRequestDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return nil, ErrRecordScopeMismatch
	}

	var items []ApprovalRequestDTO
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

		rows, err := q.ListApprovalRequestsByRecord(ctx, sqlcdb.ListApprovalRequestsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recordID,
			Limit:              50,
		})
		if err != nil {
			return err
		}
		items = make([]ApprovalRequestDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toApprovalRequestDTOFromRecordList(r))
		}
		return nil
	})
	return items, err
}

// DecideApprovalRequest resolves a PENDING approval_requests row and executes the
// corresponding centralized state-machine transition atomically inside a single WithTenantTx
// (Invariants #8, #9, #15, #24, #25).
func (s *Service) DecideApprovalRequest(ctx context.Context, in DecideApprovalInput) (DecideApprovalResponse, error) {
	return s.decideApprovalRequestInternal(ctx, in, nil)
}

func (s *Service) decideApprovalRequestInternal(ctx context.Context, in DecideApprovalInput, hooks *checkRunWebhookTxHooks) (DecideApprovalResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DecideApprovalResponse{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(in.QuarantineRecordID) {
		return DecideApprovalResponse{}, ErrRecordScopeMismatch
	}

	// Hard Invariant #15: ONLY human principals (actor_type == 'user') with quarantine:approve
	// scope may approve or reject HITL approval requests — NEVER agents or CI principals.
	if err := ValidateApprovalAuthority(tc, "decide approval request"); err != nil {
		return DecideApprovalResponse{}, err
	}

	action := strings.ToLower(strings.TrimSpace(in.Decision))
	var dbDecision string
	switch action {
	case "approve":
		dbDecision = ApprovalDecisionApproved
	case "reject":
		dbDecision = ApprovalDecisionRejected
	default:
		return DecideApprovalResponse{}, ErrInvalidApprovalDecision
	}

	surface := strings.ToLower(strings.TrimSpace(in.Surface))
	if surface == "" {
		surface = "api"
	}
	switch surface {
	case "api", "web":
	case DecisionSurfaceGitHubCheckRun:
		if hooks == nil {
			return DecideApprovalResponse{}, fmt.Errorf("%w: surface must be api or web", ErrValidation)
		}
	default:
		return DecideApprovalResponse{}, fmt.Errorf("%w: surface must be api or web", ErrValidation)
	}

	if in.EnforcementMode != nil {
		m := strings.TrimSpace(*in.EnforcementMode)
		if m != policy.ModeSoftFail && m != policy.ModeSkip {
			return DecideApprovalResponse{}, ErrInvalidEnforcementMode
		}
	}

	notes := truncateError(strings.TrimSpace(in.Notes), 2000)

	var resp DecideApprovalResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// 1. Non-locking metadata lookup for repo scope check and canonical lock ordering.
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

		// Canonical lock order (Invariant #25):
		// repositories FOR NO KEY UPDATE (when activating budget) -> test_specs -> quarantine_records -> approval_requests.
		if dbDecision == ApprovalDecisionApproved {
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
			ID:    in.QuarantineRecordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		approval, err := q.GetApprovalRequestByIDForUpdate(ctx, sqlcdb.GetApprovalRequestByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.ApprovalRequestID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if approval.QuarantineRecordID != rec.ID || approval.TestSpecID != spec.ID {
			return ErrNotFound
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
		if approval.Decision != ApprovalDecisionPending {
			return ErrApprovalRequestAlreadyDecided
		}

		now := time.Now().UTC()
		if approval.ExpiresAt != nil && !now.Before(*approval.ExpiresAt) {
			return ErrApprovalRequestExpired
		}
		if rec.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}

		var expectedFrom, targetState State
		switch approval.RequestType {
		case ApprovalTypeQuarantineProposal:
			expectedFrom = StateProposedQuarantine
			if dbDecision == ApprovalDecisionApproved {
				targetState = StateQuarantined
			} else {
				targetState = StateHealthy
			}
		case ApprovalTypeUnquarantineProposal:
			expectedFrom = StateProposedUnquarantine
			if approval.RecoveryCycle != rec.RecoveryCycle {
				return fmt.Errorf("%w: approval recovery_cycle %d does not match active cycle %d",
					ErrInvalidTransition, approval.RecoveryCycle, rec.RecoveryCycle)
			}
			if dbDecision == ApprovalDecisionApproved {
				targetState = StateHealthy
			} else {
				targetState = StateQuarantined
			}
		default:
			return ErrInvalidApprovalRequestType
		}

		fromState := State(rec.Status)
		if fromState != expectedFrom {
			return fmt.Errorf("%w: expected record in state %s (current=%s)", ErrInvalidTransition, expectedFrom, fromState)
		}
		if err := ValidateTransition(fromState, targetState, tc); err != nil {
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

		// Enforce repository quarantine budget when activating PROPOSED_QUARANTINE -> QUARANTINED.
		if targetState == StateQuarantined && !IsActiveQuarantineState(fromState) {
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
		if in.EnforcementMode != nil && approval.RequestType == ApprovalTypeQuarantineProposal && dbDecision == ApprovalDecisionApproved {
			nextMode = strings.TrimSpace(*in.EnforcementMode)
		}

		approvedBy := rec.ApprovedByUser
		quarantinedAt := rec.QuarantinedAt
		slaDueAt := rec.SlaDueAt
		resolvedAt := rec.ResolvedAt

		if targetState == StateQuarantined && quarantinedAt == nil {
			quarantinedAt = &now
			due := now.Add(time.Duration(resolvedPolicy.Effective.SLADays) * 24 * time.Hour)
			slaDueAt = &due
		}
		if targetState == StateQuarantined && !approvedBy.Valid {
			approvedBy = pgtype.Text{String: tc.ActorID, Valid: true}
		}
		if IsTerminalRecordState(targetState) {
			resolvedAt = &now
		}

		if _, err := q.UpdateQuarantineRecordTransition(ctx, sqlcdb.UpdateQuarantineRecordTransitionParams{
			OrgID:           tc.OrgID,
			ID:              rec.ID,
			Status:          string(targetState),
			EnforcementMode: nextMode,
			ReasonSummary:   rec.ReasonSummary,
			OwnerHandle:     rec.OwnerHandle,
			ApprovedByUser:  approvedBy,
			SlaDueAt:        slaDueAt,
			QuarantinedAt:   quarantinedAt,
			ResolvedAt:      resolvedAt,
			RecoveryCycle:   rec.RecoveryCycle,
			OwnerSource:     rec.OwnerSource,
			FixPrUrl:        rec.FixPrUrl,
		}); err != nil {
			return err
		}

		if _, err := q.UpdateTestSpecState(ctx, sqlcdb.UpdateTestSpecStateParams{
			OrgID:        tc.OrgID,
			ID:           spec.ID,
			CurrentState: string(targetState),
		}); err != nil {
			return err
		}
		if IsTerminalRecordState(targetState) {
			if err := q.RevokeAgentScopedTokensByRecord(ctx, sqlcdb.RevokeAgentScopedTokensByRecordParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
			}); err != nil {
				return err
			}
		}

		if _, err := q.DecideApprovalRequest(ctx, sqlcdb.DecideApprovalRequestParams{
			OrgID:           tc.OrgID,
			ID:              approval.ID,
			Decision:        dbDecision,
			DecidedByUser:   pgtype.Text{String: tc.ActorID, Valid: true},
			DecisionSurface: surface,
			DecisionNotes:   notes,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrApprovalRequestAlreadyDecided
			}
			return err
		}

		// Record human override cooldown on rejected quarantine proposals and log Layer 3
		// human-agreement feedback against originating pr_relevance_judge LLM calls.
		if approval.RequestType == ApprovalTypeQuarantineProposal {
			if dbDecision == ApprovalDecisionRejected {
				var cooldownUntil *time.Time
				if resolvedPolicy.Effective.ReproposeCooldownHours > 0 {
					cd := now.Add(time.Duration(resolvedPolicy.Effective.ReproposeCooldownHours) * time.Hour)
					cooldownUntil = &cd
				}
				overrideReason := notes
				if overrideReason == "" {
					overrideReason = "Rejected by human reviewer"
				}
				if err := q.SetTestSpecReproposeCooldown(ctx, sqlcdb.SetTestSpecReproposeCooldownParams{
					OrgID:                   tc.OrgID,
					ID:                      spec.ID,
					ReproposeCooldownUntil:  cooldownUntil,
					LastHumanOverrideReason: overrideReason,
					LastHumanOverrideBy:     pgtype.Text{String: tc.ActorID, Valid: true},
				}); err != nil {
					return err
				}
			}
			fbDecision := "approved"
			if dbDecision == ApprovalDecisionRejected {
				fbDecision = "rejected"
			}
			if err := recordProposalHumanFeedbackTx(ctx, q, tc.OrgID, spec.RepoID, rec, spec.ID, fbDecision, surface, notes, tc.ActorID); err != nil {
				return err
			}
		}

		evType := eventTypeForTransition(fromState, targetState)
		payload, err := json.Marshal(map[string]any{
			"quarantine_record_id": rec.ID,
			"test_spec_id":         spec.ID,
			"approval_request_id":  approval.ID,
			"request_type":         approval.RequestType,
			"decision":             dbDecision,
			"decision_surface":     surface,
			"decision_notes":       notes,
			"from_state":           fromState,
			"to_state":             targetState,
			"enforcement_mode":     nextMode,
			"resolved_policy":      resolvedPolicy,
		})
		if err != nil {
			return err
		}
		ev, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   evType,
			AggregateID: rec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		if err != nil {
			return err
		}

		if err := recordAnalyticsLifecycleTransitionTx(ctx, q, tc.OrgID, spec.RepoID, targetState, rec.QuarantinedAt, quarantinedAt, resolvedAt); err != nil {
			return err
		}

		if err := enqueueIntegrationNotificationsTx(ctx, q, tx, s.jobInserter(), tc.OrgID, integrationNotificationInput{
			EventType:      evType,
			RecordID:       rec.ID,
			IdempotencyKey: fmt.Sprintf("%s:%s", evType, ev.EventID),
		}); err != nil {
			return err
		}

		if targetState == StateQuarantined && strings.TrimSpace(rec.OwnerHandle) == "" && s.hasJobInserter() && github.OwnershipClientConfigured(s.ownershipClient()) {
			if err := s.enqueueTx(ctx, tx, ResolveOwnershipArgs{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				Force:              false,
			}, nil); err != nil {
				return fmt.Errorf("enqueue ownership resolve job: %w", err)
			}
		}

		if hooks != nil {
			if err := s.bumpAndEnqueueCheckRunRefreshTx(ctx, q, tx, tc.OrgID, hooks.CheckRunID, hooks.ActionSummary); err != nil {
				return fmt.Errorf("enqueue check run refresh: %w", err)
			}
		}

		approvalRow, err := q.GetApprovalRequestDetailByID(ctx, sqlcdb.GetApprovalRequestDetailByIDParams{
			OrgID: tc.OrgID,
			ID:    approval.ID,
		})
		if err != nil {
			return err
		}
		detail, err := loadQuarantineDetailTx(ctx, q, tc.OrgID, rec.ID, true)
		if err != nil {
			return err
		}
		resp = DecideApprovalResponse{
			Approval: toApprovalRequestDTOFromDetail(approvalRow),
			Detail:   detail,
		}
		return nil
	})
	return resp, err
}

func createApprovalRequestTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	orgID, repoID, recordID, specID uuid.UUID,
	requestType string,
	actorID, actorType string,
	recoveryCycle int32,
	evidence any,
	expiresAt *time.Time,
) (sqlcdb.ApprovalRequest, error) {
	evBytes := []byte("{}")
	if evidence != nil {
		b, err := json.Marshal(evidence)
		if err != nil {
			return sqlcdb.ApprovalRequest{}, err
		}
		evBytes = b
	}
	if strings.TrimSpace(actorType) == "" {
		actorType = "system"
	}

	// Before creating a new UNQUARANTINE_PROPOSAL for a newer recovery_cycle, expire any
	// orphaned PENDING UNQUARANTINE_PROPOSAL rows from earlier cycles (e.g., left behind by
	// a mixed-rollout base server) so uq_approval_requests_pending_per_record_type never blocks
	// the new cycle's proposal.
	if requestType == ApprovalTypeUnquarantineProposal && recoveryCycle > 0 {
		if err := q.ExpireSupersededUnquarantineApprovals(ctx, sqlcdb.ExpireSupersededUnquarantineApprovalsParams{
			OrgID:              orgID,
			QuarantineRecordID: recordID,
			RecoveryCycle:      recoveryCycle,
		}); err != nil {
			return sqlcdb.ApprovalRequest{}, err
		}
	}

	// Execute inside a savepoint so a concurrent 23505 on uq_approval_requests_pending_per_record_type
	// never aborts an enclosing transaction.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return sqlcdb.ApprovalRequest{}, err
	}
	row, err := sqlcdb.New(sp).CreateApprovalRequest(ctx, sqlcdb.CreateApprovalRequestParams{
		OrgID:               orgID,
		RepoID:              repoID,
		QuarantineRecordID:  recordID,
		TestSpecID:          specID,
		RequestType:         requestType,
		ProposedByActor:     actorID,
		ProposedByActorType: actorType,
		RecoveryCycle:       recoveryCycle,
		EvidencePayload:     evBytes,
		ExpiresAt:           expiresAt,
	})
	if err != nil {
		_ = sp.Rollback(ctx)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return sqlcdb.ApprovalRequest{}, nil
		}
		return sqlcdb.ApprovalRequest{}, err
	}
	if err := sp.Commit(ctx); err != nil {
		return sqlcdb.ApprovalRequest{}, err
	}
	return row, nil
}

// ProposalEvaluateWorker performs async PR-diff relevance analysis and built-in agent
// quarantine proposals in 3 strict phases:
//  1. Short WithTenantTx read (FORCE RLS) verifying HEALTHY state, repeated cross-PR noise,
//     budget availability, and CWE-862 GitHub installation binding.
//  2. Outbound GitHub PR files fetch + pure-Go deterministic overlap guardrail (Invariant #17)
//     + optional semantic RelevanceJudge strictly OUTSIDE any open DB transaction (Invariant #12).
//     If deterministic file/stack overlap fires (or diff is truncated/unavailable), the LLM
//     RelevanceJudge is NEVER called.
//  3. Short WithTenantTx write either recording proposal.suppressed OR transitioning
//     HEALTHY -> PROPOSED_QUARANTINE as actor_type="agent" + inserting PENDING approval_requests
//     + enqueuing Slack approval card atomically (Invariants #8, #9, #15).
type ProposalEvaluateWorker struct {
	river.WorkerDefaults[ProposalEvaluateArgs]
	pool     *pgxpool.Pool
	svc      *Service
	prClient github.PullRequestClient
	judge    relevance.RelevanceJudge
	logger   *slog.Logger
}

// NewProposalEvaluateWorker constructs a ProposalEvaluateWorker for River registration or
// deterministic in-process execution (e.g., local dev seeding).
func NewProposalEvaluateWorker(
	pool *pgxpool.Pool,
	svc *Service,
	prClient github.PullRequestClient,
	judge relevance.RelevanceJudge,
	logger *slog.Logger,
) *ProposalEvaluateWorker {
	if logger == nil {
		logger = slog.Default()
	}
	if prClient == nil {
		prClient = github.UnconfiguredPullRequestClient{Logger: logger}
	}
	if judge == nil {
		judge = relevance.UnconfiguredRelevanceJudge{}
	}
	return &ProposalEvaluateWorker{
		pool:     pool,
		svc:      svc,
		prClient: prClient,
		judge:    judge,
		logger:   logger,
	}
}

type evaluatedPRDiffEvidence struct {
	PRNumber              int32    `json:"pr_number"`
	VerifiedCommitSHA     string   `json:"verified_commit_sha,omitempty"`
	CheckedFiles          []string `json:"checked_files"`
	HasOverlap            bool     `json:"has_overlap"`
	SpecOverlap           bool     `json:"spec_overlap"`
	StackOverlap          bool     `json:"stack_overlap"`
	StackTruncated        bool     `json:"stack_truncated,omitempty"`
	EmptyDiff             bool     `json:"empty_diff,omitempty"`
	OverlappingSpecFiles  []string `json:"overlapping_spec_files,omitempty"`
	OverlappingStackFiles []string `json:"overlapping_stack_files,omitempty"`
	DiffError             string   `json:"diff_error,omitempty"`
}

type cleanPRRecord struct {
	PRNumber  int32
	CreatedAt time.Time
	Failure   fingerprint.FailureInput
}

var (
	errPRRevisionUnverified = errors.New("pull request failure has no commit_sha to bind PR diff")
	errPRRevisionMismatch   = errors.New("pull request head/merge revision no longer matches failing commit_sha")
)

func matchesPRRevision(commitSHA string, info github.PullRequestInfo) bool {
	sha := strings.TrimSpace(commitSHA)
	if sha == "" {
		return false
	}
	if info.HeadSHA != "" && strings.EqualFold(sha, info.HeadSHA) {
		return true
	}
	if info.MergeCommitSHA != "" && strings.EqualFold(sha, info.MergeCommitSHA) {
		return true
	}
	return false
}

// fetchVerifiedPRFiles binds GitHub's /pulls/{pr}/files response to the exact commit_sha
// that failed CI by verifying PR head/merge revision BEFORE and AFTER file pagination,
// failing closed if the PR changed between failure ingestion and evaluation.
func fetchVerifiedPRFiles(
	ctx context.Context,
	prClient github.PullRequestClient,
	req github.PullRequestFilesRequest,
	expectedCommitSHA string,
) ([]github.PullRequestFile, string, error) {
	sha := strings.TrimSpace(expectedCommitSHA)
	if sha == "" {
		return nil, "", errPRRevisionUnverified
	}
	beforeInfo, err := prClient.GetPullRequest(ctx, req)
	if err != nil {
		return nil, "", err
	}
	if !matchesPRRevision(sha, beforeInfo) {
		return nil, "", errPRRevisionMismatch
	}
	files, err := prClient.ListPullRequestFiles(ctx, req)
	if err != nil {
		return nil, "", err
	}
	afterInfo, err := prClient.GetPullRequest(ctx, req)
	if err != nil {
		return nil, "", err
	}
	if afterInfo.HeadSHA != beforeInfo.HeadSHA ||
		afterInfo.MergeCommitSHA != beforeInfo.MergeCommitSHA ||
		!matchesPRRevision(sha, afterInfo) {
		return nil, "", errPRRevisionMismatch
	}
	return files, sha, nil
}

func (w *ProposalEvaluateWorker) Work(ctx context.Context, job *river.Job[ProposalEvaluateArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.TestSpecID == uuid.Nil || job.Args.TestRunResultID == uuid.Nil {
		return river.JobCancel(errors.New("proposal.evaluate requires non-nil org_id, test_spec_id, and test_run_result_id"))
	}

	agentTC := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "agent:proposal-worker",
		ActorType: tenant.ActorTypeAgent,
		Scopes:    []string{ScopeQuarantinePropose},
	}
	tenantCtx := tenant.WithContext(ctx, agentTC)

	// Phase 1: Short tenant-scoped read transaction (FORCE ROW LEVEL SECURITY).
	var (
		evalCtx        sqlcdb.GetProposalEvaluationContextRow
		snap           policy.ResolvedPolicySnapshot
		prFailures     []sqlcdb.ListRecentDistinctPRFailuresForSpecHashRow
		pathPrefixes   []string
		minRequiredPRs int
		maxTargetPRs   int
		windowHours    int
		skipWork       bool
		suppressNow    string
	)
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var rErr error
		evalCtx, rErr = q.GetProposalEvaluationContext(tenantCtx, sqlcdb.GetProposalEvaluationContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.TestRunResultID,
		})
		if rErr != nil {
			return rErr
		}
		if evalCtx.TestSpecID != job.Args.TestSpecID {
			return pgx.ErrNoRows
		}
		if evalCtx.RunType != "ci" || !evalCtx.PrNumber.Valid || evalCtx.PrNumber.Int32 <= 0 {
			skipWork = true
			return nil
		}
		if evalCtx.EffectiveOutcome != EffectiveUnquarantinedFailure || !evalCtx.StructuralHash.Valid || strings.TrimSpace(evalCtx.StructuralHash.String) == "" {
			skipWork = true
			return nil
		}
		if State(evalCtx.SpecCurrentState) != StateHealthy {
			skipWork = true
			return nil
		}
		if _, aErr := q.GetActiveQuarantineBySpecID(tenantCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      job.Args.OrgID,
			TestSpecID: evalCtx.TestSpecID,
		}); aErr == nil {
			skipWork = true
			return nil
		} else if !errors.Is(aErr, pgx.ErrNoRows) {
			return aErr
		}

		snap, _, rErr = resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, evalCtx.RepoID, &policy.SpecMatchContext{
			FilePath: evalCtx.FilePath,
			Suite:    evalCtx.Suite,
			Variant:  evalCtx.VariantKey,
		})
		if rErr != nil {
			return rErr
		}
		if !snap.Effective.AutoProposeEnabled && snap.Effective.AutoQuarantineMode != policy.AutoQuarantineModeSoftFail {
			skipWork = true
			return nil
		}
		if evalCtx.SpecReproposeCooldownUntil != nil && time.Now().UTC().Before(*evalCtx.SpecReproposeCooldownUntil) {
			suppressNow = "repropose_cooldown_active"
			return nil
		}

		// Check repository active quarantine budget before making external calls.
		activeCount, cErr := q.CountActiveQuarantinesByRepo(tenantCtx, sqlcdb.CountActiveQuarantinesByRepoParams{
			OrgID:  job.Args.OrgID,
			RepoID: evalCtx.RepoID,
		})
		if cErr != nil {
			return cErr
		}
		if int(activeCount) >= snap.Effective.MaxQuarantinedSpecs {
			suppressNow = "budget_exceeded"
			return nil
		}

		wantAutoSoftFail := snap.Effective.AutoQuarantineMode == policy.AutoQuarantineModeSoftFail &&
			!evalCtx.SpecHumanLocked &&
			!snap.Effective.AutonomyPaused &&
			!snap.Effective.RequireHumanApproval &&
			snap.Effective.AllowAutoQuarantine
		if wantAutoSoftFail && snap.Effective.AutoProposeEnabled {
			minRequiredPRs = min(snap.Effective.AutoQuarantineMinDistinctPRs, snap.Effective.AutoProposeMinDistinctPRs)
			maxTargetPRs = max(snap.Effective.AutoQuarantineMinDistinctPRs, snap.Effective.AutoProposeMinDistinctPRs)
			windowHours = max(snap.Effective.AutoQuarantineWindowHours, snap.Effective.AutoProposeWindowHours)
		} else if wantAutoSoftFail {
			minRequiredPRs = snap.Effective.AutoQuarantineMinDistinctPRs
			maxTargetPRs = snap.Effective.AutoQuarantineMinDistinctPRs
			windowHours = snap.Effective.AutoQuarantineWindowHours
		} else {
			minRequiredPRs = snap.Effective.AutoProposeMinDistinctPRs
			maxTargetPRs = snap.Effective.AutoProposeMinDistinctPRs
			windowHours = snap.Effective.AutoProposeWindowHours
		}

		candidateLimit := maxTargetPRs * 2
		if candidateLimit < maxProposalCandidatePRs {
			candidateLimit = maxProposalCandidatePRs
		}
		if candidateLimit > 40 {
			candidateLimit = 40
		}

		windowStart := time.Now().UTC().Add(-time.Duration(windowHours) * time.Hour)
		// Do not count or evaluate a triggering failure that has already aged out of the window.
		if evalCtx.ResultCreatedAt.Before(windowStart) {
			skipWork = true
			return nil
		}
		prFailures, rErr = q.ListRecentDistinctPRFailuresForSpecHash(tenantCtx, sqlcdb.ListRecentDistinctPRFailuresForSpecHashParams{
			OrgID:          job.Args.OrgID,
			TestSpecID:     evalCtx.TestSpecID,
			StructuralHash: evalCtx.StructuralHash,
			CreatedAt:      windowStart,
			Limit:          int32(candidateLimit),
		})
		if rErr != nil {
			return rErr
		}
		if len(prFailures) < minRequiredPRs {
			skipWork = true
			return nil
		}

		// Load optional path_prefixes from org github integration settings for accurate spec matching.
		if ghCfg, gErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderGitHub,
		}); gErr == nil {
			var ghSettings GitHubWebhookSettings
			if json.Unmarshal(ghCfg.Settings, &ghSettings) == nil {
				pathPrefixes = ghSettings.PathPrefixes
			}
		} else if !errors.Is(gErr, pgx.ErrNoRows) {
			return gErr
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return river.JobCancel(fmt.Errorf("proposal context not found in org %s", job.Args.OrgID))
		}
		return err
	}
	if skipWork {
		return nil
	}
	if suppressNow != "" {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, suppressNow, nil, nil)
	}

	prClient := w.prClient
	if prClient == nil {
		prClient = github.UnconfiguredPullRequestClient{Logger: w.logger}
	}
	if !github.PullRequestClientConfigured(prClient) {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_diff_unconfigured", nil, nil)
	}

	// Defense-in-depth CWE-862 installation verification BEFORE calling GitHub.
	if err := verifyProposalPRInstallationBinding(prClient, evalCtx); err != nil {
		if dbErr := w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "github_installation_unauthorized", nil, nil); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(err)
	}

	// Phase 2: Outbound revision-verified PR-diff fetch + deterministic guardrail + optional semantic check
	// strictly OUTSIDE any database transaction (Invariants #12, #17, #23).
	triggerPR := evalCtx.PrNumber.Int32
	triggerFiles, triggerVerifiedSHA, fetchErr := fetchVerifiedPRFiles(ctx, prClient, github.PullRequestFilesRequest{
		OrgID:          job.Args.OrgID,
		InstallationID: evalCtx.GithubInstallationID.Int64,
		RepoFullName:   evalCtx.GithubFullName,
		PRNumber:       triggerPR,
	}, evalCtx.CommitSha)
	if fetchErr != nil {
		if ctx.Err() != nil {
			return fetchErr
		}
		switch {
		case errors.Is(fetchErr, errPRRevisionUnverified):
			return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_revision_unverified", []evaluatedPRDiffEvidence{{
				PRNumber:  triggerPR,
				DiffError: "pr_revision_unverified",
			}}, nil)
		case errors.Is(fetchErr, errPRRevisionMismatch):
			return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_revision_mismatch", []evaluatedPRDiffEvidence{{
				PRNumber:  triggerPR,
				DiffError: "pr_revision_mismatch",
			}}, nil)
		case errors.Is(fetchErr, github.ErrPRFileListTruncated):
			return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_diff_truncated", []evaluatedPRDiffEvidence{{
				PRNumber:  triggerPR,
				DiffError: "pr_diff_truncated",
			}}, nil)
		}
		if github.IsRetryable(fetchErr) && job.Attempt < job.MaxAttempts {
			return fetchErr
		}
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_diff_unavailable", []evaluatedPRDiffEvidence{{
			PRNumber:  triggerPR,
			DiffError: "pr_diff_unavailable",
		}}, nil)
	}

	triggerOverlap := relevance.EvaluateDeterministicOverlap(
		evalCtx.FilePath,
		pathPrefixes,
		[]string{evalCtx.StackTrace, evalCtx.ErrorMessage},
		triggerFiles,
	)
	triggerEvidence := evaluatedPRDiffEvidence{
		PRNumber:              triggerPR,
		VerifiedCommitSHA:     triggerVerifiedSHA,
		CheckedFiles:          triggerOverlap.CheckedPRFiles,
		HasOverlap:            triggerOverlap.HasOverlap,
		SpecOverlap:           triggerOverlap.SpecOverlap,
		StackOverlap:          triggerOverlap.StackOverlap,
		StackTruncated:        triggerOverlap.StackTruncated,
		EmptyDiff:             triggerOverlap.EmptyDiff,
		OverlappingSpecFiles:  triggerOverlap.OverlappingSpecFiles,
		OverlappingStackFiles: triggerOverlap.OverlappingStackFiles,
	}

	// Hard Guardrail (Invariant #17): if the triggering PR modifies the failing spec or any
	// in-repo stack frame (or has an empty diff or truncated stack analysis), SUPPRESS
	// deterministically BEFORE calling any LLM.
	if triggerOverlap.EmptyDiff {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_diff_empty", []evaluatedPRDiffEvidence{triggerEvidence}, nil)
	}
	if triggerOverlap.HasOverlap {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "deterministic_pr_diff_overlap", []evaluatedPRDiffEvidence{triggerEvidence}, nil)
	}
	if triggerOverlap.StackTruncated {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "stack_analysis_truncated", []evaluatedPRDiffEvidence{triggerEvidence}, nil)
	}

	// Compute Stage 1 normalized fingerprint locally under active repo rules before counting
	// historical PR failures so any policy rule change (e.g. removing a scrubber) never groups
	// distinct failures under a stale historical hash.
	triggerRawInput := fingerprint.FailureInput{
		ErrorType:     evalCtx.ErrorType,
		ErrorMessage:  evalCtx.ErrorMessage,
		StackTrace:    evalCtx.StackTrace,
		FailedLocator: evalCtx.FailedLocator,
	}
	readCompiledFP, _ := fingerprint.CompileStage1Options(snap.Effective.FingerprintOptions())
	fp := fingerprint.ComputeStage1WithCompiled(triggerRawInput, readCompiledFP)

	// Verify enough OTHER distinct failing PRs also have revision-verified zero deterministic overlap
	// AND match the trigger's current Stage 1 fingerprint under active rules so a single regression PR
	// + 1 unrelated PR (or failures split by a rule change) never reach auto_propose_min_distinct_prs.
	evaluatedPRs := []evaluatedPRDiffEvidence{triggerEvidence}
	cleanPRRecords := []cleanPRRecord{{
		PRNumber:  triggerPR,
		CreatedAt: evalCtx.ResultCreatedAt,
		Failure:   triggerRawInput,
	}}

	for _, prFail := range prFailures {
		if prFail.PrNumber == triggerPR {
			continue
		}
		if len(cleanPRRecords) >= maxTargetPRs {
			break
		}
		otherRawInput := fingerprint.FailureInput{
			ErrorType:     prFail.ErrorType,
			ErrorMessage:  prFail.ErrorMessage,
			StackTrace:    prFail.StackTrace,
			FailedLocator: prFail.FailedLocator,
		}
		if hasFailureSignal(otherRawInput) && hasFailureSignal(triggerRawInput) {
			otherFP := fingerprint.ComputeStage1WithCompiled(otherRawInput, readCompiledFP)
			if otherFP.StructuralHash != fp.StructuralHash {
				continue
			}
		}
		otherFiles, otherVerifiedSHA, otherErr := fetchVerifiedPRFiles(ctx, prClient, github.PullRequestFilesRequest{
			OrgID:          job.Args.OrgID,
			InstallationID: evalCtx.GithubInstallationID.Int64,
			RepoFullName:   evalCtx.GithubFullName,
			PRNumber:       prFail.PrNumber,
		}, prFail.CommitSha)
		if otherErr != nil {
			if ctx.Err() != nil {
				return otherErr
			}
			errTag := "pr_diff_unavailable"
			switch {
			case errors.Is(otherErr, errPRRevisionUnverified):
				errTag = "pr_revision_unverified"
			case errors.Is(otherErr, errPRRevisionMismatch):
				errTag = "pr_revision_mismatch"
			case errors.Is(otherErr, github.ErrPRFileListTruncated):
				errTag = "pr_diff_truncated"
			default:
				if github.IsRetryable(otherErr) && job.Attempt < job.MaxAttempts {
					return otherErr
				}
			}
			evaluatedPRs = append(evaluatedPRs, evaluatedPRDiffEvidence{
				PRNumber:  prFail.PrNumber,
				DiffError: errTag,
			})
			continue
		}

		otherOverlap := relevance.EvaluateDeterministicOverlap(
			evalCtx.FilePath,
			pathPrefixes,
			[]string{prFail.StackTrace, prFail.ErrorMessage},
			otherFiles,
		)
		evaluatedPRs = append(evaluatedPRs, evaluatedPRDiffEvidence{
			PRNumber:              prFail.PrNumber,
			VerifiedCommitSHA:     otherVerifiedSHA,
			CheckedFiles:          otherOverlap.CheckedPRFiles,
			HasOverlap:            otherOverlap.HasOverlap,
			SpecOverlap:           otherOverlap.SpecOverlap,
			StackOverlap:          otherOverlap.StackOverlap,
			StackTruncated:        otherOverlap.StackTruncated,
			EmptyDiff:             otherOverlap.EmptyDiff,
			OverlappingSpecFiles:  otherOverlap.OverlappingSpecFiles,
			OverlappingStackFiles: otherOverlap.OverlappingStackFiles,
		})
		if !otherOverlap.EmptyDiff && !otherOverlap.HasOverlap && !otherOverlap.StackTruncated {
			cleanPRRecords = append(cleanPRRecords, cleanPRRecord{
				PRNumber:  prFail.PrNumber,
				CreatedAt: prFail.CreatedAt,
				Failure:   otherRawInput,
			})
		}
	}

	if len(cleanPRRecords) < minRequiredPRs {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "insufficient_unrelated_prs", evaluatedPRs, nil)
	}

	// Step 2b: Optional Semantic Relevance Judge — invoked ONLY AFTER deterministic overlap == false
	// across >= requiredPRs distinct revision-verified PRs (Invariant #17).
	semanticEvidence := map[string]any{
		"status": "unconfigured",
	}
	semanticEvaluated := false
	semanticConfidence := 0.0
	var relevanceUsageEventID *uuid.UUID
	if relevance.RelevanceJudgeConfigured(w.judge) {
		repoIDForTel := evalCtx.RepoID
		specIDForTel := evalCtx.TestSpecID
		llmBlocked := false
		blockReason := ""
		if w.svc != nil {
			cbRes, cbErr := w.svc.CheckLLMBudgetAndCircuitBreaker(tenantCtx, &repoIDForTel)
			if cbErr != nil {
				if w.logger != nil {
					w.logger.Warn("AI budget circuit-breaker check failed in proposal worker", "org_id", job.Args.OrgID, "error", cbErr)
				}
			} else if !cbRes.Allowed {
				llmBlocked = true
				blockReason = cbRes.Reason
			}
		}
		if llmBlocked {
			// Fail closed consistently with semantic_judge_unavailable when a semantic judge is configured
			// and circuit-broken; CI ingestion remains 100% unaffected (Invariants #11/#12/#17).
			semanticEvidence = map[string]any{
				"status": "circuit_broken",
				"reason": blockReason,
				"model":  w.judge.Model(),
			}
			if w.svc != nil {
				if telErr := w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
					RepoID:        &repoIDForTel,
					TestSpecID:    &specIDForTel,
					Provider:      "circuit_breaker",
					Model:         w.judge.Model(),
					Operation:     "pr_relevance_judge",
					RetryAttempt:  job.Attempt,
					ErrorCode:     blockReason,
					CircuitBroken: true,
				}); telErr != nil && w.logger != nil {
					w.logger.Warn("failed to record circuit-broken relevance judge telemetry", "org_id", job.Args.OrgID, "error", telErr)
				}
			}
			return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "semantic_judge_circuit_broken", evaluatedPRs, semanticEvidence)
		} else {
			relStart := time.Now()
			relVerdict, relErr := w.judge.Evaluate(ctx, relevance.RelevanceInput{
				SpecCanonicalName: evalCtx.CanonicalName,
				SpecFilePath:      evalCtx.FilePath,
				Suite:             evalCtx.Suite,
				VariantKey:        evalCtx.VariantKey,
				ErrorType:         fp.ErrorType,
				NormalizedMessage: fp.NormalizedMessage,
				FailedLocator:     fp.FailedLocator,
				StackAnchor:       fp.StackAnchor,
				TriggerPRNumber:   triggerPR,
				TriggerPRFiles:    triggerOverlap.CheckedPRFiles,
				DistinctPRCount:   len(cleanPRRecords),
			})
			relLatMs := int(time.Since(relStart).Milliseconds())
			if w.svc != nil {
				if relErr != nil {
					var re *relevance.RelevanceError
					httpStatus := 0
					errCode := "relevance_network_error"
					var errUsage telemetry.LLMUsage
					if errors.As(relErr, &re) {
						httpStatus = re.StatusCode
						errUsage = re.Usage
						if re.StatusCode == 200 {
							errCode = "relevance_parse_error"
						} else if re.StatusCode > 0 {
							errCode = fmt.Sprintf("http_%d", re.StatusCode)
						}
					}
					latMs := relLatMs
					if errUsage.LatencyMs > 0 {
						latMs = errUsage.LatencyMs
					}
					_ = w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
						RepoID:                 &repoIDForTel,
						TestSpecID:             &specIDForTel,
						Provider:               "gemini",
						Model:                  w.judge.Model(),
						PromptVersion:          errUsage.PromptVersion,
						Operation:              "pr_relevance_judge",
						InputTokens:            errUsage.InputTokens,
						CachedInputTokens:      errUsage.CachedInputTokens,
						OutputTokens:           errUsage.OutputTokens,
						ThinkingTokens:         errUsage.ThinkingTokens,
						TotalTokens:            errUsage.TotalTokens,
						LatencyMs:              latMs,
						HTTPStatus:             httpStatus,
						RetryAttempt:           job.Attempt,
						EstimatedCostUSDMicros: errUsage.EstimatedCostUSDMicros,
						ErrorCode:              errCode,
					})
				} else {
					u := relVerdict.Usage
					if strings.TrimSpace(u.Provider) == "" {
						u.Provider = "gemini"
					}
					if strings.TrimSpace(u.Model) == "" {
						u.Model = relVerdict.Model
						if strings.TrimSpace(u.Model) == "" {
							u.Model = w.judge.Model()
						}
					}
					if u.LatencyMs <= 0 {
						u.LatencyMs = relLatMs
					}
					if u.HTTPStatus <= 0 {
						u.HTTPStatus = 200
					}
					confCopy := relVerdict.Confidence
					if evID, telErr := w.svc.RecordLLMUsageEventReturningID(tenantCtx, RecordLLMUsageInput{
						RepoID:                 &repoIDForTel,
						TestSpecID:             &specIDForTel,
						Provider:               u.Provider,
						Model:                  u.Model,
						PromptVersion:          u.PromptVersion,
						Operation:              "pr_relevance_judge",
						InputTokens:            u.InputTokens,
						CachedInputTokens:      u.CachedInputTokens,
						OutputTokens:           u.OutputTokens,
						ThinkingTokens:         u.ThinkingTokens,
						TotalTokens:            u.TotalTokens,
						LatencyMs:              u.LatencyMs,
						HTTPStatus:             u.HTTPStatus,
						RetryAttempt:           job.Attempt,
						EstimatedCostUSDMicros: u.EstimatedCostUSDMicros,
						OutcomeVerdict:         string(relVerdict.Verdict),
						Confidence:             &confCopy,
					}); telErr == nil && evID != uuid.Nil {
						relevanceUsageEventID = &evID
					}
				}
			}
			if relErr != nil {
				if ctx.Err() != nil {
					return relErr
				}
				if relevance.IsRetryable(relErr) && job.Attempt < job.MaxAttempts {
					return relErr
				}
				semanticEvidence = map[string]any{
					"status": "error",
					"model":  w.judge.Model(),
				}
				return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "semantic_judge_unavailable", evaluatedPRs, semanticEvidence)
			}

			semanticEvidence = map[string]any{
				"status":     "evaluated",
				"model":      relVerdict.Model,
				"verdict":    relVerdict.Verdict,
				"confidence": relVerdict.Confidence,
				"summary":    relVerdict.Summary,
			}
			semanticEvaluated = true
			semanticConfidence = relVerdict.Confidence
			switch relVerdict.Verdict {
			case relevance.VerdictLikelyRelated:
				return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "semantic_relevance_related", evaluatedPRs, semanticEvidence)
			case relevance.VerdictUnrelated:
				if relVerdict.Confidence < relevance.DefaultSemanticUnrelatedConfidence {
					return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "semantic_relevance_uncertain", evaluatedPRs, semanticEvidence)
				}
			default:
				return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "semantic_relevance_uncertain", evaluatedPRs, semanticEvidence)
			}
		}
	}

	// Phase 3: Short tenant-scoped write transaction (canonical lock order:
	// organizations FOR SHARE -> repositories FOR NO KEY UPDATE -> test_specs -> quarantine_records -> approval_requests -> domain_events -> River).
	// Acquiring FOR SHARE on organizations serializes cleanly with PauseOrgAutonomy (FOR NO KEY UPDATE)
	// so an in-flight auto_soft_fail activation can never commit on a stale unpaused org snapshot.
	var restartErr error
	txErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		if _, err := q.LockOrganizationForShare(tenantCtx, job.Args.OrgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if _, err := q.LockRepositoryForUpdate(tenantCtx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    evalCtx.RepoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}

		specLocked, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    evalCtx.TestSpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if State(specLocked.CurrentState) != StateHealthy {
			return nil
		}
		if _, err := q.GetActiveQuarantineBySpecID(tenantCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      job.Args.OrgID,
			TestSpecID: specLocked.ID,
		}); err == nil {
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		// Verify spec identity did not change (e.g. concurrent rename) while external calls were in flight.
		if specLocked.FilePath != evalCtx.FilePath ||
			specLocked.TestKey != evalCtx.TestKey ||
			specLocked.Suite != evalCtx.Suite ||
			specLocked.VariantKey != evalCtx.VariantKey {
			if job.Attempt < job.MaxAttempts {
				restartErr = errors.New("spec identity changed during proposal evaluation; restarting against updated spec")
				return nil
			}
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, snap, "spec_identity_changed", evaluatedPRs, semanticEvidence)
		}

		// Re-resolve spec policy under lock and revalidate collected PR evidence against the
		// refreshed policy (cooldown, human lock, budget, ratio cap, window_hours, and min_distinct_prs)
		// so the committed transition always matches the recorded resolved_policy snapshot (Invariant #7).
		lockedSnap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, specLocked.RepoID, &policy.SpecMatchContext{
			FilePath: specLocked.FilePath,
			Suite:    specLocked.Suite,
			Variant:  specLocked.VariantKey,
		})
		if err != nil {
			return err
		}
		if !lockedSnap.Effective.AutoProposeEnabled && lockedSnap.Effective.AutoQuarantineMode != policy.AutoQuarantineModeSoftFail {
			return nil
		}

		now := time.Now().UTC()
		if specLocked.ReproposeCooldownUntil != nil && now.Before(*specLocked.ReproposeCooldownUntil) {
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, "repropose_cooldown_active", evaluatedPRs, semanticEvidence)
		}

		activeCount, err := q.CountActiveQuarantinesByRepo(tenantCtx, sqlcdb.CountActiveQuarantinesByRepoParams{
			OrgID:  job.Args.OrgID,
			RepoID: specLocked.RepoID,
		})
		if err != nil {
			return err
		}
		if int(activeCount) >= lockedSnap.Effective.MaxQuarantinedSpecs {
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, "budget_exceeded", evaluatedPRs, semanticEvidence)
		}

		// Evaluate evidence-based auto_soft_fail gates (strictly platform-detected CI failures,
		// actor="policy-engine", never auto-skip, bounded by absolute budget & projected ratio cap).
		canAutoSoftFail := lockedSnap.Effective.AutoQuarantineMode == policy.AutoQuarantineModeSoftFail &&
			!specLocked.HumanLocked &&
			!lockedSnap.Effective.AutonomyPaused &&
			!lockedSnap.Effective.RequireHumanApproval &&
			lockedSnap.Effective.AllowAutoQuarantine
		autonomyFallbackReason := ""
		if lockedSnap.Effective.AutoQuarantineMode == policy.AutoQuarantineModeSoftFail && !canAutoSoftFail {
			switch {
			case specLocked.HumanLocked || lockedSnap.Effective.RequireHumanApproval || !lockedSnap.Effective.AllowAutoQuarantine:
				autonomyFallbackReason = "spec_human_locked"
			case lockedSnap.Effective.AutonomyPaused:
				autonomyFallbackReason = "autonomy_paused"
			}
		}

		// Revalidate trigger and every counted PR signature under the locked policy's fingerprint
		// rules so a concurrent scrubber removal/update cannot group distinct failures across PRs.
		lockedCompiledFP, _ := fingerprint.CompileStage1Options(lockedSnap.Effective.FingerprintOptions())
		lockedFP := fp
		validCleanPRRecords := cleanPRRecords
		if lockedSnap.Effective.FingerprintRulesRevision != snap.Effective.FingerprintRulesRevision && hasFailureSignal(triggerRawInput) {
			lockedFP = fingerprint.ComputeStage1WithCompiled(triggerRawInput, lockedCompiledFP)
			filtered := make([]cleanPRRecord, 0, len(cleanPRRecords))
			for _, recPR := range cleanPRRecords {
				if !hasFailureSignal(recPR.Failure) ||
					fingerprint.ComputeStage1WithCompiled(recPR.Failure, lockedCompiledFP).StructuralHash == lockedFP.StructuralHash {
					filtered = append(filtered, recPR)
				}
			}
			validCleanPRRecords = filtered
		}

		var autoPRNumbers []int32
		if canAutoSoftFail {
			autoWinStart := now.Add(-time.Duration(lockedSnap.Effective.AutoQuarantineWindowHours) * time.Hour)
			if !evalCtx.ResultCreatedAt.Before(autoWinStart) {
				for _, recPR := range validCleanPRRecords {
					if !recPR.CreatedAt.Before(autoWinStart) {
						autoPRNumbers = append(autoPRNumbers, recPR.PRNumber)
					}
				}
			}
			if len(autoPRNumbers) < lockedSnap.Effective.AutoQuarantineMinDistinctPRs {
				canAutoSoftFail = false
				autonomyFallbackReason = "insufficient_auto_quarantine_prs"
			}
		}
		if canAutoSoftFail && semanticEvaluated && semanticConfidence < lockedSnap.Effective.AutoQuarantineMinConfidence {
			canAutoSoftFail = false
			autonomyFallbackReason = "below_auto_quarantine_confidence"
		}
		if canAutoSoftFail {
			trackedSpecs, tErr := q.CountTrackedSpecsByRepo(tenantCtx, sqlcdb.CountTrackedSpecsByRepoParams{
				OrgID:  job.Args.OrgID,
				RepoID: specLocked.RepoID,
			})
			if tErr != nil {
				return tErr
			}
			activeAutoCount, aErr := q.CountActiveAutoQuarantinesByRepo(tenantCtx, sqlcdb.CountActiveAutoQuarantinesByRepoParams{
				OrgID:  job.Args.OrgID,
				RepoID: specLocked.RepoID,
			})
			if aErr != nil {
				return aErr
			}
			if trackedSpecs <= 0 || float64(activeAutoCount+1)/float64(trackedSpecs) > lockedSnap.Effective.HardMaxAutoQuarantineRatio+1e-9 {
				canAutoSoftFail = false
				autonomyFallbackReason = "auto_quarantine_ratio_exceeded"
			}
		}

		// Shadow Mode: record counterfactual autonomy.shadow.would_quarantine WITHOUT mutating spec state.
		if lockedSnap.Effective.ShadowMode {
			wouldMode := policy.AutoQuarantineModePropose
			wouldPRs := make([]int32, 0, len(cleanPRRecords))
			if canAutoSoftFail {
				wouldMode = policy.AutoQuarantineModeSoftFail
				wouldPRs = autoPRNumbers
			} else {
				lockedWindowStart := now.Add(-time.Duration(lockedSnap.Effective.AutoProposeWindowHours) * time.Hour)
				for _, recPR := range validCleanPRRecords {
					if !recPR.CreatedAt.Before(lockedWindowStart) {
						wouldPRs = append(wouldPRs, recPR.PRNumber)
					}
				}
				if !lockedSnap.Effective.AutoProposeEnabled || len(wouldPRs) < lockedSnap.Effective.AutoProposeMinDistinctPRs {
					return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, "shadow_insufficient_evidence", evaluatedPRs, semanticEvidence)
				}
			}
			shadowPayload, err := json.Marshal(map[string]any{
				"repo_id":                 specLocked.RepoID,
				"test_spec_id":            specLocked.ID,
				"trigger_result_id":       evalCtx.TestRunResultID,
				"would_mode":              wouldMode,
				"fallback_reason":         autonomyFallbackReason,
				"unrelated_pr_numbers":    wouldPRs,
				"evaluated_prs":           evaluatedPRs,
				"semantic_check":          semanticEvidence,
				"primary_structural_hash": lockedFP.StructuralHash,
				"resolved_policy":         lockedSnap,
			})
			if err != nil {
				return err
			}
			_, err = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       job.Args.OrgID,
				EventType:   "autonomy.shadow.would_quarantine",
				AggregateID: specLocked.ID,
				ActorID:     "policy-engine",
				ActorType:   "system",
				Payload:     shadowPayload,
			})
			return err
		}

		// Active evidence-gated auto_soft_fail activation (platform policy-engine, strictly soft_fail,
		// reversible via 1-click Undo; NEVER executed by an actor_type='agent' principal — Invariant #15).
		if canAutoSoftFail {
			if err := ValidateSystemTransition(StateHealthy, StateQuarantined); err != nil {
				return err
			}
			due := now.Add(time.Duration(lockedSnap.Effective.SLADays) * 24 * time.Hour)
			reasonSummary := fmt.Sprintf(
				"Auto-quarantined (soft_fail) by policy-engine: identical Stage 1 signature across %d unrelated PRs with verified zero diff overlap.",
				len(autoPRNumbers),
			)
			rec, err := q.CreateQuarantineRecord(tenantCtx, sqlcdb.CreateQuarantineRecordParams{
				OrgID:           job.Args.OrgID,
				TestSpecID:      specLocked.ID,
				Status:          string(StateQuarantined),
				EnforcementMode: policy.ModeSoftFail,
				ReasonSummary:   reasonSummary,
				OwnerHandle:     "",
				CreatedByActor:  "policy-engine",
				ApprovedByUser:  pgtype.Text{},
				SlaDueAt:        &due,
				QuarantinedAt:   &now,
				ResolvedAt:      nil,
				OwnerSource:     "",
				AutonomyOrigin:  AutonomyOriginPolicyEngine,
				LlmUsageEventID: relevanceUsageEventID,
			})
			if err != nil {
				return err
			}
			if _, err := q.UpdateTestSpecState(tenantCtx, sqlcdb.UpdateTestSpecStateParams{
				OrgID:        job.Args.OrgID,
				ID:           specLocked.ID,
				CurrentState: string(StateQuarantined),
			}); err != nil {
				return err
			}
			if _, err := insertSignatureTx(tenantCtx, q, job.Args.OrgID, rec.ID, lockedFP, true, lockedSnap.Effective.FingerprintRulesRevision, &triggerRawInput); err != nil {
				return err
			}
			if err := recordAnalyticsLifecycleTransitionTx(tenantCtx, q, job.Args.OrgID, specLocked.RepoID, StateQuarantined, nil, &now, nil); err != nil {
				return err
			}
			if err := q.UpsertAnalyticsDailyAutonomyMetrics(tenantCtx, sqlcdb.UpsertAnalyticsDailyAutonomyMetricsParams{
				OrgID:                      job.Args.OrgID,
				RepoID:                     specLocked.RepoID,
				BucketDate:                 pgtype.Date{Time: utcDayFloor(now), Valid: true},
				AutoQuarantinesActivated:   1,
				AutoQuarantinesReverted:    0,
				AutoUnquarantinesCompleted: 0,
			}); err != nil {
				return err
			}

			evPayload, err := json.Marshal(map[string]any{
				"quarantine_record_id":    rec.ID,
				"test_spec_id":            specLocked.ID,
				"repo_id":                 specLocked.RepoID,
				"from_state":              StateHealthy,
				"to_state":                StateQuarantined,
				"enforcement_mode":        policy.ModeSoftFail,
				"autonomy_origin":         AutonomyOriginPolicyEngine,
				"reversible_via":          fmt.Sprintf("/api/v1/quarantines/%s/revert", rec.ID),
				"reason_summary":          reasonSummary,
				"primary_structural_hash": lockedFP.StructuralHash,
				"unrelated_pr_numbers":    autoPRNumbers,
				"evaluated_prs":           evaluatedPRs,
				"semantic_check":          semanticEvidence,
				"resolved_policy":         lockedSnap,
			})
			if err != nil {
				return err
			}
			ev, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       job.Args.OrgID,
				EventType:   "quarantine.activated",
				AggregateID: rec.ID,
				ActorID:     "policy-engine",
				ActorType:   "system",
				Payload:     evPayload,
			})
			if err != nil {
				return err
			}
			if err := enqueueIntegrationNotificationsTx(tenantCtx, q, tx, w.svc.jobInserter(), job.Args.OrgID, integrationNotificationInput{
				EventType:      "quarantine.autonomy.activated",
				RecordID:       rec.ID,
				IdempotencyKey: fmt.Sprintf("quarantine.autonomy.activated:%s", ev.EventID),
			}); err != nil {
				return err
			}
			if w.svc.hasJobInserter() && github.OwnershipClientConfigured(w.svc.ownershipClient()) {
				if err := w.svc.enqueueTx(tenantCtx, tx, ResolveOwnershipArgs{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: rec.ID,
					Force:              false,
				}, nil); err != nil {
					return fmt.Errorf("enqueue ownership resolve job: %w", err)
				}
			}
			return nil
		}

		// Standard HITL proposal path (or safe fallback when auto_soft_fail gate fell back).
		if !lockedSnap.Effective.AutoProposeEnabled {
			reason := autonomyFallbackReason
			if reason == "" {
				reason = "auto_propose_disabled"
			}
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, reason, evaluatedPRs, semanticEvidence)
		}

		lockedWindowStart := now.Add(-time.Duration(lockedSnap.Effective.AutoProposeWindowHours) * time.Hour)
		if evalCtx.ResultCreatedAt.Before(lockedWindowStart) {
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, "policy_changed_insufficient_evidence", evaluatedPRs, semanticEvidence)
		}
		revalidatedPRNumbers := make([]int32, 0, len(validCleanPRRecords))
		for _, recPR := range validCleanPRRecords {
			if !recPR.CreatedAt.Before(lockedWindowStart) {
				revalidatedPRNumbers = append(revalidatedPRNumbers, recPR.PRNumber)
			}
		}
		if len(revalidatedPRNumbers) < lockedSnap.Effective.AutoProposeMinDistinctPRs {
			if lockedSnap.Effective.AutoProposeMinDistinctPRs > snap.Effective.AutoProposeMinDistinctPRs && job.Attempt < job.MaxAttempts {
				restartErr = errors.New("auto_propose_min_distinct_prs increased during proposal evaluation; restarting under refreshed policy")
				return nil
			}
			return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, lockedSnap, "policy_changed_insufficient_evidence", evaluatedPRs, semanticEvidence)
		}

		// Enforce centralized state machine with agentTC (actor_type = 'agent', scope = quarantine:propose ONLY).
		if err := ValidateTransition(StateHealthy, StateProposedQuarantine, agentTC); err != nil {
			return err
		}

		reasonSummary := fmt.Sprintf(
			"Automated proposal: failed with identical Stage 1 signature across %d unrelated PRs (no spec or stack-trace overlap).",
			len(revalidatedPRNumbers),
		)

		rec, err := q.CreateQuarantineRecord(tenantCtx, sqlcdb.CreateQuarantineRecordParams{
			OrgID:           job.Args.OrgID,
			TestSpecID:      specLocked.ID,
			Status:          string(StateProposedQuarantine),
			EnforcementMode: lockedSnap.Effective.DefaultEnforcementMode,
			ReasonSummary:   reasonSummary,
			OwnerHandle:     "",
			CreatedByActor:  agentTC.ActorID,
			ApprovedByUser:  pgtype.Text{},
			SlaDueAt:        nil,
			QuarantinedAt:   nil,
			ResolvedAt:      nil,
			OwnerSource:     "",
			AutonomyOrigin:  AutonomyOriginAgentProposal,
			LlmUsageEventID: relevanceUsageEventID,
		})
		if err != nil {
			return err
		}

		if _, err := q.UpdateTestSpecState(tenantCtx, sqlcdb.UpdateTestSpecStateParams{
			OrgID:        job.Args.OrgID,
			ID:           specLocked.ID,
			CurrentState: string(StateProposedQuarantine),
		}); err != nil {
			return err
		}

		if _, err := insertSignatureTx(tenantCtx, q, job.Args.OrgID, rec.ID, lockedFP, true, lockedSnap.Effective.FingerprintRulesRevision, &triggerRawInput); err != nil {
			return err
		}

		expiresAt := now.Add(time.Duration(lockedSnap.Effective.ProposalTTLHours) * time.Hour)
		evidencePayload := map[string]any{
			"source":                "built_in_proposal_worker",
			"trigger_pr_number":     triggerPR,
			"trigger_commit_sha":    triggerVerifiedSHA,
			"trigger_result_id":     evalCtx.TestRunResultID,
			"structural_hash":       lockedFP.StructuralHash,
			"deterministic_overlap": false,
			"unrelated_pr_numbers":  revalidatedPRNumbers,
			"evaluated_prs":         evaluatedPRs,
			"checked_stack_files":   triggerOverlap.CheckedStackFiles,
			"semantic_check":        semanticEvidence,
			"resolved_policy":       lockedSnap,
		}
		if autonomyFallbackReason != "" {
			evidencePayload["autonomy_fallback_reason"] = autonomyFallbackReason
		}

		approvalRow, err := createApprovalRequestTx(
			tenantCtx, q, tx,
			job.Args.OrgID, specLocked.RepoID, rec.ID, specLocked.ID,
			ApprovalTypeQuarantineProposal,
			agentTC.ActorID, agentTC.ActorType,
			rec.RecoveryCycle,
			evidencePayload,
			&expiresAt,
		)
		if err != nil {
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"quarantine_record_id":    rec.ID,
			"test_spec_id":            specLocked.ID,
			"repo_id":                 specLocked.RepoID,
			"approval_request_id":     approvalRow.ID,
			"from_state":              StateHealthy,
			"to_state":                StateProposedQuarantine,
			"enforcement_mode":        rec.EnforcementMode,
			"reason_summary":          reasonSummary,
			"primary_structural_hash": fp.StructuralHash,
			"unrelated_pr_numbers":    revalidatedPRNumbers,
			"expires_at":              expiresAt,
			"resolved_policy":         lockedSnap,
		})
		if err != nil {
			return err
		}
		ev, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "quarantine.proposed",
			AggregateID: rec.ID,
			ActorID:     agentTC.ActorID,
			ActorType:   agentTC.ActorType,
			Payload:     evPayload,
		})
		if err != nil {
			return err
		}

		if err := enqueueIntegrationNotificationsTx(tenantCtx, q, tx, w.svc.jobInserter(), job.Args.OrgID, integrationNotificationInput{
			EventType:      "quarantine.proposed",
			RecordID:       rec.ID,
			IdempotencyKey: fmt.Sprintf("quarantine.proposed:%s", ev.EventID),
		}); err != nil {
			return err
		}

		if w.svc.hasJobInserter() && github.OwnershipClientConfigured(w.svc.ownershipClient()) {
			if err := w.svc.enqueueTx(tenantCtx, tx, ResolveOwnershipArgs{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: rec.ID,
				Force:              false,
			}, nil); err != nil {
				return fmt.Errorf("enqueue ownership resolve job: %w", err)
			}
		}

		return nil
	})
	if txErr != nil {
		return txErr
	}
	return restartErr
}

func (w *ProposalEvaluateWorker) recordSuppressedTx(
	tenantCtx context.Context,
	agentTC tenant.Context,
	evalCtx sqlcdb.GetProposalEvaluationContextRow,
	snap policy.ResolvedPolicySnapshot,
	reason string,
	evaluatedPRs []evaluatedPRDiffEvidence,
	semanticEvidence map[string]any,
) error {
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		return insertProposalSuppressedTx(tenantCtx, q, agentTC, evalCtx, snap, reason, evaluatedPRs, semanticEvidence)
	})
}

func insertProposalSuppressedTx(
	tenantCtx context.Context,
	q *sqlcdb.Queries,
	agentTC tenant.Context,
	evalCtx sqlcdb.GetProposalEvaluationContextRow,
	snap policy.ResolvedPolicySnapshot,
	reason string,
	evaluatedPRs []evaluatedPRDiffEvidence,
	semanticEvidence map[string]any,
) error {
	payloadMap := map[string]any{
		"test_spec_id":      evalCtx.TestSpecID,
		"repo_id":           evalCtx.RepoID,
		"trigger_result_id": evalCtx.TestRunResultID,
		"trigger_pr_number": evalCtx.PrNumber.Int32,
		"structural_hash":   evalCtx.StructuralHash.String,
		"reason":            reason,
		"evaluated_prs":     evaluatedPRs,
		"resolved_policy":   snap,
	}
	if semanticEvidence != nil {
		payloadMap["semantic_check"] = semanticEvidence
	}
	payload, err := json.Marshal(payloadMap)
	if err != nil {
		return err
	}
	_, err = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
		OrgID:       agentTC.OrgID,
		EventType:   "proposal.suppressed",
		AggregateID: evalCtx.TestSpecID,
		ActorID:     agentTC.ActorID,
		ActorType:   agentTC.ActorType,
		Payload:     payload,
	})
	return err
}

func verifyProposalPRInstallationBinding(client github.PullRequestClient, evalCtx sqlcdb.GetProposalEvaluationContextRow) error {
	requiresBinding := github.PullRequestClientRequiresInstallationBinding(client) || evalCtx.GithubInstallationID.Valid
	if !requiresBinding {
		return nil
	}
	if !evalCtx.GithubInstallationID.Valid ||
		!evalCtx.InstallationAccountLogin.Valid ||
		!github.InstallationAuthorizesRepo(
			evalCtx.InstallationAccountLogin.String,
			evalCtx.InstallationAllowedRepositories,
			evalCtx.GithubFullName,
		) {
		return fmt.Errorf("%w: %s", ErrGitHubInstallationUnauthorized, evalCtx.GithubFullName)
	}
	return nil
}

// ProposalExpireSweepWorker iterates org UUIDs via river_list_org_ids() and expires stale
// PROPOSED_QUARANTINE approval_requests past expires_at in per-candidate WithTenantQueries
// transactions (strict canonical lock order, zero multi-candidate AB-BA deadlocks — Invariant #25).
type ProposalExpireSweepWorker struct {
	river.WorkerDefaults[ProposalExpireSweepArgs]
	pool   *pgxpool.Pool
	svc    *Service
	logger *slog.Logger
}

func (w *ProposalExpireSweepWorker) Work(ctx context.Context, _ *river.Job[ProposalExpireSweepArgs]) error {
	orgIDs, err := sqlcdb.New(w.pool).ListRiverOrgIDs(ctx)
	if err != nil {
		return fmt.Errorf("list org ids for proposal expire sweep: %w", err)
	}

	now := time.Now().UTC()
	var sweepErr error

	for _, orgID := range orgIDs {
		tc := tenant.Context{
			OrgID:     orgID,
			ActorID:   "river:" + JobKindProposalExpireSweep,
			ActorType: "system",
		}
		tenantCtx := tenant.WithContext(ctx, tc)

		var candidates []sqlcdb.ListExpiredPendingProposalApprovalsForOrgRow
		listErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			var err error
			candidates, err = q.ListExpiredPendingProposalApprovalsForOrg(tenantCtx, sqlcdb.ListExpiredPendingProposalApprovalsForOrgParams{
				OrgID:     orgID,
				ExpiresAt: &now,
			})
			return err
		})
		if listErr != nil {
			if w.logger != nil {
				w.logger.Error("proposal expire sweep failed to list candidates for org", "org_id", orgID, "error", listErr)
			}
			sweepErr = errors.Join(sweepErr, listErr)
			continue
		}

		for _, cand := range candidates {
			candErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
				// Canonical lock order: test_specs -> quarantine_records -> approval_requests.
				specLocked, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
					OrgID: orgID,
					ID:    cand.TestSpecID,
				})
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}
				recLocked, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
					OrgID: orgID,
					ID:    cand.QuarantineRecordID,
				})
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}
				approvalLocked, err := q.GetApprovalRequestByIDForUpdate(tenantCtx, sqlcdb.GetApprovalRequestByIDForUpdateParams{
					OrgID: orgID,
					ID:    cand.ApprovalRequestID,
				})
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}

				if approvalLocked.Decision != ApprovalDecisionPending ||
					approvalLocked.ExpiresAt == nil ||
					now.Before(*approvalLocked.ExpiresAt) ||
					recLocked.ResolvedAt != nil ||
					State(recLocked.Status) != StateProposedQuarantine ||
					State(specLocked.CurrentState) != StateProposedQuarantine {
					return nil
				}

				snap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, orgID, cand.RepoID, &policy.SpecMatchContext{
					FilePath: specLocked.FilePath,
					Suite:    specLocked.Suite,
					Variant:  specLocked.VariantKey,
				})
				if err != nil {
					return err
				}

				if _, err := q.DecideApprovalRequest(tenantCtx, sqlcdb.DecideApprovalRequestParams{
					OrgID:           orgID,
					ID:              approvalLocked.ID,
					Decision:        ApprovalDecisionExpired,
					DecidedByUser:   pgtype.Text{},
					DecisionSurface: "system_ttl",
					DecisionNotes:   "Proposal TTL expired without human decision",
				}); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}

				_, _, err = transitionRecordSystemTx(
					tenantCtx, q, tx, w.svc.jobInserter(), tc,
					recLocked, specLocked, StateHealthy, snap,
					map[string]any{
						"event_type_override": "quarantine.proposal.expired",
						"approval_request_id": approvalLocked.ID,
						"expires_at":          approvalLocked.ExpiresAt,
						"reason":              "proposal_ttl_expired",
					},
				)
				return err
			})
			if candErr != nil {
				if w.logger != nil {
					w.logger.Error("proposal expire sweep failed for candidate", "org_id", orgID, "approval_request_id", cand.ApprovalRequestID, "error", candErr)
				}
				sweepErr = errors.Join(sweepErr, candErr)
			}
		}

		// Step B: Reconcile any orphaned PENDING approval_requests whose parent quarantine_record
		// moved out of the matching proposed state (e.g., via an older API instance during a mixed
		// rolling deployment or rollback) so the Approvals Inbox and Burn-In cycles never wedge.
		var orphans []sqlcdb.ListOrphanedPendingApprovalsForOrgRow
		orphanListErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			var err error
			orphans, err = q.ListOrphanedPendingApprovalsForOrg(tenantCtx, orgID)
			return err
		})
		if orphanListErr != nil {
			if w.logger != nil {
				w.logger.Error("proposal expire sweep failed to list orphaned approvals for org", "org_id", orgID, "error", orphanListErr)
			}
			sweepErr = errors.Join(sweepErr, orphanListErr)
			continue
		}

		for _, orphan := range orphans {
			orphanErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
				// Canonical lock order: test_specs -> quarantine_records -> approval_requests.
				if _, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
					OrgID: orgID,
					ID:    orphan.TestSpecID,
				}); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}
				recLocked, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
					OrgID: orgID,
					ID:    orphan.QuarantineRecordID,
				})
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}
				approvalLocked, err := q.GetApprovalRequestByIDForUpdate(tenantCtx, sqlcdb.GetApprovalRequestByIDForUpdateParams{
					OrgID: orgID,
					ID:    orphan.ApprovalRequestID,
				})
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil
					}
					return err
				}
				if approvalLocked.Decision != ApprovalDecisionPending {
					return nil
				}

				recState := State(recLocked.Status)
				stillValid := (approvalLocked.RequestType == ApprovalTypeQuarantineProposal && recLocked.ResolvedAt == nil && recState == StateProposedQuarantine) ||
					(approvalLocked.RequestType == ApprovalTypeUnquarantineProposal && recLocked.ResolvedAt == nil && recState == StateProposedUnquarantine && recLocked.RecoveryCycle == approvalLocked.RecoveryCycle)
				if stillValid {
					return nil
				}

				decision := ApprovalDecisionExpired
				var decidedBy pgtype.Text
				surface := "system_ttl"
				notes := "Reconciled stale pending approval after state or recovery_cycle change"
				if approvalLocked.RequestType == ApprovalTypeQuarantineProposal &&
					recLocked.QuarantinedAt != nil &&
					recLocked.ApprovedByUser.Valid &&
					strings.TrimSpace(recLocked.ApprovedByUser.String) != "" {
					decision = ApprovalDecisionApproved
					decidedBy = recLocked.ApprovedByUser
					surface = "api"
					notes = "Reconciled from quarantine_records activation during rollout"
				}

				_, err = q.DecideApprovalRequest(tenantCtx, sqlcdb.DecideApprovalRequestParams{
					OrgID:           orgID,
					ID:              approvalLocked.ID,
					Decision:        decision,
					DecidedByUser:   decidedBy,
					DecisionSurface: surface,
					DecisionNotes:   notes,
				})
				if errors.Is(err, pgx.ErrNoRows) {
					return nil
				}
				return err
			})
			if orphanErr != nil {
				if w.logger != nil {
					w.logger.Error("proposal expire sweep failed to reconcile orphaned approval", "org_id", orgID, "approval_request_id", orphan.ApprovalRequestID, "error", orphanErr)
				}
				sweepErr = errors.Join(sweepErr, orphanErr)
			}
		}
	}

	return sweepErr
}

func toApprovalRequestDTOFromDetail(r sqlcdb.GetApprovalRequestDetailByIDRow) ApprovalRequestDTO {
	return buildApprovalDTO(
		r.ID, r.OrgID, r.RepoID, r.RepoGithubFullName, r.QuarantineRecordID, r.TestSpecID,
		r.RequestType, r.ProposedByActor, r.ProposedByActorType, r.RecoveryCycle, r.EvidencePayload,
		r.Decision, r.DecidedByUser, r.DecisionSurface, r.DecisionNotes, r.ExpiresAt, r.DecidedAt,
		r.QuarantineStatus, r.EnforcementMode, r.ReasonSummary, r.OwnerHandle, r.OwnerTeam,
		r.TestKey, r.Suite, r.FilePath, r.CanonicalName, r.VariantKey, r.CreatedAt, r.UpdatedAt,
	)
}

func toApprovalRequestDTOFromList(r sqlcdb.ListApprovalRequestsRow) ApprovalRequestDTO {
	return buildApprovalDTO(
		r.ID, r.OrgID, r.RepoID, r.RepoGithubFullName, r.QuarantineRecordID, r.TestSpecID,
		r.RequestType, r.ProposedByActor, r.ProposedByActorType, r.RecoveryCycle, r.EvidencePayload,
		r.Decision, r.DecidedByUser, r.DecisionSurface, r.DecisionNotes, r.ExpiresAt, r.DecidedAt,
		r.QuarantineStatus, r.EnforcementMode, r.ReasonSummary, r.OwnerHandle, r.OwnerTeam,
		r.TestKey, r.Suite, r.FilePath, r.CanonicalName, r.VariantKey, r.CreatedAt, r.UpdatedAt,
	)
}

func toApprovalRequestDTOFromRecordList(r sqlcdb.ListApprovalRequestsByRecordRow) ApprovalRequestDTO {
	return buildApprovalDTO(
		r.ID, r.OrgID, r.RepoID, r.RepoGithubFullName, r.QuarantineRecordID, r.TestSpecID,
		r.RequestType, r.ProposedByActor, r.ProposedByActorType, r.RecoveryCycle, r.EvidencePayload,
		r.Decision, r.DecidedByUser, r.DecisionSurface, r.DecisionNotes, r.ExpiresAt, r.DecidedAt,
		r.QuarantineStatus, r.EnforcementMode, r.ReasonSummary, r.OwnerHandle, r.OwnerTeam,
		r.TestKey, r.Suite, r.FilePath, r.CanonicalName, r.VariantKey, r.CreatedAt, r.UpdatedAt,
	)
}

func buildApprovalDTO(
	id, orgID, repoID uuid.UUID,
	repoFullName string,
	recordID, specID uuid.UUID,
	requestType, proposedByActor, proposedByActorType string,
	recoveryCycle int32,
	evidencePayload []byte,
	decision string,
	decidedByUser pgtype.Text,
	decisionSurface, decisionNotes string,
	expiresAt, decidedAt *time.Time,
	quarantineStatus, enforcementMode, reasonSummary, ownerHandle, ownerTeam string,
	testKey, suite, filePath, canonicalName, variantKey string,
	createdAt, updatedAt time.Time,
) ApprovalRequestDTO {
	ev := json.RawMessage(`{}`)
	if len(evidencePayload) > 0 {
		ev = json.RawMessage(evidencePayload)
	}
	var decidedBy *string
	if decidedByUser.Valid && strings.TrimSpace(decidedByUser.String) != "" {
		v := decidedByUser.String
		decidedBy = &v
	}
	return ApprovalRequestDTO{
		ID:                  id,
		OrgID:               orgID,
		RepoID:              repoID,
		RepoGithubFullName:  repoFullName,
		QuarantineRecordID:  recordID,
		TestSpecID:          specID,
		RequestType:         requestType,
		ProposedByActor:     proposedByActor,
		ProposedByActorType: proposedByActorType,
		RecoveryCycle:       recoveryCycle,
		EvidencePayload:     ev,
		Decision:            decision,
		DecidedByUser:       decidedBy,
		DecisionSurface:     decisionSurface,
		DecisionNotes:       decisionNotes,
		ExpiresAt:           expiresAt,
		DecidedAt:           decidedAt,
		QuarantineStatus:    State(quarantineStatus),
		EnforcementMode:     enforcementMode,
		ReasonSummary:       reasonSummary,
		OwnerHandle:         ownerHandle,
		OwnerTeam:           ownerTeam,
		TestKey:             testKey,
		Suite:               suite,
		FilePath:            filePath,
		CanonicalName:       canonicalName,
		VariantKey:          variantKey,
		CreatedAt:           createdAt,
		UpdatedAt:           updatedAt,
	}
}
