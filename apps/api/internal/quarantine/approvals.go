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
			OrgID:       tc.OrgID,
			Limit:       limit,
			Offset:      offset,
			RepoID:      repoFilter,
			Decision:    decisionParam,
			RequestType: typeParam,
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
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DecideApprovalResponse{}, tenant.ErrMissingTenantContext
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

type evaluatedPRDiffEvidence struct {
	PRNumber              int32    `json:"pr_number"`
	CheckedFiles          []string `json:"checked_files"`
	HasOverlap            bool     `json:"has_overlap"`
	SpecOverlap           bool     `json:"spec_overlap"`
	StackOverlap          bool     `json:"stack_overlap"`
	EmptyDiff             bool     `json:"empty_diff,omitempty"`
	OverlappingSpecFiles  []string `json:"overlapping_spec_files,omitempty"`
	OverlappingStackFiles []string `json:"overlapping_stack_files,omitempty"`
	DiffError             string   `json:"diff_error,omitempty"`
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
		evalCtx      sqlcdb.GetProposalEvaluationContextRow
		snap         policy.ResolvedPolicySnapshot
		prFailures   []sqlcdb.ListRecentDistinctPRFailuresForSpecHashRow
		pathPrefixes []string
		skipWork     bool
		suppressNow  string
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
		if !snap.Effective.AutoProposeEnabled {
			skipWork = true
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

		candidateLimit := snap.Effective.AutoProposeMinDistinctPRs * 2
		if candidateLimit < maxProposalCandidatePRs {
			candidateLimit = maxProposalCandidatePRs
		}
		if candidateLimit > 40 {
			candidateLimit = 40
		}

		windowStart := time.Now().UTC().Add(-time.Duration(snap.Effective.AutoProposeWindowHours) * time.Hour)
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
		if len(prFailures) < snap.Effective.AutoProposeMinDistinctPRs {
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

	// Phase 2: Outbound PR-diff fetch + deterministic guardrail + optional semantic check
	// strictly OUTSIDE any database transaction (Invariants #12, #17, #23).
	triggerPR := evalCtx.PrNumber.Int32
	triggerFiles, fetchErr := prClient.ListPullRequestFiles(ctx, github.PullRequestFilesRequest{
		OrgID:          job.Args.OrgID,
		InstallationID: evalCtx.GithubInstallationID.Int64,
		RepoFullName:   evalCtx.GithubFullName,
		PRNumber:       triggerPR,
	})
	if fetchErr != nil {
		if ctx.Err() != nil {
			return fetchErr
		}
		if errors.Is(fetchErr, github.ErrPRFileListTruncated) {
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
		CheckedFiles:          triggerOverlap.CheckedPRFiles,
		HasOverlap:            triggerOverlap.HasOverlap,
		SpecOverlap:           triggerOverlap.SpecOverlap,
		StackOverlap:          triggerOverlap.StackOverlap,
		EmptyDiff:             triggerOverlap.EmptyDiff,
		OverlappingSpecFiles:  triggerOverlap.OverlappingSpecFiles,
		OverlappingStackFiles: triggerOverlap.OverlappingStackFiles,
	}

	// Hard Guardrail (Invariant #17): if the triggering PR modifies the failing spec or any
	// in-repo stack frame (or has an empty diff), SUPPRESS deterministically BEFORE calling any LLM.
	if triggerOverlap.EmptyDiff {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "pr_diff_empty", []evaluatedPRDiffEvidence{triggerEvidence}, nil)
	}
	if triggerOverlap.HasOverlap {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "deterministic_pr_diff_overlap", []evaluatedPRDiffEvidence{triggerEvidence}, nil)
	}

	// Verify enough OTHER distinct failing PRs also have zero deterministic overlap so a single
	// regression PR + 1 unrelated PR never reaches auto_propose_min_distinct_prs.
	evaluatedPRs := []evaluatedPRDiffEvidence{triggerEvidence}
	cleanPRNumbers := []int32{triggerPR}

	for _, prFail := range prFailures {
		if prFail.PrNumber == triggerPR {
			continue
		}
		if len(cleanPRNumbers) >= snap.Effective.AutoProposeMinDistinctPRs {
			break
		}
		otherFiles, otherErr := prClient.ListPullRequestFiles(ctx, github.PullRequestFilesRequest{
			OrgID:          job.Args.OrgID,
			InstallationID: evalCtx.GithubInstallationID.Int64,
			RepoFullName:   evalCtx.GithubFullName,
			PRNumber:       prFail.PrNumber,
		})
		if otherErr != nil {
			if ctx.Err() != nil {
				return otherErr
			}
			if github.IsRetryable(otherErr) && job.Attempt < job.MaxAttempts {
				return otherErr
			}
			errTag := "pr_diff_unavailable"
			if errors.Is(otherErr, github.ErrPRFileListTruncated) {
				errTag = "pr_diff_truncated"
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
			CheckedFiles:          otherOverlap.CheckedPRFiles,
			HasOverlap:            otherOverlap.HasOverlap,
			SpecOverlap:           otherOverlap.SpecOverlap,
			StackOverlap:          otherOverlap.StackOverlap,
			EmptyDiff:             otherOverlap.EmptyDiff,
			OverlappingSpecFiles:  otherOverlap.OverlappingSpecFiles,
			OverlappingStackFiles: otherOverlap.OverlappingStackFiles,
		})
		if !otherOverlap.EmptyDiff && !otherOverlap.HasOverlap {
			cleanPRNumbers = append(cleanPRNumbers, prFail.PrNumber)
		}
	}

	if len(cleanPRNumbers) < snap.Effective.AutoProposeMinDistinctPRs {
		return w.recordSuppressedTx(tenantCtx, agentTC, evalCtx, snap, "insufficient_unrelated_prs", evaluatedPRs, nil)
	}

	// Compute Stage 1 normalized fingerprint locally (zero raw secrets forwarded to LLM).
	fp := fingerprint.ComputeStage1(fingerprint.FailureInput{
		ErrorType:     evalCtx.ErrorType,
		ErrorMessage:  evalCtx.ErrorMessage,
		StackTrace:    evalCtx.StackTrace,
		FailedLocator: evalCtx.FailedLocator,
	})

	// Step 2b: Optional Semantic Relevance Judge — invoked ONLY AFTER deterministic overlap == false
	// across >= min_distinct_prs distinct PRs (Invariant #17).
	semanticEvidence := map[string]any{
		"status": "unconfigured",
	}
	if relevance.RelevanceJudgeConfigured(w.judge) {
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
			DistinctPRCount:   len(cleanPRNumbers),
		})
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

	// Phase 3: Short tenant-scoped write transaction (canonical lock order:
	// repositories -> test_specs -> quarantine_records -> approval_requests -> domain_events -> River).
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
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

		// Re-resolve spec policy under lock for accurate provenance & budget enforcement.
		lockedSnap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, specLocked.RepoID, &policy.SpecMatchContext{
			FilePath: specLocked.FilePath,
			Suite:    specLocked.Suite,
			Variant:  specLocked.VariantKey,
		})
		if err != nil {
			return err
		}
		if !lockedSnap.Effective.AutoProposeEnabled {
			return nil
		}
		activeCount, err := q.CountActiveQuarantinesByRepo(tenantCtx, sqlcdb.CountActiveQuarantinesByRepoParams{
			OrgID:  job.Args.OrgID,
			RepoID: specLocked.RepoID,
		})
		if err != nil {
			return err
		}
		if int(activeCount) >= lockedSnap.Effective.MaxQuarantinedSpecs {
			return nil
		}

		// Enforce centralized state machine with agentTC (actor_type = 'agent', scope = quarantine:propose ONLY).
		if err := ValidateTransition(StateHealthy, StateProposedQuarantine, agentTC); err != nil {
			return err
		}

		reasonSummary := fmt.Sprintf(
			"Automated proposal: failed with identical Stage 1 signature across %d unrelated PRs (no spec or stack-trace overlap).",
			len(cleanPRNumbers),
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

		if _, err := insertSignatureTx(tenantCtx, q, job.Args.OrgID, rec.ID, fp, true); err != nil {
			return err
		}

		expiresAt := time.Now().UTC().Add(time.Duration(lockedSnap.Effective.ProposalTTLHours) * time.Hour)
		evidencePayload := map[string]any{
			"source":                "built_in_proposal_worker",
			"trigger_pr_number":     triggerPR,
			"trigger_result_id":     evalCtx.TestRunResultID,
			"structural_hash":       fp.StructuralHash,
			"deterministic_overlap": false,
			"unrelated_pr_numbers":  cleanPRNumbers,
			"evaluated_prs":         evaluatedPRs,
			"checked_stack_files":   triggerOverlap.CheckedStackFiles,
			"semantic_check":        semanticEvidence,
			"resolved_policy":       lockedSnap,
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
			"unrelated_pr_numbers":    cleanPRNumbers,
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
	})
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
