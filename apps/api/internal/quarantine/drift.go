package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

// DriftDiagnosisStatus tracks the workbench triage lifecycle of a Stage 2 drift incident.
type DriftDiagnosisStatus string

const (
	DriftStatusOpen        DriftDiagnosisStatus = "OPEN"
	DriftStatusDiagnosing  DriftDiagnosisStatus = "DIAGNOSING"
	DriftStatusResolved    DriftDiagnosisStatus = "RESOLVED"
	DriftStatusAutoAliased DriftDiagnosisStatus = "AUTO_ALIASED"
)

// ValidDriftDiagnosisStatus reports whether s is a valid drift_incidents.diagnosis_status.
func ValidDriftDiagnosisStatus(s DriftDiagnosisStatus) bool {
	switch s {
	case DriftStatusOpen, DriftStatusDiagnosing, DriftStatusResolved, DriftStatusAutoAliased:
		return true
	default:
		return false
	}
}

// DriftResolutionAction identifies a tenant-owned Workbench resolution choice.
type DriftResolutionAction string

const (
	DriftActionAutoAliased        DriftResolutionAction = "auto_aliased"
	DriftActionAppendSignature    DriftResolutionAction = "append_signature"
	DriftActionEscalateRegression DriftResolutionAction = "escalate_regression"
	DriftActionLinkFixPR          DriftResolutionAction = "link_fix_pr"
)

// DriftIncidentSummaryDTO is the list/queue representation of a drift_incidents row.
type DriftIncidentSummaryDTO struct {
	ID                        uuid.UUID            `json:"id"`
	OrgID                     uuid.UUID            `json:"org_id"`
	RepoID                    uuid.UUID            `json:"repo_id"`
	RepoGithubFullName        string               `json:"repo_github_full_name"`
	QuarantineRecordID        uuid.UUID            `json:"quarantine_record_id"`
	TestSpecID                uuid.UUID            `json:"test_spec_id"`
	TriggerResultID           uuid.UUID            `json:"trigger_result_id"`
	Suite                     string               `json:"suite"`
	FilePath                  string               `json:"file_path"`
	CanonicalName             string               `json:"canonical_name"`
	VariantKey                string               `json:"variant_key"`
	SpecCurrentState          State                `json:"spec_current_state"`
	QuarantineStatus          State                `json:"quarantine_status"`
	EnforcementMode           string               `json:"enforcement_mode"`
	ReasonSummary             string               `json:"reason_summary"`
	OwnerHandle               string               `json:"owner_handle"`
	ObservedHash              string               `json:"observed_hash"`
	ObservedErrorType         string               `json:"observed_error_type"`
	ObservedNormalizedMessage string               `json:"observed_normalized_message"`
	ObservedStackAnchor       []string             `json:"observed_stack_anchor"`
	ObservedFailedLocator     string               `json:"observed_failed_locator"`
	ClosestSignatureID        *uuid.UUID           `json:"closest_signature_id"`
	VectorSimilarity          *float64             `json:"vector_similarity"`
	EmbeddingModel            *string              `json:"embedding_model"`
	JudgeModel                string               `json:"judge_model"`
	LLMVerdict                drift.Verdict        `json:"llm_verdict"`
	Confidence                float64              `json:"confidence"`
	Explanation               string               `json:"explanation"`
	DiagnosisStatus           DriftDiagnosisStatus `json:"diagnosis_status"`
	AssignedActor             string               `json:"assigned_actor"`
	ResolutionAction          *string              `json:"resolution_action"`
	ResolutionNotes           string               `json:"resolution_notes"`
	FixPRURL                  string               `json:"fix_pr_url"`
	ResolvedByActor           *string              `json:"resolved_by_actor"`
	ResolvedAt                *time.Time           `json:"resolved_at"`
	CreatedAt                 time.Time            `json:"created_at"`
	UpdatedAt                 time.Time            `json:"updated_at"`
}

// DriftObservedResultDTO carries raw failure evidence, artifact URLs, and tenant diagnostic_context.
type DriftObservedResultDTO struct {
	TestRunID         uuid.UUID        `json:"test_run_id"`
	TriggerResultID   uuid.UUID        `json:"trigger_result_id"`
	RunType           string           `json:"run_type"`
	GithubRunID       *string          `json:"github_run_id"`
	Branch            string           `json:"branch"`
	CommitSHA         string           `json:"commit_sha"`
	PRNumber          *int32           `json:"pr_number"`
	RawErrorType      string           `json:"raw_error_type"`
	RawErrorMessage   string           `json:"raw_error_message"`
	RawStackTrace     string           `json:"raw_stack_trace"`
	RawFailedLocator  string           `json:"raw_failed_locator"`
	ArtifactURLs      []map[string]any `json:"artifact_urls"`
	DiagnosticContext map[string]any   `json:"diagnostic_context"`
	DurationMs        int32            `json:"duration_ms"`
	RetryCount        int32            `json:"retry_count"`
	ObservedAt        time.Time        `json:"observed_at"`
}

// DriftIncidentDetailDTO is the full Workbench view for a single drift incident.
type DriftIncidentDetailDTO struct {
	DriftIncidentSummaryDTO
	BaselineSignatures []FailureSignatureDTO  `json:"baseline_signatures"`
	ObservedResult     DriftObservedResultDTO `json:"observed_result"`
}

// ListDriftIncidentsFilter filters GET /api/v1/drift-incidents.
type ListDriftIncidentsFilter struct {
	RepoID             *uuid.UUID
	QuarantineRecordID *uuid.UUID
	Status             *string
	ActiveOnly         bool
	Limit              int32
	Offset             int32
}

// ListDriftIncidentsResponse is returned by GET /api/v1/drift-incidents.
type ListDriftIncidentsResponse struct {
	Items      []DriftIncidentSummaryDTO `json:"items"`
	HasMore    bool                      `json:"has_more"`
	NextOffset *int32                    `json:"next_offset"`
}

// ResolveDriftIncidentInput captures parameters for POST /api/v1/quarantines/{id}/drift/{incident_id}/resolve.
type ResolveDriftIncidentInput struct {
	QuarantineRecordID uuid.UUID
	IncidentID         uuid.UUID
	Action             DriftResolutionAction
	Notes              string
	FixPRURL           string
	TriggerBurnIn      *bool
}

// ResolveDriftIncidentResponse is returned by POST /api/v1/quarantines/{id}/drift/{incident_id}/resolve.
type ResolveDriftIncidentResponse struct {
	Incident DriftIncidentDetailDTO `json:"incident"`
	RerunJob *RerunJobDTO           `json:"rerun_job,omitempty"`
}

// ListDriftIncidents lists Stage 2 drift incidents in the authenticated organization,
// pinning OPEN and DIAGNOSING incidents first.
func (s *Service) ListDriftIncidents(ctx context.Context, f ListDriftIncidentsFilter) (ListDriftIncidentsResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ListDriftIncidentsResponse{}, tenant.ErrMissingTenantContext
	}

	repoFilter := f.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return ListDriftIncidentsResponse{}, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}
	recordFilter := f.QuarantineRecordID
	if tc.QuarantineRecordID != nil {
		if recordFilter != nil && *recordFilter != *tc.QuarantineRecordID {
			return ListDriftIncidentsResponse{}, ErrRecordScopeMismatch
		}
		recordFilter = tc.QuarantineRecordID
	}

	var statusParam pgtype.Text
	if f.Status != nil && strings.TrimSpace(*f.Status) != "" {
		st := DriftDiagnosisStatus(strings.ToUpper(strings.TrimSpace(*f.Status)))
		if !ValidDriftDiagnosisStatus(st) {
			return ListDriftIncidentsResponse{}, ErrInvalidDriftStatus
		}
		statusParam = pgtype.Text{String: string(st), Valid: true}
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

	var resp ListDriftIncidentsResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListDriftIncidents(ctx, sqlcdb.ListDriftIncidentsParams{
			OrgID:              tc.OrgID,
			Limit:              limit + 1,
			Offset:             offset,
			RepoID:             repoFilter,
			QuarantineRecordID: recordFilter,
			DiagnosisStatus:    statusParam,
			ActiveOnly:         f.ActiveOnly,
		})
		if err != nil {
			return err
		}

		hasMore := len(rows) > int(limit)
		if hasMore {
			rows = rows[:limit]
		}
		items := make([]DriftIncidentSummaryDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toDriftIncidentSummaryFromListRow(r))
		}

		var nextOffset *int32
		if hasMore {
			n := offset + int32(len(items))
			nextOffset = &n
		}

		resp = ListDriftIncidentsResponse{
			Items:      items,
			HasMore:    hasMore,
			NextOffset: nextOffset,
		}
		return nil
	})
	return resp, err
}

// ListDriftIncidentsByQuarantine lists all drift incidents for a specific quarantine record.
func (s *Service) ListDriftIncidentsByQuarantine(ctx context.Context, recordID uuid.UUID) ([]DriftIncidentSummaryDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return nil, ErrRecordScopeMismatch
	}

	var items []DriftIncidentSummaryDTO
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

		rows, err := q.ListDriftIncidents(ctx, sqlcdb.ListDriftIncidentsParams{
			OrgID:              tc.OrgID,
			Limit:              100,
			Offset:             0,
			RepoID:             nil,
			QuarantineRecordID: &recordID,
			DiagnosisStatus:    pgtype.Text{},
			ActiveOnly:         false,
		})
		if err != nil {
			return err
		}
		items = make([]DriftIncidentSummaryDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toDriftIncidentSummaryFromListRow(r))
		}
		return nil
	})
	return items, err
}

// GetDriftIncidentDetail returns the complete Workbench view for one drift incident.
func (s *Service) GetDriftIncidentDetail(ctx context.Context, incidentID uuid.UUID) (DriftIncidentDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DriftIncidentDetailDTO{}, tenant.ErrMissingTenantContext
	}

	var detail DriftIncidentDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		d, err := loadDriftIncidentDetailTx(ctx, q, tc.OrgID, incidentID)
		if err != nil {
			return err
		}
		if !tc.AllowsRepo(d.RepoID) {
			return ErrRepoScopeMismatch
		}
		if !tc.AllowsQuarantineRecord(d.QuarantineRecordID) {
			return ErrRecordScopeMismatch
		}
		detail = d
		return nil
	})
	return detail, err
}

// ClaimDriftIncident marks an OPEN/DIAGNOSING drift incident as DIAGNOSING assigned to
// the calling actor and transitions DRIFT_DETECTED -> DIAGNOSING via the centralized state machine.
func (s *Service) ClaimDriftIncident(ctx context.Context, recordID, incidentID uuid.UUID) (DriftIncidentDetailDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DriftIncidentDetailDTO{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return DriftIncidentDetailDTO{}, ErrRecordScopeMismatch
	}

	var detail DriftIncidentDetailDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		incMeta, err := q.GetDriftIncidentByID(ctx, sqlcdb.GetDriftIncidentByIDParams{
			OrgID: tc.OrgID,
			ID:    incidentID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if incMeta.QuarantineRecordID != recordID {
			return ErrNotFound
		}
		if !tc.AllowsRepo(incMeta.RepoID) {
			return ErrRepoScopeMismatch
		}

		// Canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE -> drift_incidents FOR UPDATE.
		spec, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    incMeta.TestSpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rec, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    recordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		inc, err := q.GetDriftIncidentByIDForUpdate(ctx, sqlcdb.GetDriftIncidentByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    incidentID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if inc.QuarantineRecordID != rec.ID {
			return ErrNotFound
		}
		if rec.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}
		if DriftDiagnosisStatus(inc.DiagnosisStatus) != DriftStatusOpen && DriftDiagnosisStatus(inc.DiagnosisStatus) != DriftStatusDiagnosing {
			return ErrDriftIncidentAlreadyResolved
		}

		resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		switch State(rec.Status) {
		case StateDriftDetected:
			if err := ValidateTransition(StateDriftDetected, StateDiagnosing, tc); err != nil {
				return err
			}
			if _, _, err := transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateDiagnosing, resolvedPolicy, map[string]any{
				"drift_incident_id": inc.ID,
				"trigger":           "drift_incident_claimed",
			}); err != nil {
				return err
			}
		case StateDiagnosing:
			// Already DIAGNOSING; allow re-claiming/updating assigned_actor cleanly.
		default:
			return fmt.Errorf("%w: claiming drift requires DRIFT_DETECTED or DIAGNOSING state (current=%s)", ErrInvalidTransition, rec.Status)
		}

		if _, err := q.ClaimDriftIncident(ctx, sqlcdb.ClaimDriftIncidentParams{
			OrgID:         tc.OrgID,
			ID:            inc.ID,
			AssignedActor: tc.ActorID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDriftIncidentAlreadyResolved
			}
			return err
		}

		detail, err = loadDriftIncidentDetailTx(ctx, q, tc.OrgID, inc.ID)
		return err
	})
	return detail, err
}

// ResolveDriftIncident applies a tenant-owned resolution to an OPEN/DIAGNOSING drift incident
// strictly through the centralized state machine and HITL RBAC rules (Invariants #8, #9, #15, #16).
func (s *Service) ResolveDriftIncident(ctx context.Context, in ResolveDriftIncidentInput) (ResolveDriftIncidentResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ResolveDriftIncidentResponse{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(in.QuarantineRecordID) {
		return ResolveDriftIncidentResponse{}, ErrRecordScopeMismatch
	}

	switch in.Action {
	case DriftActionAppendSignature, DriftActionEscalateRegression, DriftActionLinkFixPR:
	default:
		return ResolveDriftIncidentResponse{}, ErrInvalidDriftAction
	}

	notes := strings.TrimSpace(in.Notes)
	fixPRURL := strings.TrimSpace(in.FixPRURL)
	if in.Action == DriftActionLinkFixPR {
		if err := validateHTTPSURL(fixPRURL); err != nil {
			return ResolveDriftIncidentResponse{}, fmt.Errorf("%w: fix_pr_url %v", ErrValidation, err)
		}
	} else {
		fixPRURL = ""
	}

	// Enforce Invariants #15 & #16 upfront before acquiring locks.
	switch in.Action {
	case DriftActionAppendSignature:
		if err := ValidateApprovalAuthority(tc, "resolve drift via append_signature"); err != nil {
			return ResolveDriftIncidentResponse{}, err
		}
	case DriftActionEscalateRegression:
		if err := ValidateApprovalAuthority(tc, "resolve drift via escalate_regression"); err != nil {
			return ResolveDriftIncidentResponse{}, err
		}
	}

	var resp ResolveDriftIncidentResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		incMeta, err := q.GetDriftIncidentByID(ctx, sqlcdb.GetDriftIncidentByIDParams{
			OrgID: tc.OrgID,
			ID:    in.IncidentID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if incMeta.QuarantineRecordID != in.QuarantineRecordID {
			return ErrNotFound
		}
		if !tc.AllowsRepo(incMeta.RepoID) {
			return ErrRepoScopeMismatch
		}

		// Canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE -> drift_incidents FOR UPDATE.
		spec, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    incMeta.TestSpecID,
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
		inc, err := q.GetDriftIncidentByIDForUpdate(ctx, sqlcdb.GetDriftIncidentByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.IncidentID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if inc.QuarantineRecordID != rec.ID {
			return ErrNotFound
		}
		if rec.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}
		if DriftDiagnosisStatus(inc.DiagnosisStatus) != DriftStatusOpen && DriftDiagnosisStatus(inc.DiagnosisStatus) != DriftStatusDiagnosing {
			return ErrDriftIncidentAlreadyResolved
		}

		resolvedPolicy, repoRow, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}

		// For link_fix_pr, bind & canonicalize the PR URL strictly to this repository's GitHub pull request path
		// so operators/agents cannot attach arbitrary unrelated URLs or trailing-slash mismatches.
		if in.Action == DriftActionLinkFixPR {
			canonicalPR, err := normalizeRepoFixPRURL(fixPRURL, repoRow.GithubFullName)
			if err != nil {
				return fmt.Errorf("%w: fix_pr_url %v", ErrValidation, err)
			}
			fixPRURL = canonicalPR
		}

		// Ensure state machine path DRIFT_DETECTED -> DIAGNOSING -> <target> is always respected.
		if State(rec.Status) == StateDriftDetected {
			if err := ValidateTransition(StateDriftDetected, StateDiagnosing, tc); err != nil {
				return err
			}
			rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, StateDiagnosing, resolvedPolicy, map[string]any{
				"drift_incident_id": inc.ID,
				"trigger":           "drift_resolve_auto_claim",
			})
			if err != nil {
				return err
			}
		}
		if State(rec.Status) != StateDiagnosing {
			return fmt.Errorf("%w: resolving drift requires DRIFT_DETECTED or DIAGNOSING state (current=%s)", ErrInvalidTransition, rec.Status)
		}

		var targetState State
		switch in.Action {
		case DriftActionAppendSignature:
			targetState = StateQuarantined
		case DriftActionEscalateRegression:
			targetState = StateRegressionEscalated
		case DriftActionLinkFixPR:
			targetState = StateCandidateRecovery
		}

		if err := ValidateTransition(StateDiagnosing, targetState, tc); err != nil {
			return err
		}

		// Attach observed failure signature when resolving via append_signature.
		// If declarative fingerprint rules were updated after this drift incident opened,
		// recompute the active-rule signature from raw test_run_results (or normalized fallback)
		// so future runs match immediately and legacy hashes are never mis-stamped with newRev.
		if in.Action == DriftActionAppendSignature {
			stackBytes := inc.ObservedStackAnchor
			if len(stackBytes) == 0 {
				stackBytes = []byte("[]")
			}
			activeRev := resolvedPolicy.Effective.FingerprintRulesRevision
			if activeRev == "" {
				if _, err := q.UpsertFailureSignature(ctx, sqlcdb.UpsertFailureSignatureParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					StructuralHash:     inc.ObservedHash,
					ErrorType:          inc.ObservedErrorType,
					NormalizedMessage:  inc.ObservedNormalizedMessage,
					StackAnchor:        stackBytes,
					FailedLocator:      inc.ObservedFailedLocator,
					IsPrimary:          false,
					RulesRevision:      "",
				}); err != nil {
					return err
				}
			} else {
				compiledFP, _ := fingerprint.CompileStage1Options(resolvedPolicy.Effective.FingerprintOptions())
				activeAttached := false
				if rawRow, rErr := q.GetTestRunResultForDrift(ctx, sqlcdb.GetTestRunResultForDriftParams{
					OrgID: tc.OrgID,
					ID:    inc.TriggerResultID,
				}); rErr == nil {
					rawInput := fingerprint.FailureInput{
						ErrorType:     rawRow.ErrorType,
						ErrorMessage:  rawRow.ErrorMessage,
						StackTrace:    rawRow.StackTrace,
						FailedLocator: rawRow.FailedLocator,
					}
					if hasFailureSignal(rawInput) {
						activeFP := fingerprint.ComputeStage1WithCompiled(rawInput, compiledFP)
						if _, err := insertSignatureTx(ctx, q, tc.OrgID, rec.ID, activeFP, false, activeRev); err != nil {
							return err
						}
						activeAttached = true
						// Also retain the incident's original observed_hash without mis-stamping activeRev
						// when it differs from the recomputed active-rule hash.
						if activeFP.StructuralHash != inc.ObservedHash {
							if _, err := q.UpsertFailureSignature(ctx, sqlcdb.UpsertFailureSignatureParams{
								OrgID:              tc.OrgID,
								QuarantineRecordID: rec.ID,
								StructuralHash:     inc.ObservedHash,
								ErrorType:          inc.ObservedErrorType,
								NormalizedMessage:  inc.ObservedNormalizedMessage,
								StackAnchor:        stackBytes,
								FailedLocator:      inc.ObservedFailedLocator,
								IsPrimary:          false,
								RulesRevision:      "",
							}); err != nil {
								return err
							}
						}
					}
				} else if !errors.Is(rErr, pgx.ErrNoRows) {
					return rErr
				}
				if !activeAttached {
					var anchor []string
					_ = json.Unmarshal(stackBytes, &anchor)
					if migrated, changed := fingerprint.MigrateNormalizedSignature(
						inc.ObservedErrorType, inc.ObservedNormalizedMessage, anchor, inc.ObservedFailedLocator, compiledFP,
					); changed {
						if _, err := insertSignatureTx(ctx, q, tc.OrgID, rec.ID, migrated, false, activeRev); err != nil {
							return err
						}
					}
					if _, err := q.UpsertFailureSignature(ctx, sqlcdb.UpsertFailureSignatureParams{
						OrgID:              tc.OrgID,
						QuarantineRecordID: rec.ID,
						StructuralHash:     inc.ObservedHash,
						ErrorType:          inc.ObservedErrorType,
						NormalizedMessage:  inc.ObservedNormalizedMessage,
						StackAnchor:        stackBytes,
						FailedLocator:      inc.ObservedFailedLocator,
						IsPrimary:          false,
						RulesRevision:      "",
					}); err != nil {
						return err
					}
				}
			}
		}

		if _, err := q.ResolveDriftIncident(ctx, sqlcdb.ResolveDriftIncidentParams{
			OrgID:            tc.OrgID,
			ID:               inc.ID,
			ResolutionAction: pgtype.Text{String: string(in.Action), Valid: true},
			ResolutionNotes:  notes,
			FixPrUrl:         fixPRURL,
			ResolvedByActor:  pgtype.Text{String: tc.ActorID, Valid: true},
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDriftIncidentAlreadyResolved
			}
			return err
		}

		// Record Layer 3 human-agreement feedback against originating drift_judge call if present.
		if in.Action == DriftActionAppendSignature || in.Action == DriftActionEscalateRegression {
			driftSurface := "api"
			if strings.HasPrefix(tc.ActorID, "slack:") {
				driftSurface = "slack"
			}
			if err := recordDriftHumanFeedbackTx(ctx, q, tc.OrgID, spec.RepoID, rec.ID, spec.ID, inc, in.Action, driftSurface, notes, tc.ActorID); err != nil {
				return err
			}
		}

		switch in.Action {
		case DriftActionAppendSignature:
			if err := q.ResolveSiblingDriftIncidentsByHash(ctx, sqlcdb.ResolveSiblingDriftIncidentsByHashParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				ObservedHash:       inc.ObservedHash,
				ResolutionAction:   pgtype.Text{String: string(in.Action), Valid: true},
				ResolutionNotes:    notes,
				ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
				ID:                 inc.ID,
			}); err != nil {
				return err
			}
		case DriftActionEscalateRegression, DriftActionLinkFixPR:
			// Record is exiting drift diagnosis altogether; resolve all remaining OPEN/DIAGNOSING
			// incidents for this record so none are left stranded in an un-actionable state.
			if err := q.ResolveAllActiveDriftIncidentsByRecord(ctx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				ResolutionAction:   pgtype.Text{String: string(in.Action), Valid: true},
				ResolutionNotes:    notes,
				FixPrUrl:           fixPRURL,
				ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
				ExcludeID:          &inc.ID,
			}); err != nil {
				return err
			}
			if in.Action == DriftActionLinkFixPR && fixPRURL != "" {
				updatedRec, err := q.UpdateQuarantineFixPRURL(ctx, sqlcdb.UpdateQuarantineFixPRURLParams{
					OrgID:    tc.OrgID,
					ID:       rec.ID,
					FixPrUrl: fixPRURL,
				})
				if err != nil {
					return err
				}
				rec = updatedRec
			}
		}

		extra := map[string]any{
			"drift_incident_id": inc.ID,
			"resolution_action": in.Action,
			"resolution_notes":  notes,
		}
		if fixPRURL != "" {
			extra["fix_pr_url"] = fixPRURL
		}
		if in.Action == DriftActionAppendSignature {
			extra["appended_signature_hash"] = inc.ObservedHash
		}

		// For append_signature, only transition DIAGNOSING -> QUARANTINED once zero OTHER
		// distinct active drift incidents remain on this quarantine record.
		shouldTransitionRecord := true
		if in.Action == DriftActionAppendSignature {
			remaining, err := q.CountActiveDriftIncidentsByRecord(ctx, sqlcdb.CountActiveDriftIncidentsByRecordParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
			})
			if err != nil {
				return err
			}
			if remaining > 0 {
				shouldTransitionRecord = false
				extra["remaining_active_drift_incidents"] = remaining
				extra["resolved_policy"] = resolvedPolicy
				payloadBytes, err := json.Marshal(extra)
				if err != nil {
					return err
				}
				if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
					OrgID:       tc.OrgID,
					EventType:   "quarantine.drift.signature_appended",
					AggregateID: rec.ID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     payloadBytes,
				}); err != nil {
					return err
				}
			}
		}

		if shouldTransitionRecord {
			rec, spec, err = transitionRecordSystemTx(ctx, q, tx, s.jobInserter(), tc, rec, spec, targetState, resolvedPolicy, extra)
			if err != nil {
				return err
			}
		}

		// Trigger Burn-In verification ONLY when explicitly opted in via trigger_burn_in=true
		// (confirming the linked fix PR is already merged on the repository's default_branch).
		// When requested, NEVER silently skip on a missing job queue — createRerunInTx fails
		// closed with ErrJobQueueUnavailable (503) and rolls back this transaction.
		var rerunDTO *RerunJobDTO
		if in.Action == DriftActionLinkFixPR && in.TriggerBurnIn != nil && *in.TriggerBurnIn {
			if rec.RecoveryCycle > 0 {
				if err := q.CancelStaleActiveBurnInJobs(ctx, sqlcdb.CancelStaleActiveBurnInJobsParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RecoveryCycle:      rec.RecoveryCycle - 1,
				}); err != nil {
					return err
				}
			}
			defaultBranch := strings.TrimSpace(repoRow.DefaultBranch)
			if defaultBranch == "" {
				defaultBranch = "main"
			}
			jobRow, err := s.createRerunInTx(ctx, q, tx, tc, createRerunTxParams{
				RepoID:             spec.RepoID,
				QuarantineRecordID: rec.ID,
				TestSpecID:         spec.ID,
				Mode:               RerunModeBurnIn,
				TriggerReason:      "drift_fix_pr_linked",
				Ref:                defaultBranch,
				RecoveryCycle:      rec.RecoveryCycle,
				TargetIterations:   int32(resolvedPolicy.Effective.BurnInRuns),
				ResolvedPolicy:     resolvedPolicy,
			})
			if err != nil {
				if errors.Is(err, ErrActiveRerunExists) {
					existing, gErr := q.GetActiveRerunJobByRecordAndMode(ctx, sqlcdb.GetActiveRerunJobByRecordAndModeParams{
						OrgID:              tc.OrgID,
						QuarantineRecordID: rec.ID,
						Mode:               string(RerunModeBurnIn),
					})
					if gErr != nil {
						return gErr
					}
					dto := toRerunJobDTO(existing)
					rerunDTO = &dto
				} else {
					return err
				}
			} else {
				dto := toRerunJobDTO(jobRow)
				rerunDTO = &dto
			}
		}

		detail, err := loadDriftIncidentDetailTx(ctx, q, tc.OrgID, inc.ID)
		if err != nil {
			return err
		}
		resp = ResolveDriftIncidentResponse{
			Incident: detail,
			RerunJob: rerunDTO,
		}
		return nil
	})
	return resp, err
}

func loadDriftIncidentDetailTx(ctx context.Context, q *sqlcdb.Queries, orgID, incidentID uuid.UUID) (DriftIncidentDetailDTO, error) {
	row, err := q.GetDriftIncidentDetailByID(ctx, sqlcdb.GetDriftIncidentDetailByIDParams{
		OrgID: orgID,
		ID:    incidentID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DriftIncidentDetailDTO{}, ErrNotFound
		}
		return DriftIncidentDetailDTO{}, err
	}

	sigs, err := listSignaturesDTOTx(ctx, q, orgID, row.QuarantineRecordID)
	if err != nil {
		return DriftIncidentDetailDTO{}, err
	}

	var artifacts []map[string]any
	if len(row.ArtifactUrls) > 0 {
		_ = json.Unmarshal(row.ArtifactUrls, &artifacts)
	}
	if artifacts == nil {
		artifacts = []map[string]any{}
	}

	var diagCtx map[string]any
	if len(row.DiagnosticContext) > 0 {
		_ = json.Unmarshal(row.DiagnosticContext, &diagCtx)
	}
	if diagCtx == nil {
		diagCtx = map[string]any{}
	}

	var ghRunID *string
	if row.GithubRunID.Valid {
		v := row.GithubRunID.String
		ghRunID = &v
	}
	var prNum *int32
	if row.PrNumber.Valid {
		v := row.PrNumber.Int32
		prNum = &v
	}

	summary := toDriftIncidentSummary(
		row.ID, row.OrgID, row.RepoID, row.RepoGithubFullName,
		row.QuarantineRecordID, row.TestSpecID, row.TriggerResultID,
		row.Suite, row.FilePath, row.CanonicalName, row.VariantKey,
		row.SpecCurrentState, row.QuarantineStatus, row.EnforcementMode,
		row.ReasonSummary, row.OwnerHandle,
		row.ObservedHash, row.ObservedErrorType, row.ObservedNormalizedMessage,
		row.ObservedStackAnchor, row.ObservedFailedLocator,
		row.ClosestSignatureID, row.VectorSimilarity, row.EmbeddingModel,
		row.JudgeModel, row.LlmVerdict, row.Confidence, row.Explanation,
		row.DiagnosisStatus, row.AssignedActor, row.ResolutionAction,
		row.ResolutionNotes, row.FixPrUrl, row.ResolvedByActor, row.ResolvedAt,
		row.CreatedAt, row.UpdatedAt,
	)

	return DriftIncidentDetailDTO{
		DriftIncidentSummaryDTO: summary,
		BaselineSignatures:      sigs,
		ObservedResult: DriftObservedResultDTO{
			TestRunID:         row.TestRunID,
			TriggerResultID:   row.TriggerResultID,
			RunType:           row.RunType,
			GithubRunID:       ghRunID,
			Branch:            row.Branch,
			CommitSHA:         row.CommitSha,
			PRNumber:          prNum,
			RawErrorType:      row.RawErrorType,
			RawErrorMessage:   row.RawErrorMessage,
			RawStackTrace:     row.RawStackTrace,
			RawFailedLocator:  row.RawFailedLocator,
			ArtifactURLs:      artifacts,
			DiagnosticContext: diagCtx,
			DurationMs:        row.DurationMs,
			RetryCount:        row.RetryCount,
			ObservedAt:        row.ObservedAt,
		},
	}, nil
}

func toDriftIncidentSummaryFromListRow(r sqlcdb.ListDriftIncidentsRow) DriftIncidentSummaryDTO {
	return toDriftIncidentSummary(
		r.ID, r.OrgID, r.RepoID, r.RepoGithubFullName,
		r.QuarantineRecordID, r.TestSpecID, r.TriggerResultID,
		r.Suite, r.FilePath, r.CanonicalName, r.VariantKey,
		r.SpecCurrentState, r.QuarantineStatus, r.EnforcementMode,
		r.ReasonSummary, r.OwnerHandle,
		r.ObservedHash, r.ObservedErrorType, r.ObservedNormalizedMessage,
		r.ObservedStackAnchor, r.ObservedFailedLocator,
		r.ClosestSignatureID, r.VectorSimilarity, r.EmbeddingModel,
		r.JudgeModel, r.LlmVerdict, r.Confidence, r.Explanation,
		r.DiagnosisStatus, r.AssignedActor, r.ResolutionAction,
		r.ResolutionNotes, r.FixPrUrl, r.ResolvedByActor, r.ResolvedAt,
		r.CreatedAt, r.UpdatedAt,
	)
}

func toDriftIncidentSummary(
	id, orgID, repoID uuid.UUID,
	repoFullName string,
	quarantineRecordID, testSpecID, triggerResultID uuid.UUID,
	suite, filePath, canonicalName, variantKey string,
	specState, quarantineStatus, enforcementMode, reasonSummary, ownerHandle string,
	observedHash, observedErrorType, observedNormMsg string,
	observedStackAnchorRaw []byte,
	observedFailedLocator string,
	closestSigID *uuid.UUID,
	vectorSim pgtype.Float8,
	embeddingModel pgtype.Text,
	judgeModel, llmVerdict string,
	confidence float64,
	explanation, diagnosisStatus, assignedActor string,
	resolutionAction pgtype.Text,
	resolutionNotes, fixPRURL string,
	resolvedByActor pgtype.Text,
	resolvedAt *time.Time,
	createdAt, updatedAt time.Time,
) DriftIncidentSummaryDTO {
	var stackAnchor []string
	if len(observedStackAnchorRaw) > 0 {
		_ = json.Unmarshal(observedStackAnchorRaw, &stackAnchor)
	}
	if stackAnchor == nil {
		stackAnchor = []string{}
	}

	var simPtr *float64
	if vectorSim.Valid {
		v := vectorSim.Float64
		simPtr = &v
	}
	var embModelPtr *string
	if embeddingModel.Valid {
		v := embeddingModel.String
		embModelPtr = &v
	}
	var resActionPtr *string
	if resolutionAction.Valid {
		v := resolutionAction.String
		resActionPtr = &v
	}
	var resByPtr *string
	if resolvedByActor.Valid {
		v := resolvedByActor.String
		resByPtr = &v
	}

	return DriftIncidentSummaryDTO{
		ID:                        id,
		OrgID:                     orgID,
		RepoID:                    repoID,
		RepoGithubFullName:        repoFullName,
		QuarantineRecordID:        quarantineRecordID,
		TestSpecID:                testSpecID,
		TriggerResultID:           triggerResultID,
		Suite:                     suite,
		FilePath:                  filePath,
		CanonicalName:             canonicalName,
		VariantKey:                variantKey,
		SpecCurrentState:          State(specState),
		QuarantineStatus:          State(quarantineStatus),
		EnforcementMode:           enforcementMode,
		ReasonSummary:             reasonSummary,
		OwnerHandle:               ownerHandle,
		ObservedHash:              observedHash,
		ObservedErrorType:         observedErrorType,
		ObservedNormalizedMessage: observedNormMsg,
		ObservedStackAnchor:       stackAnchor,
		ObservedFailedLocator:     observedFailedLocator,
		ClosestSignatureID:        closestSigID,
		VectorSimilarity:          simPtr,
		EmbeddingModel:            embModelPtr,
		JudgeModel:                judgeModel,
		LLMVerdict:                drift.Verdict(llmVerdict),
		Confidence:                confidence,
		Explanation:               explanation,
		DiagnosisStatus:           DriftDiagnosisStatus(diagnosisStatus),
		AssignedActor:             assignedActor,
		ResolutionAction:          resActionPtr,
		ResolutionNotes:           resolutionNotes,
		FixPRURL:                  fixPRURL,
		ResolvedByActor:           resByPtr,
		ResolvedAt:                resolvedAt,
		CreatedAt:                 createdAt,
		UpdatedAt:                 updatedAt,
	}
}

func validateHTTPSURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}
	if len(raw) > 2048 {
		return errors.New("must be at most 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("must be a valid URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("must use https:// scheme")
	}
	if u.Hostname() == "" {
		return errors.New("must include a host")
	}
	if u.User != nil {
		return errors.New("must not embed user credentials")
	}
	return nil
}

// normalizeRepoFixPRURL ensures fix_pr_url points to a pull request on this exact repository
// (https://github.com/{owner}/{repo}/pull/{number}) with no query/fragment/credentials,
// returning the canonical URL (no trailing slash, normalized PR integer).
func normalizeRepoFixPRURL(raw, repoFullName string) (string, error) {
	if err := validateHTTPSURL(raw); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("must be a valid URL")
	}
	if !strings.EqualFold(u.Hostname(), "github.com") || u.Port() != "" {
		return "", errors.New("must point to https://github.com")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must not include query parameters or fragments")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 4 || !strings.EqualFold(parts[2], "pull") {
		return "", errors.New("must match https://github.com/<owner>/<repo>/pull/<number>")
	}
	prNum, err := strconv.Atoi(parts[3])
	if err != nil || prNum <= 0 {
		return "", errors.New("must end with a positive pull request number")
	}
	expectedRepo := strings.TrimSpace(repoFullName)
	actualRepo := parts[0] + "/" + parts[1]
	if expectedRepo != "" && !strings.EqualFold(actualRepo, expectedRepo) {
		return "", fmt.Errorf("must reference repository %q (got %q)", expectedRepo, actualRepo)
	}
	canonRepo := actualRepo
	if expectedRepo != "" {
		canonRepo = expectedRepo
	}
	return fmt.Sprintf("https://github.com/%s/pull/%d", canonRepo, prNum), nil
}
