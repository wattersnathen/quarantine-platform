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
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/ownership"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	JobKindResolveOwnership       = "ownership.resolve"
	JobKindSLASweep               = "sla.sweep"
	JobKindStaleSpecRetire        = "spec.retire_sweep"
	SLATierOwner            int16 = 1
	SLATierTeam             int16 = 2
	SLATierEM               int16 = 3
)

// ErrGitHubInstallationUnauthorized is returned when a repository lacks an authorized
// org_github_installations binding for outbound GitHub API calls (CWE-862).
var ErrGitHubInstallationUnauthorized = errors.New("repository is not bound to an authorized GitHub installation for this organization")

// ResolveOwnershipArgs carries tenant-scoped identity for async CODEOWNERS + git blame resolution.
type ResolveOwnershipArgs struct {
	OrgID              uuid.UUID `json:"org_id" river:"unique"`
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id" river:"unique"`
	Force              bool      `json:"force,omitempty"`
}

func (ResolveOwnershipArgs) Kind() string { return JobKindResolveOwnership }

func (ResolveOwnershipArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 4,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// SLASweepArgs triggers a tenant-isolated periodic SLA breach & escalation sweep.
type SLASweepArgs struct{}

func (SLASweepArgs) Kind() string { return JobKindSLASweep }

func (SLASweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 3,
	}
}

// StaleSpecRetireSweepArgs triggers a tenant-isolated periodic stale-spec retirement sweep.
type StaleSpecRetireSweepArgs struct{}

func (StaleSpecRetireSweepArgs) Kind() string { return JobKindStaleSpecRetire }

func (StaleSpecRetireSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 3,
	}
}

// ResolveOwnershipResponse is returned by POST /api/v1/quarantines/{id}/resolve-owner.
type ResolveOwnershipResponse struct {
	Resolved    bool                `json:"resolved"`
	OwnerHandle string              `json:"owner_handle"`
	OwnerTeam   string              `json:"owner_team"`
	OwnerSource string              `json:"owner_source"`
	Detail      QuarantineDetailDTO `json:"detail"`
}

// SetOwnershipClient configures the tenant-bound GitHub ownership client (CODEOWNERS + git blame).
func (s *Service) SetOwnershipClient(c github.OwnershipClient) {
	s.ownerMu.Lock()
	s.ownerClient = c
	s.ownerMu.Unlock()
}

func (s *Service) ownershipClient() github.OwnershipClient {
	s.ownerMu.RLock()
	c := s.ownerClient
	s.ownerMu.RUnlock()
	return c
}

// ResolveQuarantineOwnership resolves ownership for a quarantine record via CODEOWNERS
// and git blame fallback, strictly performing outbound GitHub calls outside any DB tx
// and enforcing tenant-bound GitHub installation authorization (Invariants #12, #23).
func (s *Service) ResolveQuarantineOwnership(ctx context.Context, recordID uuid.UUID, force bool) (ResolveOwnershipResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ResolveOwnershipResponse{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return ResolveOwnershipResponse{}, ErrRecordScopeMismatch
	}
	if force {
		// Overwriting an existing manual owner requires human approval authority.
		if err := ValidateApprovalAuthority(tc, "force resolve quarantine ownership"); err != nil {
			return ResolveOwnershipResponse{}, err
		}
	}

	// Step 1: Short tenant-scoped read transaction.
	var ownCtx sqlcdb.GetOwnershipResolutionContextRow
	var detail QuarantineDetailDTO
	var pathPrefixes []string
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, rErr := q.GetOwnershipResolutionContext(ctx, sqlcdb.GetOwnershipResolutionContextParams{
			OrgID: tc.OrgID,
			ID:    recordID,
		})
		if rErr != nil {
			if errors.Is(rErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return rErr
		}
		if !tc.AllowsRepo(row.RepoID) {
			return ErrRepoScopeMismatch
		}
		ownCtx = row
		if !force && row.RecordOwnerSource == ownership.SourceManual && strings.TrimSpace(row.OwnerHandle) != "" {
			var dErr error
			detail, dErr = loadQuarantineDetailTx(ctx, q, tc.OrgID, recordID, true)
			return dErr
		}
		if ghCfg, gErr := q.GetIntegrationConfig(ctx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    tc.OrgID,
			Provider: IntegrationProviderGitHub,
		}); gErr == nil && ghCfg.Enabled {
			var ghSettings GitHubWebhookSettings
			if json.Unmarshal(ghCfg.Settings, &ghSettings) == nil {
				pathPrefixes = ghSettings.PathPrefixes
			}
		} else if gErr != nil && !errors.Is(gErr, pgx.ErrNoRows) {
			return gErr
		}
		return nil
	})
	if err != nil {
		return ResolveOwnershipResponse{}, err
	}

	// Preserve explicit manual ownership when force=false (zero outbound calls).
	if !force && ownCtx.RecordOwnerSource == ownership.SourceManual && strings.TrimSpace(ownCtx.OwnerHandle) != "" {
		return ResolveOwnershipResponse{
			Resolved:    false,
			OwnerHandle: detail.OwnerHandle,
			OwnerTeam:   detail.OwnerTeam,
			OwnerSource: detail.OwnerSource,
			Detail:      detail,
		}, nil
	}
	if ownCtx.ResolvedAt != nil {
		return ResolveOwnershipResponse{}, ErrRecordAlreadyResolved
	}

	client := s.ownershipClient()
	if !github.OwnershipClientConfigured(client) {
		return ResolveOwnershipResponse{}, github.ErrOwnershipUnconfigured
	}

	// Step 1b: Defense-in-depth CWE-862 installation verification before ANY outbound call.
	if err := verifyOwnershipInstallationBinding(client, ownCtx); err != nil {
		return ResolveOwnershipResponse{}, err
	}

	// Step 2: Outbound GitHub CODEOWNERS + git blame resolution strictly outside any DB tx (Invariant #12).
	ref := strings.TrimSpace(ownCtx.DefaultBranch)
	if ref == "" {
		ref = "main"
	}
	res, err := client.ResolveOwnership(ctx, github.OwnershipRequest{
		OrgID:          tc.OrgID,
		InstallationID: ownCtx.GithubInstallationID.Int64,
		RepoFullName:   ownCtx.GithubFullName,
		Ref:            ref,
		FilePath:       ownCtx.FilePath,
		PathPrefixes:   pathPrefixes,
	})
	if err != nil {
		return ResolveOwnershipResponse{}, err
	}

	// Step 3: Short tenant-scoped state-guarded write transaction.
	var resp ResolveOwnershipResponse
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		applied, aErr := applyResolvedOwnershipTx(ctx, q, tc, ownCtx.QuarantineRecordID, ownCtx.TestSpecID, res, force)
		if aErr != nil {
			return aErr
		}
		d, dErr := loadQuarantineDetailTx(ctx, q, tc.OrgID, recordID, true)
		if dErr != nil {
			return dErr
		}
		resp = ResolveOwnershipResponse{
			Resolved:    applied,
			OwnerHandle: d.OwnerHandle,
			OwnerTeam:   d.OwnerTeam,
			OwnerSource: d.OwnerSource,
			Detail:      d,
		}
		return nil
	})
	return resp, err
}

func verifyOwnershipInstallationBinding(client github.OwnershipClient, ownCtx sqlcdb.GetOwnershipResolutionContextRow) error {
	requiresBinding := github.OwnershipClientRequiresInstallationBinding(client) || ownCtx.GithubInstallationID.Valid
	if !requiresBinding {
		return nil
	}
	if !ownCtx.GithubInstallationID.Valid ||
		!ownCtx.InstallationAccountLogin.Valid ||
		!github.InstallationAuthorizesRepo(
			ownCtx.InstallationAccountLogin.String,
			ownCtx.InstallationAllowedRepos,
			ownCtx.GithubFullName,
		) {
		return fmt.Errorf("%w: %s", ErrGitHubInstallationUnauthorized, ownCtx.GithubFullName)
	}
	return nil
}

func applyResolvedOwnershipTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tc tenant.Context,
	recordID, specID uuid.UUID,
	res github.OwnershipResult,
	force bool,
) (bool, error) {
	if !res.Resolved || (strings.TrimSpace(res.OwnerHandle) == "" && strings.TrimSpace(res.OwnerTeam) == "") {
		return false, nil
	}

	// Enforce strict canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE
	// to prevent AB-BA deadlocks with TransitionQuarantine, IngestRun, and StaleSpecRetireSweepWorker.
	specLocked, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
		OrgID: tc.OrgID,
		ID:    specID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	recLocked, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
		OrgID: tc.OrgID,
		ID:    recordID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	// Abort cleanly if the quarantine record was resolved concurrently while GitHub lookup was in flight.
	if recLocked.ResolvedAt != nil || recLocked.TestSpecID != specID {
		return false, nil
	}

	// Mutate parent (test_specs) before child (quarantine_records) in canonical lock order.
	// Always apply the resolved team (including clearing obsolete automatic teams when CODEOWNERS
	// removes a team) while preserving manual teams via the SQL owner_source <> 'manual' guard.
	appliedTeam := specLocked.OwnerTeam
	appliedSpecSource := specLocked.OwnerSource
	updatedSpec := false
	nextTeam := strings.TrimSpace(res.OwnerTeam)
	if force || specLocked.OwnerSource != ownership.SourceManual {
		if updated, err := q.UpdateTestSpecOwnership(ctx, sqlcdb.UpdateTestSpecOwnershipParams{
			OrgID:       tc.OrgID,
			ID:          specID,
			OwnerTeam:   nextTeam,
			OwnerSource: res.Source,
			Column5:     force,
		}); err == nil {
			appliedTeam = updated.OwnerTeam
			appliedSpecSource = updated.OwnerSource
			if updated.OwnerTeam != specLocked.OwnerTeam || updated.OwnerSource != specLocked.OwnerSource {
				updatedSpec = true
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
	}

	appliedHandle := recLocked.OwnerHandle
	appliedRecordSource := recLocked.OwnerSource
	updatedRecord := false
	if handle := strings.TrimSpace(res.OwnerHandle); handle != "" {
		if updated, err := q.UpdateQuarantineOwnership(ctx, sqlcdb.UpdateQuarantineOwnershipParams{
			OrgID:       tc.OrgID,
			ID:          recordID,
			OwnerHandle: handle,
			OwnerSource: res.Source,
			Column5:     force,
		}); err == nil {
			appliedHandle = updated.OwnerHandle
			appliedRecordSource = updated.OwnerSource
			if updated.OwnerHandle != recLocked.OwnerHandle || updated.OwnerSource != recLocked.OwnerSource {
				updatedRecord = true
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
	}

	if !updatedRecord && !updatedSpec {
		return false, nil
	}

	// Emit the audit event strictly with the values that were actually applied/persisted
	// (never echoing a handle or team rejected by the manual-owner guard).
	payload, err := json.Marshal(map[string]any{
		"quarantine_record_id": recordID,
		"test_spec_id":         specID,
		"owner_handle":         appliedHandle,
		"owner_source":         appliedRecordSource,
		"owner_team":           appliedTeam,
		"spec_owner_source":    appliedSpecSource,
		"forced":               force,
	})
	if err != nil {
		return false, err
	}
	if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
		OrgID:       tc.OrgID,
		EventType:   "quarantine.ownership.resolved",
		AggregateID: recordID,
		ActorID:     tc.ActorID,
		ActorType:   tc.ActorType,
		Payload:     payload,
	}); err != nil {
		return false, err
	}
	return true, nil
}

// OwnershipResolveWorker asynchronously resolves CODEOWNERS / git blame ownership for newly
// quarantined specs strictly outside any open DB transaction (Invariants #3, #12, #23).
type OwnershipResolveWorker struct {
	river.WorkerDefaults[ResolveOwnershipArgs]
	pool   *pgxpool.Pool
	client github.OwnershipClient
	logger *slog.Logger
}

func (w *OwnershipResolveWorker) Work(ctx context.Context, job *river.Job[ResolveOwnershipArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.QuarantineRecordID == uuid.Nil {
		return river.JobCancel(errors.New("ownership.resolve requires non-nil org_id and quarantine_record_id"))
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindResolveOwnership,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 1: Short tenant-scoped read transaction.
	var ownCtx sqlcdb.GetOwnershipResolutionContextRow
	var pathPrefixes []string
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, rErr := q.GetOwnershipResolutionContext(tenantCtx, sqlcdb.GetOwnershipResolutionContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.QuarantineRecordID,
		})
		if rErr != nil {
			return rErr
		}
		ownCtx = row
		if ghCfg, gErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderGitHub,
		}); gErr == nil && ghCfg.Enabled {
			var ghSettings GitHubWebhookSettings
			if json.Unmarshal(ghCfg.Settings, &ghSettings) == nil {
				pathPrefixes = ghSettings.PathPrefixes
			}
		} else if gErr != nil && !errors.Is(gErr, pgx.ErrNoRows) {
			return gErr
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return river.JobCancel(fmt.Errorf("quarantine record %s not found in org %s", job.Args.QuarantineRecordID, job.Args.OrgID))
		}
		return err
	}

	// Skip resolved records or records with an explicit manual owner (when not forced).
	if ownCtx.ResolvedAt != nil {
		return nil
	}
	if !job.Args.Force && ownCtx.RecordOwnerSource == ownership.SourceManual && strings.TrimSpace(ownCtx.OwnerHandle) != "" {
		return nil
	}

	client := w.client
	if client == nil {
		client = github.UnconfiguredOwnershipClient{Logger: w.logger}
	}

	// Defense-in-depth CWE-862 installation verification before calling GitHub.
	if err := verifyOwnershipInstallationBinding(client, ownCtx); err != nil {
		return river.JobCancel(err)
	}

	// Step 2: Outbound GitHub CODEOWNERS + git blame resolution outside DB tx (Invariant #12).
	ref := strings.TrimSpace(ownCtx.DefaultBranch)
	if ref == "" {
		ref = "main"
	}
	res, err := client.ResolveOwnership(ctx, github.OwnershipRequest{
		OrgID:          job.Args.OrgID,
		InstallationID: ownCtx.GithubInstallationID.Int64,
		RepoFullName:   ownCtx.GithubFullName,
		Ref:            ref,
		FilePath:       ownCtx.FilePath,
		PathPrefixes:   pathPrefixes,
	})
	if err != nil {
		// On worker shutdown or context cancellation, return the error directly so River retries
		// rather than permanently cancelling the ownership job.
		if ctx.Err() != nil {
			return err
		}
		if errors.Is(err, github.ErrOwnershipUnconfigured) || !github.IsRetryable(err) {
			return river.JobCancel(err)
		}
		return err
	}
	if !res.Resolved {
		return nil
	}

	// Step 3: Short tenant-scoped state-guarded write transaction.
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		_, err := applyResolvedOwnershipTx(tenantCtx, q, tc, ownCtx.QuarantineRecordID, ownCtx.TestSpecID, res, job.Args.Force)
		return err
	})
}

// SLASweepWorker iterates org UUIDs via river_list_org_ids() and enters tenant.WithTenantTx
// per org (FORCE ROW LEVEL SECURITY) to fire idempotent, state-guarded SLA escalation alerts:
// Tier 1 (Owner at sla_due_at) -> Tier 2 (Team at +team_hours) -> Tier 3 (EM at +em_hours).
type SLASweepWorker struct {
	river.WorkerDefaults[SLASweepArgs]
	pool   *pgxpool.Pool
	svc    *Service
	logger *slog.Logger
}

func (w *SLASweepWorker) Work(ctx context.Context, _ *river.Job[SLASweepArgs]) error {
	orgIDs, err := sqlcdb.New(w.pool).ListRiverOrgIDs(ctx)
	if err != nil {
		return fmt.Errorf("list org ids for sla sweep: %w", err)
	}

	now := time.Now().UTC()
	var sweepErr error

	for _, orgID := range orgIDs {
		tc := tenant.Context{
			OrgID:     orgID,
			ActorID:   "river:" + JobKindSLASweep,
			ActorType: "system",
		}
		tenantCtx := tenant.WithContext(ctx, tc)

		orgErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
			candidates, err := q.ListSLABreachCandidatesForOrg(tenantCtx, sqlcdb.ListSLABreachCandidatesForOrgParams{
				OrgID:    orgID,
				SlaDueAt: &now,
			})
			if err != nil {
				return err
			}
			if len(candidates) == 0 {
				return nil
			}

			slackEnabled, err := q.HasEnabledIntegrationConfig(tenantCtx, sqlcdb.HasEnabledIntegrationConfigParams{
				OrgID:    orgID,
				Provider: IntegrationProviderSlack,
			})
			if err != nil {
				return err
			}

			for _, cand := range candidates {
				if cand.SlaDueAt == nil {
					continue
				}
				snap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, orgID, cand.RepoID, &policy.SpecMatchContext{
					FilePath: cand.FilePath,
					Suite:    cand.Suite,
					Variant:  cand.VariantKey,
				})
				if err != nil {
					return err
				}

				targetTier, targetRole := computeSLATier(*cand.SlaDueAt, now, snap.Effective)
				if targetTier == 0 {
					continue
				}
				if targetTier < cand.SlaNotifiedTier || (targetTier == cand.SlaNotifiedTier && cand.SlaDeliveryStatus != "FAILED") {
					continue
				}

				deliveryStatus := "DELIVERED"
				if slackEnabled && w.svc.hasJobInserter() {
					deliveryStatus = "PENDING"
				}

				// State-guarded atomic escalation: advances monotonically per tier OR re-arms a
				// FAILED delivery once Slack recovers, guaranteeing zero duplicates across replicas.
				if _, err := q.AdvanceSLANotifiedTier(tenantCtx, sqlcdb.AdvanceSLANotifiedTierParams{
					OrgID:             orgID,
					ID:                cand.QuarantineRecordID,
					SlaNotifiedTier:   targetTier,
					SlaLastNotifiedAt: &now,
					SlaDeliveryStatus: deliveryStatus,
				}); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						continue
					}
					return err
				}

				evPayload, err := json.Marshal(map[string]any{
					"quarantine_record_id": cand.QuarantineRecordID,
					"test_spec_id":         cand.TestSpecID,
					"repo_id":              cand.RepoID,
					"escalation_tier":      targetTier,
					"target_role":          targetRole,
					"owner_handle":         cand.OwnerHandle,
					"owner_team":           cand.OwnerTeam,
					"sla_due_at":           cand.SlaDueAt,
					"breached_by_hours":    int(now.Sub(*cand.SlaDueAt).Hours()),
					"resolved_policy":      snap,
				})
				if err != nil {
					return err
				}
				ev, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
					OrgID:       orgID,
					EventType:   "quarantine.sla.breached",
					AggregateID: cand.QuarantineRecordID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     evPayload,
				})
				if err != nil {
					return err
				}

				if err := enqueueIntegrationNotificationsTx(tenantCtx, q, tx, w.svc.jobInserter(), orgID, integrationNotificationInput{
					EventType:      "quarantine.sla.breached",
					RecordID:       cand.QuarantineRecordID,
					SLATier:        targetTier,
					SLATargetRole:  targetRole,
					IdempotencyKey: fmt.Sprintf("sla_breach:%s:t%d:%s", cand.QuarantineRecordID, targetTier, ev.EventID),
				}); err != nil {
					return err
				}
			}
			return nil
		})
		if orgErr != nil {
			if w.logger != nil {
				w.logger.Error("sla sweep failed for org", "org_id", orgID, "error", orgErr)
			}
			sweepErr = errors.Join(sweepErr, orgErr)
		}
	}

	return sweepErr
}

func computeSLATier(dueAt, now time.Time, eff policy.EffectivePolicy) (int16, string) {
	if now.Before(dueAt) {
		return 0, ""
	}
	overdue := now.Sub(dueAt)
	emDelay := time.Duration(eff.SLAEscalationEMHours) * time.Hour
	teamDelay := time.Duration(eff.SLAEscalationTeamHours) * time.Hour

	if overdue >= emDelay {
		return SLATierEM, "Engineering Manager"
	}
	if overdue >= teamDelay {
		return SLATierTeam, "Team"
	}
	return SLATierOwner, "Owner"
}

// StaleSpecRetireSweepWorker iterates org UUIDs via river_list_org_ids() and enters
// tenant.WithTenantTx per org (FORCE ROW LEVEL SECURITY) to transition QUARANTINED specs
// absent from the default branch beyond resolved_policy.stale_spec_retire_days into RETIRED
// strictly through the centralized state machine (Invariants #7, #8, #9, #10).
type StaleSpecRetireSweepWorker struct {
	river.WorkerDefaults[StaleSpecRetireSweepArgs]
	pool   *pgxpool.Pool
	svc    *Service
	logger *slog.Logger
}

func (w *StaleSpecRetireSweepWorker) Work(ctx context.Context, _ *river.Job[StaleSpecRetireSweepArgs]) error {
	orgIDs, err := sqlcdb.New(w.pool).ListRiverOrgIDs(ctx)
	if err != nil {
		return fmt.Errorf("list org ids for stale spec retire sweep: %w", err)
	}

	now := time.Now().UTC()
	var sweepErr error

	for _, orgID := range orgIDs {
		tc := tenant.Context{
			OrgID:     orgID,
			ActorID:   "river:" + JobKindStaleSpecRetire,
			ActorType: "system",
		}
		tenantCtx := tenant.WithContext(ctx, tc)

		var candidates []sqlcdb.ListStaleQuarantinedSpecsForOrgRow
		listErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			var err error
			candidates, err = q.ListStaleQuarantinedSpecsForOrg(tenantCtx, orgID)
			return err
		})
		if listErr != nil {
			if w.logger != nil {
				w.logger.Error("stale spec retire sweep failed to list candidates for org", "org_id", orgID, "error", listErr)
			}
			sweepErr = errors.Join(sweepErr, listErr)
			continue
		}

		// Execute each candidate retirement in its own short WithTenantQueries transaction so
		// canonical lock order (test_specs -> quarantine_records -> analytics_daily_repo_metrics)
		// is never inverted across multiple candidates in the same repository (Invariant #25).
		for _, cand := range candidates {
			candErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
				snap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, orgID, cand.RepoID, &policy.SpecMatchContext{
					FilePath: cand.FilePath,
					Suite:    cand.Suite,
					Variant:  cand.VariantKey,
				})
				if err != nil {
					return err
				}

				lastActivity := latestDefaultBranchActivity(cand)
				threshold := time.Duration(snap.Effective.StaleSpecRetireDays) * 24 * time.Hour
				if now.Sub(lastActivity) < threshold {
					return nil
				}

				// Acquire locks in canonical order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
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
				if recLocked.ResolvedAt != nil || State(recLocked.Status) != StateQuarantined || State(specLocked.CurrentState) != StateQuarantined {
					return nil
				}

				// Re-check default-branch staleness after locking in case an ingest or heartbeat just
				// updated timestamps. Intentionally ignores unbranched PR last_confirmed_at so PR failures
				// cannot keep a spec alive after it was deleted from the default branch.
				recheckLast := recLocked.CreatedAt
				if recLocked.QuarantinedAt != nil && recLocked.QuarantinedAt.After(recheckLast) {
					recheckLast = *recLocked.QuarantinedAt
				}
				if specLocked.LastSeenOnDefaultBranchAt != nil && specLocked.LastSeenOnDefaultBranchAt.After(recheckLast) {
					recheckLast = *specLocked.LastSeenOnDefaultBranchAt
				}
				if now.Sub(recheckLast) < threshold {
					return nil
				}

				// For skip-mode quarantines, the platform's own manifest prevents execution in normal CI.
				// Never auto-retire a skip-mode spec unless at least one HEARTBEAT rerun on the default
				// branch completed after recheckLast (confirming the spec is genuinely missing from main).
				if recLocked.EnforcementMode == policy.ModeSkip {
					probed, pErr := q.HasCompletedHeartbeatSince(tenantCtx, sqlcdb.HasCompletedHeartbeatSinceParams{
						OrgID:              orgID,
						QuarantineRecordID: recLocked.ID,
						CompletedAt:        &recheckLast,
					})
					if pErr != nil {
						return pErr
					}
					if !probed {
						return nil
					}
				}

				// Transition strictly through the centralized state machine (Invariant #8 & #10).
				_, _, err = transitionRecordSystemTx(
					tenantCtx, q, tx, w.svc.jobInserter(), tc,
					recLocked, specLocked, StateRetired, snap,
					map[string]any{
						"reason":                  "stale_spec_auto_retired",
						"stale_spec_retire_days":  snap.Effective.StaleSpecRetireDays,
						"last_activity_at":        recheckLast.UTC().Format(time.RFC3339),
						"default_branch":          cand.DefaultBranch,
						"enforcement_mode":        recLocked.EnforcementMode,
						"preserved_audit_history": true,
					},
				)
				return err
			})
			if candErr != nil {
				if w.logger != nil {
					w.logger.Error("stale spec retire sweep failed for candidate", "org_id", orgID, "quarantine_record_id", cand.QuarantineRecordID, "error", candErr)
				}
				sweepErr = errors.Join(sweepErr, candErr)
			}
		}
	}

	return sweepErr
}

func latestDefaultBranchActivity(cand sqlcdb.ListStaleQuarantinedSpecsForOrgRow) time.Time {
	latest := cand.CreatedAt
	if cand.QuarantinedAt != nil && cand.QuarantinedAt.After(latest) {
		latest = *cand.QuarantinedAt
	}
	if cand.LastSeenOnDefaultBranchAt != nil && cand.LastSeenOnDefaultBranchAt.After(latest) {
		latest = *cand.LastSeenOnDefaultBranchAt
	}
	return latest
}
