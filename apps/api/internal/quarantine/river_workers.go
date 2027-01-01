package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	// JobKindDispatchRerun dispatches a single deliberate re-run job to GitHub Actions.
	JobKindDispatchRerun = "rerun.dispatch"
	// JobKindHeartbeatSweep periodically sweeps active quarantined specs across orgs.
	JobKindHeartbeatSweep = "rerun.heartbeat_sweep"
)

// DispatchRerunArgs carries the tenant-scoped identity for an outbound workflow_dispatch.
// Every River job embeds OrgID so workers enter tenant.WithTenantTx before querying domain tables.
type DispatchRerunArgs struct {
	OrgID      uuid.UUID `json:"org_id" river:"unique"`
	RerunJobID uuid.UUID `json:"rerun_job_id" river:"unique"`
}

func (DispatchRerunArgs) Kind() string { return JobKindDispatchRerun }

func (DispatchRerunArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// HeartbeatSweepArgs triggers a tenant-isolated heartbeat sweep across organizations.
type HeartbeatSweepArgs struct {
	ForceAll bool `json:"force_all,omitempty"`
}

func (HeartbeatSweepArgs) Kind() string { return JobKindHeartbeatSweep }

func (HeartbeatSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 3,
	}
}

// DispatchRerunWorker loads rerun_jobs inside a short WithTenantTx, verifies the target
// repository is authorized by the organization's bound GitHub installation (CWE-862),
// calls GitHub workflow_dispatch strictly outside any DB transaction (Invariant #12),
// and persists the outcome conditionally (WHERE status = 'PENDING') so late dispatch
// bookkeeping never overwrites progress committed by ingestion.
type DispatchRerunWorker struct {
	river.WorkerDefaults[DispatchRerunArgs]
	pool       *pgxpool.Pool
	dispatcher github.WorkflowDispatcher
	logger     *slog.Logger
}

func (w *DispatchRerunWorker) Work(ctx context.Context, job *river.Job[DispatchRerunArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.RerunJobID == uuid.Nil {
		return river.JobCancel(errors.New("rerun.dispatch requires non-nil org_id and rerun_job_id"))
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindDispatchRerun,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 1: Short tenant-scoped read transaction (FORCE ROW LEVEL SECURITY).
	var dispatchCtx sqlcdb.GetRerunJobDispatchContextRow
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetRerunJobDispatchContext(tenantCtx, sqlcdb.GetRerunJobDispatchContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.RerunJobID,
		})
		if err != nil {
			return err
		}
		dispatchCtx = row
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Fail closed: row does not exist in job.Args.OrgID under RLS. Never retry or leak.
			return river.JobCancel(fmt.Errorf("rerun job %s not found in org %s", job.Args.RerunJobID, job.Args.OrgID))
		}
		return err
	}

	// Idempotency guard: if already dispatched or progressed by ingestion, succeed cleanly.
	if RerunStatus(dispatchCtx.Status) != RerunStatusPending {
		return nil
	}

	// Defense-in-depth authorization check (CWE-862):
	// - When GitHub App per-installation mode is active (or multi-org dispatcher), EVERY repository
	//   must be bound to a verified org_github_installations row owned by this org.
	// - Even in single-org-pinned static token mode (Invariant #23), if the repo records a
	//   github_installation_id, verify it still authorizes github_full_name.
	requiresBinding := github.DispatcherRequiresInstallationBinding(w.dispatcher) || dispatchCtx.GithubInstallationID.Valid
	if requiresBinding {
		if !dispatchCtx.GithubInstallationID.Valid ||
			!dispatchCtx.InstallationAccountLogin.Valid ||
			!github.InstallationAuthorizesRepo(
				dispatchCtx.InstallationAccountLogin.String,
				dispatchCtx.InstallationAllowedRepos,
				dispatchCtx.GithubFullName,
			) {
			authErr := &github.DispatchError{
				StatusCode: 403,
				Retryable:  false,
				Message:    fmt.Sprintf("repository %q is not bound to an authorized GitHub installation for this organization", dispatchCtx.GithubFullName),
			}
			// Persist terminal failure BEFORE cancelling so DB errors remain retryable.
			if dbErr := w.recordDispatchError(tenantCtx, tc, dispatchCtx, authErr, false, job.Attempt, true); dbErr != nil {
				return dbErr
			}
			return river.JobCancel(authErr)
		}
	}

	// Step 2: Outbound GitHub Actions workflow_dispatch strictly outside any DB transaction (Invariant #12).
	traceMode := "off"
	if RerunMode(dispatchCtx.Mode) == RerunModeDiagnose {
		traceMode = "on"
	}
	ref := strings.TrimSpace(dispatchCtx.Ref)
	if ref == "" {
		ref = strings.TrimSpace(dispatchCtx.DefaultBranch)
		if ref == "" {
			ref = "main"
		}
	}
	workflowFile := strings.TrimSpace(dispatchCtx.RerunWorkflowFile)
	if workflowFile == "" {
		workflowFile = "quarantine-rerun.yml"
	}

	dispatchReq := github.WorkflowDispatchRequest{
		OrgID:          job.Args.OrgID,
		InstallationID: dispatchCtx.GithubInstallationID.Int64,
		RepoFullName:   dispatchCtx.GithubFullName,
		WorkflowFile:   workflowFile,
		Ref:            ref,
		Inputs: map[string]string{
			"mode":           dispatchCtx.Mode,
			"rerun_job_id":   dispatchCtx.ID.String(),
			"repo_id":        dispatchCtx.RepoID.String(),
			"suite":          dispatchCtx.Suite,
			"spec_file":      dispatchCtx.FilePath,
			"test_title":     dispatchCtx.TestTitle,
			"canonical_name": dispatchCtx.CanonicalName,
			"variant":        dispatchCtx.VariantKey,
			"repeat_count":   strconv.Itoa(int(dispatchCtx.TargetIterations)),
			"trace":          traceMode,
		},
	}

	dispatchErr := w.dispatcher.DispatchWorkflow(ctx, dispatchReq)

	// Step 3: Short tenant-scoped write transaction preserving any ingestion progress
	// (WHERE status = 'PENDING') and propagating DB persistence failures before JobCancel.
	if dispatchErr != nil {
		retryable := github.IsRetryable(dispatchErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts

		if dbErr := w.recordDispatchError(tenantCtx, tc, dispatchCtx, dispatchErr, retryable, job.Attempt, isFinal); dbErr != nil {
			return dbErr
		}
		if !retryable {
			return river.JobCancel(dispatchErr)
		}
		return dispatchErr
	}

	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.MarkRerunJobDispatched(tenantCtx, sqlcdb.MarkRerunJobDispatchedParams{
			OrgID:   job.Args.OrgID,
			ID:      job.Args.RerunJobID,
			Column3: "",
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Row already progressed via ingestion (RUNNING/PASSED/FAILED); preserve committed state.
				return nil
			}
			return err
		}
		payload, err := json.Marshal(map[string]any{
			"rerun_job_id":   job.Args.RerunJobID,
			"mode":           dispatchCtx.Mode,
			"repo_full_name": dispatchCtx.GithubFullName,
			"workflow_file":  workflowFile,
			"ref":            ref,
			"repeat_count":   dispatchCtx.TargetIterations,
		})
		if err != nil {
			return err
		}
		_, err = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "rerun.dispatched",
			AggregateID: dispatchCtx.QuarantineRecordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		return err
	})
}

func (w *DispatchRerunWorker) recordDispatchError(
	tenantCtx context.Context,
	tc tenant.Context,
	dispatchCtx sqlcdb.GetRerunJobDispatchContextRow,
	dispatchErr error,
	retryable bool,
	attempt int,
	isFinal bool,
) error {
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.MarkRerunJobDispatchError(tenantCtx, sqlcdb.MarkRerunJobDispatchErrorParams{
			OrgID:        dispatchCtx.OrgID,
			ID:           dispatchCtx.ID,
			ErrorMessage: truncateError(dispatchErr.Error(), 1000),
			Column4:      isFinal,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Ingestion already moved this job out of PENDING; do not overwrite committed results.
				return nil
			}
			return err
		}
		if isFinal {
			payload, err := json.Marshal(map[string]any{
				"rerun_job_id": dispatchCtx.ID,
				"mode":         dispatchCtx.Mode,
				"error":        truncateError(dispatchErr.Error(), 1000),
				"retryable":    retryable,
				"attempts":     attempt,
			})
			if err != nil {
				return err
			}
			if _, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       dispatchCtx.OrgID,
				EventType:   "rerun.dispatch.failed",
				AggregateID: dispatchCtx.QuarantineRecordID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     payload,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// HeartbeatSweepWorker iterates org UUIDs from the narrow river_list_org_ids() boundary
// and enters tenant.WithTenantTx per org (strict FORCE ROW LEVEL SECURITY) to repair
// any orphaned PENDING jobs whose River dispatch exhausted retries and schedule HEARTBEAT
// re-run jobs for skip-mode and stale soft_fail quarantined specs.
type HeartbeatSweepWorker struct {
	river.WorkerDefaults[HeartbeatSweepArgs]
	pool   *pgxpool.Pool
	svc    *Service
	schema string
	logger *slog.Logger
}

func (w *HeartbeatSweepWorker) Work(ctx context.Context, job *river.Job[HeartbeatSweepArgs]) error {
	orgIDs, err := sqlcdb.New(w.pool).ListRiverOrgIDs(ctx)
	if err != nil {
		return fmt.Errorf("list org ids for heartbeat sweep: %w", err)
	}

	now := time.Now().UTC()
	var sweepErr error

	for _, orgID := range orgIDs {
		tc := tenant.Context{
			OrgID:     orgID,
			ActorID:   "river:" + JobKindHeartbeatSweep,
			ActorType: "system",
		}
		tenantCtx := tenant.WithContext(ctx, tc)

		orgErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
			// Terminal-state repair: mark any PENDING rerun_jobs whose River dispatch job is
			// already discarded/cancelled as FAILED so a DB blip during retry exhaustion can
			// never leave an active rerun wedged indefinitely.
			if err := repairOrphanedPendingRerunsTx(tenantCtx, tx, w.schema, orgID); err != nil {
				return err
			}
			if err := repairOrphanedPendingAgentDeliveriesTx(tenantCtx, tx, w.schema, orgID); err != nil {
				return err
			}
			if err := repairOrphanedPendingCheckRunsTx(tenantCtx, tx, w.schema, orgID); err != nil {
				return err
			}

			candidates, err := q.ListHeartbeatCandidatesForOrg(tenantCtx, orgID)
			if err != nil {
				return err
			}
			if len(candidates) == 0 {
				return nil
			}

			for _, cand := range candidates {
				snap, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, orgID, cand.RepoID, &policy.SpecMatchContext{
					FilePath: cand.FilePath,
					Suite:    cand.Suite,
					Variant:  cand.VariantKey,
				})
				if err != nil {
					return err
				}

				if !isHeartbeatDue(cand, snap.Effective, now, job.Args.ForceAll) {
					continue
				}

				ref := strings.TrimSpace(cand.DefaultBranch)
				if ref == "" {
					ref = "main"
				}
				_, err = w.svc.createRerunInTx(tenantCtx, q, tx, tc, createRerunTxParams{
					RepoID:             cand.RepoID,
					QuarantineRecordID: cand.QuarantineRecordID,
					TestSpecID:         cand.TestSpecID,
					Mode:               RerunModeHeartbeat,
					TriggerReason:      "heartbeat_schedule",
					Ref:                ref,
					RecoveryCycle:      cand.RecoveryCycle,
					TargetIterations:   1,
					ResolvedPolicy:     snap,
				})
				if err != nil && !errors.Is(err, ErrActiveRerunExists) {
					return err
				}
			}
			return nil
		})
		if orgErr != nil {
			if w.logger != nil {
				w.logger.Error("heartbeat sweep failed for org", "org_id", orgID, "error", orgErr)
			}
			sweepErr = errors.Join(sweepErr, orgErr)
		}
	}

	return sweepErr
}

func repairOrphanedPendingRerunsTx(ctx context.Context, tx pgx.Tx, riverSchema string, orgID uuid.UUID) error {
	schema := strings.TrimSpace(riverSchema)
	if schema == "" {
		schema = db.RiverSchema
	}
	// Runs inside tenant.WithTenantTx (FORCE ROW LEVEL SECURITY on rerun_jobs).
	query := fmt.Sprintf(`
		UPDATE rerun_jobs rj
		SET status = 'FAILED',
		    error_message = COALESCE(NULLIF(rj.error_message, ''), 'dispatch job exhausted retries or was cancelled'),
		    completed_at = COALESCE(rj.completed_at, now()),
		    updated_at = now()
		WHERE rj.org_id = $1
		  AND rj.status = 'PENDING'
		  AND EXISTS (
		      SELECT 1
		      FROM %s.river_job j
		      WHERE j.kind = $2
		        AND j.args->>'rerun_job_id' = rj.id::text
		        AND j.state IN ('discarded', 'cancelled')
		  )
		  AND NOT EXISTS (
		      SELECT 1
		      FROM %s.river_job j2
		      WHERE j2.kind = $2
		        AND j2.args->>'rerun_job_id' = rj.id::text
		        AND j2.state IN ('available', 'pending', 'retryable', 'running', 'scheduled')
		  )
	`, pgx.Identifier{schema}.Sanitize(), pgx.Identifier{schema}.Sanitize())

	_, err := tx.Exec(ctx, query, orgID, JobKindDispatchRerun)
	return err
}

// repairOrphanedPendingAgentDeliveriesTx finalizes any PENDING agent_webhook_deliveries whose
// River delivery job reached discarded/cancelled (e.g., due to a DB blip on the final attempt)
// and atomically revokes any unrevoked agent_scoped_tokens belonging to those failed deliveries.
func repairOrphanedPendingAgentDeliveriesTx(ctx context.Context, tx pgx.Tx, riverSchema string, orgID uuid.UUID) error {
	schema := strings.TrimSpace(riverSchema)
	if schema == "" {
		schema = db.RiverSchema
	}
	// Runs inside tenant.WithTenantTx (FORCE ROW LEVEL SECURITY on agent_webhook_deliveries & agent_scoped_tokens).
	sanitized := pgx.Identifier{schema}.Sanitize()
	query := fmt.Sprintf(`
		WITH finalized AS (
			UPDATE agent_webhook_deliveries d
			SET status = 'FAILED',
			    last_error = COALESCE(NULLIF(d.last_error, ''), 'agent webhook delivery job exhausted retries or was cancelled'),
			    updated_at = now()
			WHERE d.org_id = $1
			  AND d.status = 'PENDING'
			  AND EXISTS (
			      SELECT 1
			      FROM %s.river_job j
			      WHERE j.kind = $2
			        AND j.args->>'delivery_id' = d.id::text
			        AND j.state IN ('discarded', 'cancelled')
			  )
			  AND NOT EXISTS (
			      SELECT 1
			      FROM %s.river_job j2
			      WHERE j2.kind = $2
			        AND j2.args->>'delivery_id' = d.id::text
			        AND j2.state IN ('available', 'pending', 'retryable', 'running', 'scheduled')
			  )
			RETURNING d.org_id, d.id
		)
		UPDATE agent_scoped_tokens t
		SET revoked_at = now()
		FROM finalized f
		WHERE t.org_id = f.org_id
		  AND t.delivery_id = f.id
		  AND t.revoked_at IS NULL
	`, sanitized, sanitized)

	_, err := tx.Exec(ctx, query, orgID, JobKindAgentWebhookDeliver)
	return err
}

// repairOrphanedPendingCheckRunsTx finalizes any PENDING github_check_runs whose River publish
// job reached discarded/cancelled (e.g., due to a DB blip on the final attempt) and clears
// any expired sync_lease_until so stale PENDING rows never wedge indefinitely.
func repairOrphanedPendingCheckRunsTx(ctx context.Context, tx pgx.Tx, riverSchema string, orgID uuid.UUID) error {
	schema := strings.TrimSpace(riverSchema)
	if schema == "" {
		schema = db.RiverSchema
	}
	sanitized := pgx.Identifier{schema}.Sanitize()
	query := fmt.Sprintf(`
		UPDATE github_check_runs cr
		SET sync_status = 'FAILED',
		    sync_error = COALESCE(NULLIF(cr.sync_error, ''), 'check run publish job exhausted retries or was cancelled'),
		    sync_lease_until = NULL,
		    updated_at = now()
		WHERE cr.org_id = $1
		  AND cr.sync_status = 'PENDING'
		  AND EXISTS (
		      SELECT 1
		      FROM %s.river_job j
		      WHERE j.kind = $2
		        AND j.args->>'check_run_id' = cr.id::text
		        AND j.state IN ('discarded', 'cancelled')
		  )
		  AND NOT EXISTS (
		      SELECT 1
		      FROM %s.river_job j2
		      WHERE j2.kind = $2
		        AND j2.args->>'check_run_id' = cr.id::text
		        AND j2.state IN ('available', 'pending', 'retryable', 'running', 'scheduled')
		  )
	`, sanitized, sanitized)

	_, err := tx.Exec(ctx, query, orgID, JobKindPublishCheckRun)
	return err
}

func isHeartbeatDue(cand sqlcdb.ListHeartbeatCandidatesForOrgRow, eff policy.EffectivePolicy, now time.Time, forceAll bool) bool {
	if forceAll {
		return cand.EnforcementMode == policy.ModeSkip
	}
	interval := time.Duration(eff.HeartbeatIntervalHours) * time.Hour
	if interval <= 0 {
		interval = 24 * time.Hour
	}

	// Skip-mode specs receive zero PR signal; probe them every HeartbeatIntervalHours.
	// Soft-fail specs receive passive PR signal; probe them only if unconfirmed for 2x interval.
	threshold := interval
	if cand.EnforcementMode == policy.ModeSoftFail {
		threshold = 2 * interval
	}

	lastSignal := cand.CreatedAt
	if cand.QuarantinedAt != nil {
		lastSignal = *cand.QuarantinedAt
	}
	if cand.LastConfirmedAt != nil {
		lastSignal = *cand.LastConfirmedAt
	} else if cand.EnforcementMode == policy.ModeSkip {
		return now.Sub(lastSignal) >= threshold
	}
	return now.Sub(lastSignal) >= threshold
}

// RiverConfig configures the Postgres-native River client and worker pool.
type RiverConfig struct {
	Schema                           string
	StartWorkers                     bool
	MaxWorkers                       int
	HeartbeatInterval                time.Duration
	SLASweepInterval                 time.Duration
	RetireSweepInterval              time.Duration
	ProposalExpireSweepInterval      time.Duration
	AITelemetryAuditInterval         time.Duration
	Logger                           *slog.Logger
	TestOnly                         bool
	FastRetryForTest                 bool
	DriftEmbedder                    drift.Embedder
	DriftJudge                       drift.DriftJudge
	DriftAutoAliasThreshold          float64
	IntegrationCipher                secrets.Cipher
	AllowInsecureIntegrationLoopback bool
	JiraCommentWaitTimeout           time.Duration
	JiraCommentSnoozeInterval        time.Duration
	OwnershipClient                  github.OwnershipClient
	PullRequestClient                github.PullRequestClient
	CheckRunClient                   github.CheckRunClient
	RelevanceJudge                   relevance.RelevanceJudge
}

type fastTestRetryPolicy struct{}

func (fastTestRetryPolicy) NextRetry(_ *rivertype.JobRow) time.Time {
	return time.Now().Add(75 * time.Millisecond)
}

// NewRiverClient builds a River client using the existing pgx/v5 app_user pool.
// When StartWorkers is false, the client operates in insert-only mode (useful for
// transactional outbox tests or API-only nodes).
func NewRiverClient(
	pool *pgxpool.Pool,
	svc *Service,
	dispatcher github.WorkflowDispatcher,
	cfg RiverConfig,
) (*river.Client[pgx.Tx], error) {
	schema := strings.TrimSpace(cfg.Schema)
	if schema == "" {
		schema = db.RiverSchema
	}
	if dispatcher == nil {
		dispatcher = github.UnconfiguredWorkflowDispatcher{Logger: cfg.Logger}
	}

	workers := river.NewWorkers()
	river.AddWorker(workers, &DispatchRerunWorker{
		pool:       pool,
		dispatcher: dispatcher,
		logger:     cfg.Logger,
	})
	river.AddWorker(workers, &HeartbeatSweepWorker{
		pool:   pool,
		svc:    svc,
		schema: schema,
		logger: cfg.Logger,
	})
	embedder := cfg.DriftEmbedder
	if embedder == nil {
		embedder = drift.UnconfiguredEmbedder{}
	}
	judge := cfg.DriftJudge
	if judge == nil {
		judge = drift.UnconfiguredDriftJudge{}
	}
	river.AddWorker(workers, &DriftClassifyWorker{
		pool:               pool,
		svc:                svc,
		embedder:           embedder,
		judge:              judge,
		autoAliasThreshold: cfg.DriftAutoAliasThreshold,
		logger:             cfg.Logger,
	})
	intCipher := cfg.IntegrationCipher
	if intCipher == nil {
		intCipher = secrets.UnconfiguredCipher{}
	}
	river.AddWorker(workers, &SlackNotifyWorker{
		pool:          pool,
		cipher:        intCipher,
		allowLoopback: cfg.AllowInsecureIntegrationLoopback,
		logger:        cfg.Logger,
	})
	river.AddWorker(workers, &JiraSyncWorker{
		pool:           pool,
		cipher:         intCipher,
		allowLoopback:  cfg.AllowInsecureIntegrationLoopback,
		commentWaitMax: cfg.JiraCommentWaitTimeout,
		commentSnooze:  cfg.JiraCommentSnoozeInterval,
		logger:         cfg.Logger,
	})
	ownerClient := cfg.OwnershipClient
	if ownerClient == nil {
		ownerClient = github.UnconfiguredOwnershipClient{Logger: cfg.Logger}
	}
	river.AddWorker(workers, &OwnershipResolveWorker{
		pool:   pool,
		client: ownerClient,
		logger: cfg.Logger,
	})
	river.AddWorker(workers, &SLASweepWorker{
		pool:   pool,
		svc:    svc,
		logger: cfg.Logger,
	})
	river.AddWorker(workers, &StaleSpecRetireSweepWorker{
		pool:   pool,
		svc:    svc,
		logger: cfg.Logger,
	})
	prClient := cfg.PullRequestClient
	if prClient == nil {
		prClient = github.UnconfiguredPullRequestClient{Logger: cfg.Logger}
	}
	checkRunClient := cfg.CheckRunClient
	if checkRunClient == nil {
		checkRunClient = github.UnconfiguredCheckRunClient{Logger: cfg.Logger}
	}
	river.AddWorker(workers, &PublishCheckRunWorker{
		pool:       pool,
		client:     checkRunClient,
		fastSnooze: cfg.FastRetryForTest,
		logger:     cfg.Logger,
	})
	relJudge := cfg.RelevanceJudge
	if relJudge == nil {
		relJudge = relevance.UnconfiguredRelevanceJudge{}
	}
	river.AddWorker(workers, &ProposalEvaluateWorker{
		pool:     pool,
		svc:      svc,
		prClient: prClient,
		judge:    relJudge,
		logger:   cfg.Logger,
	})
	river.AddWorker(workers, &ProposalExpireSweepWorker{
		pool:   pool,
		svc:    svc,
		logger: cfg.Logger,
	})
	river.AddWorker(workers, &AgentWebhookDeliverWorker{
		pool:          pool,
		cipher:        intCipher,
		allowLoopback: cfg.AllowInsecureIntegrationLoopback,
		logger:        cfg.Logger,
	})
	river.AddWorker(workers, &AITelemetryAuditWorker{
		pool:   pool,
		svc:    svc,
		logger: cfg.Logger,
	})

	rc := &river.Config{
		Schema:   schema,
		Workers:  workers,
		Logger:   cfg.Logger,
		TestOnly: cfg.TestOnly,
	}

	if cfg.FastRetryForTest {
		rc.RetryPolicy = fastTestRetryPolicy{}
	}

	if cfg.StartWorkers {
		maxWorkers := cfg.MaxWorkers
		if maxWorkers <= 0 {
			maxWorkers = 10
		}
		rc.Queues = map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: maxWorkers},
		}

		hbInterval := cfg.HeartbeatInterval
		if hbInterval <= 0 {
			hbInterval = 1 * time.Hour
		}
		slaInterval := cfg.SLASweepInterval
		if slaInterval <= 0 {
			slaInterval = 1 * time.Hour
		}
		retireInterval := cfg.RetireSweepInterval
		if retireInterval <= 0 {
			retireInterval = 6 * time.Hour
		}
		proposalExpireInterval := cfg.ProposalExpireSweepInterval
		if proposalExpireInterval <= 0 {
			proposalExpireInterval = 1 * time.Hour
		}
		aiAuditInterval := cfg.AITelemetryAuditInterval
		if aiAuditInterval <= 0 {
			aiAuditInterval = 15 * time.Minute
		}
		rc.PeriodicJobs = []*river.PeriodicJob{
			river.NewPeriodicJob(
				river.PeriodicInterval(hbInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return HeartbeatSweepArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			),
			river.NewPeriodicJob(
				river.PeriodicInterval(slaInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return SLASweepArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			),
			river.NewPeriodicJob(
				river.PeriodicInterval(retireInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return StaleSpecRetireSweepArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			),
			river.NewPeriodicJob(
				river.PeriodicInterval(proposalExpireInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return ProposalExpireSweepArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			),
			river.NewPeriodicJob(
				river.PeriodicInterval(aiAuditInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return AITelemetryAuditArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			),
		}
	}

	return river.NewClient(riverpgxv5.New(pool), rc)
}

func truncateError(msg string, maxLen int) string {
	if len(msg) <= maxLen {
		return msg
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}
