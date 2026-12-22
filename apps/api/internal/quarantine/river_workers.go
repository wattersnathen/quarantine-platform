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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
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

// DispatchRerunWorker loads rerun_jobs inside a short WithTenantTx, calls GitHub
// workflow_dispatch strictly outside any DB transaction (Invariant #12), and persists
// the dispatch outcome in a second short WithTenantTx.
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

	// Idempotency guard: if already dispatched or terminal, succeed cleanly without double-dispatching.
	if RerunStatus(dispatchCtx.Status) != RerunStatusPending {
		return nil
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
		RepoFullName: dispatchCtx.GithubFullName,
		WorkflowFile: workflowFile,
		Ref:          ref,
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

	// Step 3: Short tenant-scoped write transaction recording dispatch outcome + audit event.
	if dispatchErr != nil {
		retryable := github.IsRetryable(dispatchErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts

		_ = tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			if _, err := q.MarkRerunJobDispatchError(tenantCtx, sqlcdb.MarkRerunJobDispatchErrorParams{
				OrgID:        job.Args.OrgID,
				ID:           job.Args.RerunJobID,
				ErrorMessage: truncateError(dispatchErr.Error(), 1000),
				Column4:      isFinal,
			}); err != nil {
				return err
			}
			if isFinal {
				payload, _ := json.Marshal(map[string]any{
					"rerun_job_id": job.Args.RerunJobID,
					"mode":         dispatchCtx.Mode,
					"error":        truncateError(dispatchErr.Error(), 1000),
					"retryable":    retryable,
					"attempts":     job.Attempt,
				})
				_, _ = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
					OrgID:       job.Args.OrgID,
					EventType:   "rerun.dispatch.failed",
					AggregateID: dispatchCtx.QuarantineRecordID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     payload,
				})
			}
			return nil
		})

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

// HeartbeatSweepWorker iterates org UUIDs from the narrow river_list_org_ids() boundary
// and enters tenant.WithTenantTx per org (strict FORCE ROW LEVEL SECURITY) to schedule
// HEARTBEAT re-run jobs for skip-mode and stale soft_fail quarantined specs.
type HeartbeatSweepWorker struct {
	river.WorkerDefaults[HeartbeatSweepArgs]
	pool   *pgxpool.Pool
	svc    *Service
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
			candidates, err := q.ListHeartbeatCandidatesForOrg(tenantCtx, orgID)
			if err != nil {
				return err
			}
			if len(candidates) == 0 {
				return nil
			}

			policyCache := make(map[uuid.UUID]policy.ResolvedPolicySnapshot)
			for _, cand := range candidates {
				snap, ok := policyCache[cand.RepoID]
				if !ok {
					snap, err = resolveRepoPolicyTx(tenantCtx, q, orgID, cand.RepoID)
					if err != nil {
						return err
					}
					policyCache[cand.RepoID] = snap
				}

				if !isHeartbeatDue(cand, snap.Effective, now, job.Args.ForceAll) {
					continue
				}

				ref := strings.TrimSpace(cand.DefaultBranch)
				if ref == "" {
					ref = "main"
				}
				_, err := w.svc.createRerunInTx(tenantCtx, q, tx, tc, createRerunTxParams{
					RepoID:             cand.RepoID,
					QuarantineRecordID: cand.QuarantineRecordID,
					TestSpecID:         cand.TestSpecID,
					Mode:               RerunModeHeartbeat,
					TriggerReason:      "heartbeat_schedule",
					Ref:                ref,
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
		// Never confirmed skip-mode spec: eligible once past its first interval (or immediately on ForceAll).
		return now.Sub(lastSignal) >= threshold
	}
	return now.Sub(lastSignal) >= threshold
}

// RiverConfig configures the Postgres-native River client and worker pool.
type RiverConfig struct {
	Schema            string
	StartWorkers      bool
	MaxWorkers        int
	HeartbeatInterval time.Duration
	Logger            *slog.Logger
	TestOnly          bool
	FastRetryForTest  bool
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
		dispatcher = github.NoopWorkflowDispatcher{Logger: cfg.Logger}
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
		rc.PeriodicJobs = []*river.PeriodicJob{
			river.NewPeriodicJob(
				river.PeriodicInterval(hbInterval),
				func() (river.JobArgs, *river.InsertOpts) {
					return HeartbeatSweepArgs{}, nil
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
	return msg[:maxLen]
}
