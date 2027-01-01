package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	JobKindPublishCheckRun    = "github.check_run.publish"
	DefaultGitHubCheckRunName = "Quarantine Platform"

	// Short <=20-char GitHub Check Run requested_action identifiers.
	CheckActionApproveQuarantine   = "approve_q"
	CheckActionRejectQuarantine    = "reject_q"
	CheckActionApproveUnquarantine = "approve_unq"
	CheckActionRejectUnquarantine  = "reject_unq"
	CheckActionTriggerBurnIn       = "trigger_burnin"
	CheckActionTriggerHeartbeat    = "trigger_heartbeat"
	CheckActionUndoAutoQuarantine  = "undo_auto_q"

	DecisionSurfaceGitHubCheckRun = "github_check_run"
)

var (
	errWebhookDuplicateDelivery = errors.New("webhook delivery already processed")

	// Strip ECMA-48 CSI / OSC / 2-byte ANSI sequences from untrusted CI runner output.
	checkRunANSIRegex = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
	checkRunLineRegex = regexp.MustCompile(`:(\d+)(?::\d+)?\b`)

	// Pre-egress secret redaction patterns (Invariant #23 / CWE-201) applied before publishing
	// untrusted CI error text onto GitHub PR Check Runs.
	checkRunSensitivePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`\b(?:qtk_live|qtk_agt|gh[pousr]|github_pat|sk|pk_live|pk_test|AIza|xox[baprs]-)[A-Za-z0-9_-]{10,}\b`),
		regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret|password|passwd|session[_-]?id|set-cookie|cookie)\s*[:=]\s*[^\s,;'"&]+`),
		regexp.MustCompile(`(?i)\b(https?://)[^/\s:@]+:[^/\s@]+@`),
	}
)

// PublishCheckRunArgs carries tenant-scoped identity for an async GitHub App Check Run publish/refresh.
type PublishCheckRunArgs struct {
	OrgID          uuid.UUID `json:"org_id" river:"unique"`
	CheckRunID     uuid.UUID `json:"check_run_id" river:"unique"`
	TargetRevision int32     `json:"target_revision" river:"unique"`
}

func (PublishCheckRunArgs) Kind() string { return JobKindPublishCheckRun }

func (PublishCheckRunArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// CheckRunActionTarget stores server-computed, cycle-scoped target metadata persisted in
// github_check_runs.action_targets JSONB for each short requested_action.identifier button.
type CheckRunActionTarget struct {
	Action             string    `json:"action"`
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
	ApprovalRequestID  uuid.UUID `json:"approval_request_id,omitempty"`
	TestSpecID         uuid.UUID `json:"test_spec_id"`
	RecoveryCycle      int32     `json:"recovery_cycle"`
	ExpectedState      State     `json:"expected_state"`
	CanonicalName      string    `json:"canonical_name"`
	VariantKey         string    `json:"variant_key"`
}

// GitHubCheckRunDTO is the API representation of a github_check_runs row.
type GitHubCheckRunDTO struct {
	ID                uuid.UUID                       `json:"id"`
	OrgID             uuid.UUID                       `json:"org_id"`
	RepoID            uuid.UUID                       `json:"repo_id"`
	TestRunID         uuid.UUID                       `json:"test_run_id"`
	HeadSHA           string                          `json:"head_sha"`
	CheckName         string                          `json:"check_name"`
	GithubCheckRunID  int64                           `json:"github_check_run_id"`
	GithubHTMLURL     string                          `json:"github_html_url"`
	Conclusion        string                          `json:"conclusion"`
	SyncStatus        string                          `json:"sync_status"`
	SyncError         string                          `json:"sync_error"`
	Revision          int32                           `json:"revision"`
	PublishedRevision int32                           `json:"published_revision"`
	ActionTargets     map[string]CheckRunActionTarget `json:"action_targets"`
	LastActionSummary string                          `json:"last_action_summary"`
	LastSyncedAt      *time.Time                      `json:"last_synced_at"`
	CreatedAt         time.Time                       `json:"created_at"`
	UpdatedAt         time.Time                       `json:"updated_at"`
}

type checkRunWebhookTxHooks struct {
	ExternalTenantID string
	DedupeKey        string
	CheckRunID       uuid.UUID
	ActionSummary    string
	ExpectedCycle    *int32
	ExpectedState    *State
}

// SetCheckRunClient attaches the GitHub App Check Runs API client.
func (s *Service) SetCheckRunClient(c github.CheckRunClient) {
	s.checkRunMu.Lock()
	s.checkRunClient = c
	s.checkRunMu.Unlock()
}

func (s *Service) getCheckRunClient() github.CheckRunClient {
	s.checkRunMu.RLock()
	c := s.checkRunClient
	s.checkRunMu.RUnlock()
	if c == nil {
		return github.UnconfiguredCheckRunClient{}
	}
	return c
}

// ListRepoCheckRuns returns recent server-published GitHub App Check Runs for a repository.
func (s *Service) ListRepoCheckRuns(ctx context.Context, repoID uuid.UUID, limit int32) ([]GitHubCheckRunDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return nil, ErrRecordScopeMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return nil, ErrRepoScopeMismatch
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var out []GitHubCheckRunDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rows, err := q.ListGitHubCheckRunsByRepo(ctx, sqlcdb.ListGitHubCheckRunsByRepoParams{
			OrgID:  tc.OrgID,
			RepoID: repoID,
			Limit:  limit,
		})
		if err != nil {
			return err
		}
		out = make([]GitHubCheckRunDTO, 0, len(rows))
		for _, r := range rows {
			out = append(out, toGitHubCheckRunDTO(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// maybeEnqueueGitHubCheckRunTx atomically creates a github_check_runs row and enqueues
// PublishCheckRunArgs inside IngestRun's WithTenantTx (zero synchronous GitHub API calls — Invariant #12).
func (s *Service) maybeEnqueueGitHubCheckRunTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	orgID uuid.UUID,
	repoRow sqlcdb.Repository,
	runRow sqlcdb.TestRun,
) error {
	if runRow.RunType != "ci" || runRow.RerunJobID != nil {
		return nil
	}
	headSHA := strings.TrimSpace(runRow.CommitSha)
	if headSHA == "" {
		return nil
	}
	if !s.hasJobInserter() || !github.CheckRunClientConfigured(s.getCheckRunClient()) {
		return nil
	}
	// When GitHub App installation binding is required (Mode B), skip unbound repos cleanly
	// so unbound repos never attempt outbound calls or produce spurious failures (CWE-862).
	if github.CheckRunClientRequiresInstallationBinding(s.getCheckRunClient()) {
		if !repoRow.GithubInstallationID.Valid || repoRow.GithubInstallationID.Int64 <= 0 {
			return nil
		}
	}

	cfgRow, err := q.GetIntegrationConfig(ctx, sqlcdb.GetIntegrationConfigParams{
		OrgID:    orgID,
		Provider: IntegrationProviderGitHub,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !cfgRow.Enabled {
		return nil
	}
	var ghSettings GitHubWebhookSettings
	if len(cfgRow.Settings) > 0 {
		_ = json.Unmarshal(cfgRow.Settings, &ghSettings)
	}
	if !ghSettings.publishCheckRuns() {
		return nil
	}

	checkName := strings.TrimSpace(ghSettings.CheckRunName)
	if checkName == "" {
		checkName = DefaultGitHubCheckRunName
	}

	crRow, err := q.CreateGitHubCheckRun(ctx, sqlcdb.CreateGitHubCheckRunParams{
		OrgID:     orgID,
		RepoID:    repoRow.ID,
		TestRunID: runRow.ID,
		HeadSha:   headSHA,
		CheckName: checkName,
	})
	if err != nil {
		return err
	}

	return s.enqueueTx(ctx, tx, PublishCheckRunArgs{
		OrgID:          orgID,
		CheckRunID:     crRow.ID,
		TargetRevision: crRow.Revision,
	}, nil)
}

func (s *Service) bumpAndEnqueueCheckRunRefreshTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	orgID uuid.UUID,
	checkRunID uuid.UUID,
	actionSummary string,
) error {
	if checkRunID == uuid.Nil {
		return nil
	}
	bumped, err := q.BumpGitHubCheckRunRevision(ctx, sqlcdb.BumpGitHubCheckRunRevisionParams{
		OrgID:   orgID,
		ID:      checkRunID,
		Column3: truncateError(strings.TrimSpace(actionSummary), 500),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !s.hasJobInserter() || !github.CheckRunClientConfigured(s.getCheckRunClient()) {
		return nil
	}
	return s.enqueueTx(ctx, tx, PublishCheckRunArgs{
		OrgID:          orgID,
		CheckRunID:     bumped.ID,
		TargetRevision: bumped.Revision,
	}, nil)
}

// PublishCheckRunWorker publishes or refreshes a GitHub App Check Run asynchronously via River.
// Outbound HTTP publishes are serialized per (org_id, check_run_id) via sync_lease_until so
// concurrent revisions never duplicate POSTs or overwrite GitHub with stale out-of-order PATCHes
// (Invariants #3, #12, #23, #24).
type PublishCheckRunWorker struct {
	river.WorkerDefaults[PublishCheckRunArgs]
	pool       *pgxpool.Pool
	client     github.CheckRunClient
	fastSnooze bool
	logger     *slog.Logger
}

func (w *PublishCheckRunWorker) Work(ctx context.Context, job *river.Job[PublishCheckRunArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.CheckRunID == uuid.Nil || job.Args.TargetRevision <= 0 {
		return river.JobCancel(errors.New("github.check_run.publish requires non-nil org_id, check_run_id, and positive target_revision"))
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindPublishCheckRun,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	var (
		pubCtx      sqlcdb.GetGitHubCheckRunPublishContextRow
		results     []sqlcdb.ListTestRunResultsForCheckRunRow
		ghSettings  GitHubWebhookSettings
		hasGHConfig bool
		alreadyDone bool
		leaseBusy   bool
	)

	leaseTTL := 60 * time.Second
	snoozeDur := 2 * time.Second
	if w.fastSnooze {
		snoozeDur = 100 * time.Millisecond
	}

	// Step 1: Short tenant-scoped tx (FORCE RLS) that claims a single-flight lease per check_run_id
	// before reading publish context so at most one worker calls GitHub per Check Run at a time.
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		locked, err := q.GetGitHubCheckRunByIDForUpdate(tenantCtx, sqlcdb.GetGitHubCheckRunByIDForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.CheckRunID,
		})
		if err != nil {
			return err
		}
		if locked.PublishedRevision >= job.Args.TargetRevision {
			alreadyDone = true
			return nil
		}

		leaseUntil := time.Now().UTC().Add(leaseTTL)
		if _, claimErr := q.ClaimGitHubCheckRunSyncLease(tenantCtx, sqlcdb.ClaimGitHubCheckRunSyncLeaseParams{
			OrgID:          job.Args.OrgID,
			ID:             job.Args.CheckRunID,
			SyncLeaseUntil: &leaseUntil,
		}); claimErr != nil {
			if errors.Is(claimErr, pgx.ErrNoRows) {
				leaseBusy = true
				return nil
			}
			return claimErr
		}

		row, err := q.GetGitHubCheckRunPublishContext(tenantCtx, sqlcdb.GetGitHubCheckRunPublishContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.CheckRunID,
		})
		if err != nil {
			return err
		}
		pubCtx = row

		resRows, err := q.ListTestRunResultsForCheckRun(tenantCtx, sqlcdb.ListTestRunResultsForCheckRunParams{
			OrgID:     job.Args.OrgID,
			TestRunID: row.TestRunID,
		})
		if err != nil {
			return err
		}
		results = resRows

		if cfgRow, cfgErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderGitHub,
		}); cfgErr == nil {
			hasGHConfig = cfgRow.Enabled
			if len(cfgRow.Settings) > 0 {
				_ = json.Unmarshal(cfgRow.Settings, &ghSettings)
			}
		} else if !errors.Is(cfgErr, pgx.ErrNoRows) {
			return cfgErr
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return river.JobCancel(fmt.Errorf("github check run %s not found in org %s", job.Args.CheckRunID, job.Args.OrgID))
		}
		return err
	}
	if alreadyDone {
		return nil
	}
	if leaseBusy {
		return river.JobSnooze(snoozeDur)
	}

	releaseLease := func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(tenantCtx), 5*time.Second)
		defer cancel()
		_ = tenant.WithTenantQueries(relCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			return q.ReleaseGitHubCheckRunSyncLease(relCtx, sqlcdb.ReleaseGitHubCheckRunSyncLeaseParams{
				OrgID: job.Args.OrgID,
				ID:    job.Args.CheckRunID,
			})
		})
	}

	// Publish the latest revision observed under our lease so queued updates coalesce cleanly.
	publishRevision := pubCtx.Revision
	if publishRevision < job.Args.TargetRevision {
		publishRevision = job.Args.TargetRevision
	}

	if !hasGHConfig || !ghSettings.publishCheckRuns() {
		releaseLease()
		return nil
	}

	// Defense-in-depth CWE-862 installation verification before outbound GitHub call.
	requiresBinding := github.CheckRunClientRequiresInstallationBinding(w.client) || pubCtx.GithubInstallationID.Valid
	if requiresBinding {
		if !pubCtx.GithubInstallationID.Valid ||
			!pubCtx.InstallationAccountLogin.Valid ||
			!github.InstallationAuthorizesRepo(
				pubCtx.InstallationAccountLogin.String,
				pubCtx.InstallationAllowedRepos,
				pubCtx.GithubFullName,
			) {
			authErr := &github.DispatchError{
				StatusCode: 403,
				Retryable:  false,
				Message:    fmt.Sprintf("repository %q is not bound to an authorized GitHub installation for this organization", pubCtx.GithubFullName),
			}
			if dbErr := w.recordSyncError(tenantCtx, tc, pubCtx, publishRevision, 0, "", authErr, false, job.Attempt, true); dbErr != nil {
				return dbErr
			}
			return river.JobCancel(authErr)
		}
	}

	// Build Check Run content, annotations, and cycle-scoped interactive buttons.
	built := buildGitHubAppCheckRun(pubCtx, results, ghSettings)
	targetsBytes, err := json.Marshal(built.ActionTargets)
	if err != nil {
		releaseLease()
		return river.JobCancel(fmt.Errorf("marshal check run action targets: %w", err))
	}

	// Step 2: Outbound GitHub Checks REST API call strictly OUTSIDE any DB tx (Invariant #12).
	var (
		ghRes   github.CheckRunResult
		callErr error
	)
	if pubCtx.GithubCheckRunID == 0 {
		ghRes, callErr = w.client.CreateCheckRun(ctx, github.CheckRunCreateRequest{
			OrgID:          job.Args.OrgID,
			InstallationID: pubCtx.GithubInstallationID.Int64,
			RepoFullName:   pubCtx.GithubFullName,
			Name:           pubCtx.CheckName,
			HeadSHA:        pubCtx.HeadSha,
			ExternalID:     pubCtx.ID.String(),
			DetailsURL:     built.DetailsURL,
			Conclusion:     built.Conclusion,
			Output:         built.Output,
			Actions:        built.Actions,
		})
	} else {
		ghRes, callErr = w.client.UpdateCheckRun(ctx, github.CheckRunUpdateRequest{
			OrgID:          job.Args.OrgID,
			InstallationID: pubCtx.GithubInstallationID.Int64,
			RepoFullName:   pubCtx.GithubFullName,
			CheckRunID:     pubCtx.GithubCheckRunID,
			ExternalID:     pubCtx.ID.String(),
			DetailsURL:     built.DetailsURL,
			Conclusion:     built.Conclusion,
			Output:         built.Output,
			Actions:        built.Actions,
		})
	}

	// Step 3: Short tenant-scoped write tx persisting outcome with revision guards & clearing lease (Invariant #24).
	if callErr != nil {
		retryable := github.IsRetryable(callErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts
		if dbErr := w.recordSyncError(tenantCtx, tc, pubCtx, publishRevision, ghRes.ID, ghRes.HTMLURL, callErr, retryable, job.Attempt, isFinal); dbErr != nil {
			return dbErr
		}
		if !retryable {
			return river.JobCancel(callErr)
		}
		return callErr
	}

	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(tenantCtx), 5*time.Second)
	defer cancel()
	return tenant.WithTenantQueries(persistCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		synced, err := q.MarkGitHubCheckRunSynced(persistCtx, sqlcdb.MarkGitHubCheckRunSyncedParams{
			OrgID:             job.Args.OrgID,
			ID:                job.Args.CheckRunID,
			GithubCheckRunID:  ghRes.ID,
			Column4:           ghRes.HTMLURL,
			Conclusion:        built.Conclusion,
			ActionTargets:     targetsBytes,
			PublishedRevision: publishRevision,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Release lease even if a newer revision somehow synced.
				return q.ReleaseGitHubCheckRunSyncLease(persistCtx, sqlcdb.ReleaseGitHubCheckRunSyncLeaseParams{
					OrgID: job.Args.OrgID,
					ID:    job.Args.CheckRunID,
				})
			}
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"check_run_id":        synced.ID,
			"test_run_id":         synced.TestRunID,
			"repo_id":             synced.RepoID,
			"github_check_run_id": synced.GithubCheckRunID,
			"conclusion":          synced.Conclusion,
			"published_revision":  synced.PublishedRevision,
			"action_count":        len(built.Actions),
		})
		if err != nil {
			return err
		}
		_, err = q.InsertDomainEvent(persistCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "github.check_run.published",
			AggregateID: synced.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		})
		return err
	})
}

func (w *PublishCheckRunWorker) recordSyncError(
	tenantCtx context.Context,
	tc tenant.Context,
	pubCtx sqlcdb.GetGitHubCheckRunPublishContextRow,
	targetRevision int32,
	createdGHID int64,
	createdHTMLURL string,
	callErr error,
	retryable bool,
	attempt int,
	isFinal bool,
) error {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(tenantCtx), 5*time.Second)
	defer cancel()
	return tenant.WithTenantQueries(persistCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// If POST succeeded before a batched PATCH failed, persist github_check_run_id & html_url
		// cleanly (checked error, without falsely setting last_synced_at) so retry PATCHes in place.
		if createdGHID > 0 && pubCtx.GithubCheckRunID == 0 {
			if _, err := q.SaveGitHubCheckRunExternalID(persistCtx, sqlcdb.SaveGitHubCheckRunExternalIDParams{
				OrgID:            pubCtx.OrgID,
				ID:               pubCtx.ID,
				GithubCheckRunID: createdGHID,
				Column4:          createdHTMLURL,
			}); err != nil {
				return err
			}
		}

		if _, err := q.MarkGitHubCheckRunSyncError(persistCtx, sqlcdb.MarkGitHubCheckRunSyncErrorParams{
			OrgID:             pubCtx.OrgID,
			ID:                pubCtx.ID,
			PublishedRevision: targetRevision,
			SyncError:         truncateError(callErr.Error(), 1000),
			Column5:           isFinal,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return q.ReleaseGitHubCheckRunSyncLease(persistCtx, sqlcdb.ReleaseGitHubCheckRunSyncLeaseParams{
					OrgID: pubCtx.OrgID,
					ID:    pubCtx.ID,
				})
			}
			return err
		}
		if isFinal {
			evPayload, err := json.Marshal(map[string]any{
				"check_run_id":    pubCtx.ID,
				"test_run_id":     pubCtx.TestRunID,
				"repo_id":         pubCtx.RepoID,
				"target_revision": targetRevision,
				"error":           truncateError(callErr.Error(), 1000),
				"retryable":       retryable,
				"attempts":        attempt,
			})
			if err != nil {
				return err
			}
			if _, err := q.InsertDomainEvent(persistCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       pubCtx.OrgID,
				EventType:   "github.check_run.publish_failed",
				AggregateID: pubCtx.ID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     evPayload,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

type builtCheckRun struct {
	Conclusion    string
	DetailsURL    string
	Output        github.CheckRunOutput
	Actions       []github.CheckRunAction
	ActionTargets map[string]CheckRunActionTarget
}

func buildGitHubAppCheckRun(
	pubCtx sqlcdb.GetGitHubCheckRunPublishContextRow,
	results []sqlcdb.ListTestRunResultsForCheckRunRow,
	ghSettings GitHubWebhookSettings,
) builtCheckRun {
	conclusion := "success"
	if pubCtx.CiVerdict != VerdictPass {
		conclusion = "failure"
	}

	detailsURL := buildCheckRunDetailsURL(ghSettings.AppBaseURL, pubCtx.RepoID)

	var (
		blocking      []sqlcdb.ListTestRunResultsForCheckRunRow
		masked        []sqlcdb.ListTestRunResultsForCheckRunRow
		drift         []sqlcdb.ListTestRunResultsForCheckRunRow
		passedCount   int
		skippedCount  int
		manifestCount int
	)

	for _, r := range results {
		switch r.EffectiveOutcome {
		case EffectiveUnquarantinedFailure, EffectiveRegressionEscalatedFailure:
			blocking = append(blocking, r)
		case EffectiveQuarantinedKnown:
			masked = append(masked, r)
		case EffectiveQuarantinedDrift:
			drift = append(drift, r)
		case EffectiveSkippedByManifest:
			manifestCount++
		case EffectiveSkipped:
			skippedCount++
		default:
			passedCount++
		}
	}

	annotations := make([]github.CheckRunAnnotation, 0, len(blocking)+len(drift))
	for _, r := range blocking {
		line := extractCheckRunLineNumber(r.FilePath, r.StackTrace)
		annotations = append(annotations, github.CheckRunAnnotation{
			Path:            nonEmptyCheckRunPath(r.FilePath),
			StartLine:       line,
			EndLine:         line,
			AnnotationLevel: "failure",
			Title:           boundCheckRunRunes(formatCheckRunSpecTitle(r.CanonicalName, r.VariantKey), github.MaxCheckRunAnnotationTitleLen),
			Message:         buildCheckRunAnnotationMsg(r, "Blocking unquarantined failure"),
		})
	}
	for _, r := range drift {
		line := extractCheckRunLineNumber(r.FilePath, r.StackTrace)
		annotations = append(annotations, github.CheckRunAnnotation{
			Path:            nonEmptyCheckRunPath(r.FilePath),
			StartLine:       line,
			EndLine:         line,
			AnnotationLevel: "warning",
			Title:           boundCheckRunRunes("[DRIFT] "+formatCheckRunSpecTitle(r.CanonicalName, r.VariantKey), github.MaxCheckRunAnnotationTitleLen),
			Message:         buildCheckRunAnnotationMsg(r, "Quarantined spec failed with a NEW unrecognized failure signature (drift)"),
		})
	}

	// Build up to 3 cycle-scoped interactive buttons (omitted completely in Shadow Mode — Invariant #27).
	actions := make([]github.CheckRunAction, 0, github.MaxCheckRunActions)
	targets := make(map[string]CheckRunActionTarget, github.MaxCheckRunActions)
	actionNotes := make([]string, 0, github.MaxCheckRunActions)

	if !pubCtx.ShadowMode {
		addButton := func(act github.CheckRunAction, target CheckRunActionTarget, note string) bool {
			if len(actions) >= github.MaxCheckRunActions {
				return false
			}
			if _, exists := targets[act.Identifier]; exists {
				return false
			}
			actions = append(actions, act)
			targets[act.Identifier] = target
			actionNotes = append(actionNotes, note)
			return true
		}

		// Priority 1: Pending QUARANTINE_PROPOSAL -> Approve Quarantine + Reject Proposal.
		for _, r := range results {
			if r.ActiveQuarantineID != uuid.Nil &&
				State(r.ActiveQuarantineStatus) == StateProposedQuarantine &&
				r.PendingApprovalID != uuid.Nil &&
				r.PendingApprovalType == ApprovalTypeQuarantineProposal {
				specLabel := formatCheckRunSpecTitle(r.CanonicalName, r.ActiveQuarantineVariantKey)
				t := CheckRunActionTarget{
					QuarantineRecordID: r.ActiveQuarantineID,
					ApprovalRequestID:  r.PendingApprovalID,
					TestSpecID:         r.ActiveQuarantineSpecID,
					RecoveryCycle:      r.PendingApprovalCycle,
					ExpectedState:      StateProposedQuarantine,
					CanonicalName:      r.CanonicalName,
					VariantKey:         r.ActiveQuarantineVariantKey,
				}
				tApprove := t
				tApprove.Action = CheckActionApproveQuarantine
				addButton(
					github.CheckRunAction{
						Label:       "Approve Quarantine",
						Description: "Approve soft_fail quarantine proposal",
						Identifier:  CheckActionApproveQuarantine,
					},
					tApprove,
					fmt.Sprintf("- **Approve Quarantine** (`%s`): approve `soft_fail` quarantine for `%s`", CheckActionApproveQuarantine, sanitizeInlineCode(specLabel)),
				)
				tReject := t
				tReject.Action = CheckActionRejectQuarantine
				addButton(
					github.CheckRunAction{
						Label:       "Reject Proposal",
						Description: "Reject proposal & keep spec HEALTHY",
						Identifier:  CheckActionRejectQuarantine,
					},
					tReject,
					fmt.Sprintf("- **Reject Proposal** (`%s`): reject quarantine proposal for `%s`", CheckActionRejectQuarantine, sanitizeInlineCode(specLabel)),
				)
				break
			}
		}

		// Priority 2: Pending UNQUARANTINE_PROPOSAL -> Approve Unquarantine + Keep Quarantined.
		if len(actions) == 0 {
			for _, r := range results {
				if r.ActiveQuarantineID != uuid.Nil &&
					State(r.ActiveQuarantineStatus) == StateProposedUnquarantine &&
					r.PendingApprovalID != uuid.Nil &&
					r.PendingApprovalType == ApprovalTypeUnquarantineProposal {
					specLabel := formatCheckRunSpecTitle(r.CanonicalName, r.ActiveQuarantineVariantKey)
					t := CheckRunActionTarget{
						QuarantineRecordID: r.ActiveQuarantineID,
						ApprovalRequestID:  r.PendingApprovalID,
						TestSpecID:         r.ActiveQuarantineSpecID,
						RecoveryCycle:      r.PendingApprovalCycle,
						ExpectedState:      StateProposedUnquarantine,
						CanonicalName:      r.CanonicalName,
						VariantKey:         r.ActiveQuarantineVariantKey,
					}
					tApprove := t
					tApprove.Action = CheckActionApproveUnquarantine
					addButton(
						github.CheckRunAction{
							Label:       "Approve Unquarantine",
							Description: "Return spec to HEALTHY after Burn-In",
							Identifier:  CheckActionApproveUnquarantine,
						},
						tApprove,
						fmt.Sprintf("- **Approve Unquarantine** (`%s`): return `%s` to `HEALTHY` (cycle %d)", CheckActionApproveUnquarantine, sanitizeInlineCode(specLabel), r.PendingApprovalCycle),
					)
					tReject := t
					tReject.Action = CheckActionRejectUnquarantine
					addButton(
						github.CheckRunAction{
							Label:       "Keep Quarantined",
							Description: "Reject unquarantine; stay QUARANTINED",
							Identifier:  CheckActionRejectUnquarantine,
						},
						tReject,
						fmt.Sprintf("- **Keep Quarantined** (`%s`): reject unquarantine for `%s`", CheckActionRejectUnquarantine, sanitizeInlineCode(specLabel)),
					)
					break
				}
			}
		}

		// Priority 3: Reversible policy_engine auto-quarantine -> 1-Click Undo Auto-Quarantine.
		if len(actions) < github.MaxCheckRunActions {
			for _, r := range results {
				st := State(r.ActiveQuarantineStatus)
				if r.ActiveQuarantineID != uuid.Nil &&
					r.ActiveAutonomyOrigin == AutonomyOriginPolicyEngine &&
					IsActiveQuarantineState(st) &&
					st != StateRegressionEscalated {
					specLabel := formatCheckRunSpecTitle(r.CanonicalName, r.ActiveQuarantineVariantKey)
					addButton(
						github.CheckRunAction{
							Label:       "Undo Auto-Quarantine",
							Description: "Revert auto-quarantine to HEALTHY",
							Identifier:  CheckActionUndoAutoQuarantine,
						},
						CheckRunActionTarget{
							Action:             CheckActionUndoAutoQuarantine,
							QuarantineRecordID: r.ActiveQuarantineID,
							TestSpecID:         r.ActiveQuarantineSpecID,
							RecoveryCycle:      r.ActiveRecoveryCycle,
							ExpectedState:      st,
							CanonicalName:      r.CanonicalName,
							VariantKey:         r.ActiveQuarantineVariantKey,
						},
						fmt.Sprintf("- **Undo Auto-Quarantine** (`%s`): revert policy-engine auto-quarantine for `%s`", CheckActionUndoAutoQuarantine, sanitizeInlineCode(specLabel)),
					)
					break
				}
			}
		}

		// Priority 4: Trigger Burn-In / Run Heartbeat on an active QUARANTINED / DIAGNOSING spec.
		if len(actions) < github.MaxCheckRunActions {
			for _, r := range results {
				st := State(r.ActiveQuarantineStatus)
				if r.ActiveQuarantineID != uuid.Nil && (st == StateQuarantined || st == StateDiagnosing) {
					specLabel := formatCheckRunSpecTitle(r.CanonicalName, r.ActiveQuarantineVariantKey)
					addButton(
						github.CheckRunAction{
							Label:       "Trigger Burn-In",
							Description: "Run Burn-In verification on main",
							Identifier:  CheckActionTriggerBurnIn,
						},
						CheckRunActionTarget{
							Action:             CheckActionTriggerBurnIn,
							QuarantineRecordID: r.ActiveQuarantineID,
							TestSpecID:         r.ActiveQuarantineSpecID,
							RecoveryCycle:      r.ActiveRecoveryCycle,
							ExpectedState:      st,
							CanonicalName:      r.CanonicalName,
							VariantKey:         r.ActiveQuarantineVariantKey,
						},
						fmt.Sprintf("- **Trigger Burn-In** (`%s`): verify `%s` via Burn-In on `%s`", CheckActionTriggerBurnIn, sanitizeInlineCode(specLabel), sanitizeInlineCode(pubCtx.DefaultBranch)),
					)
					if st == StateQuarantined && len(actions) < github.MaxCheckRunActions {
						addButton(
							github.CheckRunAction{
								Label:       "Run Heartbeat",
								Description: "Run Heartbeat check on quarantined spec",
								Identifier:  CheckActionTriggerHeartbeat,
							},
							CheckRunActionTarget{
								Action:             CheckActionTriggerHeartbeat,
								QuarantineRecordID: r.ActiveQuarantineID,
								TestSpecID:         r.ActiveQuarantineSpecID,
								RecoveryCycle:      r.ActiveRecoveryCycle,
								ExpectedState:      st,
								CanonicalName:      r.CanonicalName,
								VariantKey:         r.ActiveQuarantineVariantKey,
							},
							fmt.Sprintf("- **Run Heartbeat** (`%s`): re-check `%s` on `%s`", CheckActionTriggerHeartbeat, sanitizeInlineCode(specLabel), sanitizeInlineCode(pubCtx.DefaultBranch)),
						)
					}
					break
				}
			}
		}
	}

	title := fmt.Sprintf("PASSED — %d passed, %d masked flake(s), %d skipped", passedCount, len(masked), manifestCount+skippedCount)
	if conclusion != "success" {
		title = fmt.Sprintf("FAILED — %d blocking failure(s), %d drift, %d masked flake(s)", len(blocking), len(drift), len(masked))
	}

	var summaryBuf strings.Builder
	if pubCtx.ShadowMode {
		shadowV := "unknown"
		if pubCtx.ShadowVerdict.Valid {
			shadowV = pubCtx.ShadowVerdict.String
		}
		summaryBuf.WriteString(fmt.Sprintf(
			"> **Shadow Mode Active**: CI verdict (`%s`) mirrors the native runner exit code; counterfactual platform verdict would be **`%s`**. Interactive actions are disabled in Shadow Mode.\n\n",
			pubCtx.CiVerdict, shadowV,
		))
	}
	if strings.TrimSpace(pubCtx.LastActionSummary) != "" {
		summaryBuf.WriteString(fmt.Sprintf("> **Last Interactive Action**: %s\n\n", strings.TrimSpace(pubCtx.LastActionSummary)))
	}
	summaryBuf.WriteString(fmt.Sprintf(
		"| Verdict | Passed | Blocking | Drift | Masked (`soft_fail`) | Skipped (`manifest`) |\n| :--- | ---: | ---: | ---: | ---: | ---: |\n| **%s** | %d | %d | %d | %d | %d |\n",
		strings.ToUpper(pubCtx.CiVerdict), passedCount, len(blocking), len(drift), len(masked), manifestCount,
	))
	if len(actionNotes) > 0 {
		summaryBuf.WriteString("\n### Available Interactive Actions\n")
		summaryBuf.WriteString("*(Authorized reviewers in `allowed_approver_github_logins` may click buttons above.)*\n")
		for _, n := range actionNotes {
			summaryBuf.WriteString(n + "\n")
		}
	}

	var textBuf strings.Builder
	if len(blocking) > 0 {
		textBuf.WriteString("### Blocking Failures\n")
		for _, r := range blocking {
			textBuf.WriteString(fmt.Sprintf("- `%s` (`%s`) — %s\n",
				sanitizeInlineCode(formatCheckRunSpecTitle(r.CanonicalName, r.VariantKey)),
				sanitizeInlineCode(r.FilePath),
				truncateError(flattenMarkdownLine(cleanCheckRunText(r.ErrorMessage)), 240),
			))
		}
		textBuf.WriteString("\n")
	}
	if len(drift) > 0 {
		textBuf.WriteString("### Quarantined Specs With Signature Drift\n")
		for _, r := range drift {
			textBuf.WriteString(fmt.Sprintf("- `%s` (`%s`) — %s\n",
				sanitizeInlineCode(formatCheckRunSpecTitle(r.CanonicalName, r.VariantKey)),
				sanitizeInlineCode(r.FilePath),
				truncateError(flattenMarkdownLine(cleanCheckRunText(r.ErrorMessage)), 240),
			))
		}
		textBuf.WriteString("\n")
	}
	if len(masked) > 0 {
		textBuf.WriteString(fmt.Sprintf("<details>\n<summary>Masked Known Flakes (%d) — soft_fail</summary>\n\n", len(masked)))
		for _, r := range masked {
			textBuf.WriteString(fmt.Sprintf("- `%s` (`%s`)\n",
				sanitizeInlineCode(formatCheckRunSpecTitle(r.CanonicalName, r.VariantKey)),
				sanitizeInlineCode(r.FilePath),
			))
		}
		textBuf.WriteString("\n</details>\n")
	}

	return builtCheckRun{
		Conclusion: conclusion,
		DetailsURL: detailsURL,
		Output: github.CheckRunOutput{
			Title:       title,
			Summary:     summaryBuf.String(),
			Text:        textBuf.String(),
			Annotations: annotations,
		},
		Actions:       actions,
		ActionTargets: targets,
	}
}

// handleGitHubCheckRunWebhook handles HMAC-verified GitHub `check_run` events
// (`action: "requested_action"`). Enforces installation binding (CWE-862), fail-closed human
// approver allowlist & Bot rejection (Invariant #15), cycle-scoped action target checks
// (Invariant #24), and routes every mutation through centralized Go domain services (Invariant #8).
func (s *Service) handleGitHubCheckRunWebhook(
	ctx context.Context,
	cfgRow sqlcdb.IntegrationConfig,
	extTenantParam string,
	hasCfg bool,
	deliveryID string,
	rawBody []byte,
) (GitHubWebhookResult, error) {
	var payload struct {
		Action       string `json:"action"`
		Installation *struct {
			ID int64 `json:"id"`
		} `json:"installation"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Sender struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"sender"`
		CheckRun struct {
			ID         int64  `json:"id"`
			ExternalID string `json:"external_id"`
			HeadSHA    string `json:"head_sha"`
		} `json:"check_run"`
		RequestedAction *struct {
			Identifier string `json:"identifier"`
		} `json:"requested_action"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return GitHubWebhookResult{}, fmt.Errorf("%w: invalid github check_run webhook JSON", ErrValidation)
	}

	if !strings.EqualFold(strings.TrimSpace(payload.Action), "requested_action") {
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "check_run_action_" + strings.ToLower(strings.TrimSpace(payload.Action)),
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	var payloadInstallID int64
	if payload.Installation != nil {
		payloadInstallID = payload.Installation.ID
	}
	if hasCfg && payloadInstallID > 0 {
		if routeInstallID, err := strconv.ParseInt(extTenantParam, 10, 64); err == nil && routeInstallID != payloadInstallID {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
	}

	repoFullName := strings.TrimSpace(payload.Repository.FullName)
	if repoFullName == "" {
		return GitHubWebhookResult{}, fmt.Errorf("%w: github check_run webhook missing repository.full_name", ErrValidation)
	}
	requestedIdent := ""
	if payload.RequestedAction != nil {
		requestedIdent = strings.TrimSpace(payload.RequestedAction.Identifier)
	}
	if requestedIdent == "" {
		return GitHubWebhookResult{}, fmt.Errorf("%w: github check_run requested_action missing identifier", ErrValidation)
	}

	var ghSettings GitHubWebhookSettings
	if len(cfgRow.Settings) > 0 {
		_ = json.Unmarshal(cfgRow.Settings, &ghSettings)
	}
	if !ghSettings.publishCheckRuns() {
		return GitHubWebhookResult{
			Action:          "ignored",
			Reason:          "check_runs_disabled",
			RequestedAction: requestedIdent,
			BurnInEnqueued:  []BurnInEnqueuedDTO{},
		}, nil
	}

	// Step 1: Resolve repository under FORCE RLS and verify installation binding (CWE-862).
	lookupTC := tenant.Context{
		OrgID:     cfgRow.OrgID,
		ActorID:   "github:check_run_lookup",
		ActorType: "system",
		Role:      "system",
		Scopes:    []string{ScopeQuarantineRead},
	}
	lookupCtx := tenant.WithContext(ctx, lookupTC)

	var (
		repoRow   sqlcdb.Repository
		repoFound bool
		instBound bool
	)
	if err := tenant.WithTenantQueries(lookupCtx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		r, err := q.GetRepositoryByGithubFullName(lookupCtx, sqlcdb.GetRepositoryByGithubFullNameParams{
			OrgID: cfgRow.OrgID,
			Lower: repoFullName,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		repoRow = r
		repoFound = true

		if r.GithubInstallationID.Valid && r.GithubInstallationID.Int64 > 0 {
			inst, instErr := q.GetOrgGitHubInstallationByID(lookupCtx, sqlcdb.GetOrgGitHubInstallationByIDParams{
				OrgID:                cfgRow.OrgID,
				GithubInstallationID: r.GithubInstallationID.Int64,
			})
			if instErr == nil && github.InstallationAuthorizesRepo(inst.GithubAccountLogin, inst.AllowedRepositories, r.GithubFullName) {
				instBound = true
			}
		}
		return nil
	}); err != nil {
		return GitHubWebhookResult{}, err
	}

	if !repoFound {
		// Never leak existence of repos belonging to other orgs (Invariant #21).
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "repository_not_registered",
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	// Enforce CWE-862 installation binding parity (fail closed whenever Mode B binding is
	// required or the repository records a github_installation_id).
	requiresBinding := github.CheckRunClientRequiresInstallationBinding(s.getCheckRunClient()) ||
		(repoRow.GithubInstallationID.Valid && repoRow.GithubInstallationID.Int64 > 0)
	if requiresBinding {
		if !repoRow.GithubInstallationID.Valid || repoRow.GithubInstallationID.Int64 <= 0 || !instBound {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		repoInstallID := repoRow.GithubInstallationID.Int64
		if payloadInstallID <= 0 || payloadInstallID != repoInstallID {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		if hasCfg {
			if routeInstallID, err := strconv.ParseInt(extTenantParam, 10, 64); err == nil && routeInstallID != repoInstallID {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
		}
	}

	// Step 2: Enforce human-only, fail-closed GitHub approver allowlist (Invariant #15).
	senderLogin := strings.TrimSpace(payload.Sender.Login)
	senderType := strings.TrimSpace(payload.Sender.Type)
	if !strings.EqualFold(senderType, "User") || senderLogin == "" || strings.HasSuffix(strings.ToLower(senderLogin), "[bot]") {
		return GitHubWebhookResult{}, fmt.Errorf("%w: non-human or bot GitHub senders cannot execute Check Run actions", ErrAgentApprovalForbidden)
	}
	if !containsFoldString(ghSettings.AllowedApproverGitHubLogins, senderLogin) {
		return GitHubWebhookResult{}, fmt.Errorf("%w: GitHub user %q is not listed in settings.allowed_approver_github_logins", ErrAgentApprovalForbidden, senderLogin)
	}

	normalizedLogin := strings.ToLower(senderLogin)
	tc := tenant.Context{
		OrgID:     cfgRow.OrgID,
		ActorID:   "github:" + normalizedLogin,
		ActorType: tenant.ActorTypeUser,
		Role:      "member",
		Scopes: []string{
			ScopeQuarantineRead,
			ScopeQuarantinePropose,
			ScopeQuarantineApprove,
		},
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 3: Load server-tracked github_check_runs row under FORCE RLS and bind to repo + gh check ID.
	var (
		checkRunRow   sqlcdb.GithubCheckRun
		checkRunFound bool
	)
	if err := tenant.WithTenantQueries(tenantCtx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if extUUID, parseErr := uuid.Parse(strings.TrimSpace(payload.CheckRun.ExternalID)); parseErr == nil && extUUID != uuid.Nil {
			row, gErr := q.GetGitHubCheckRunByID(tenantCtx, sqlcdb.GetGitHubCheckRunByIDParams{
				OrgID: tc.OrgID,
				ID:    extUUID,
			})
			if gErr == nil {
				if row.RepoID != repoRow.ID {
					return nil
				}
				if row.GithubCheckRunID > 0 && payload.CheckRun.ID > 0 && row.GithubCheckRunID != payload.CheckRun.ID {
					return nil
				}
				checkRunRow = row
				checkRunFound = true
				return nil
			}
			if !errors.Is(gErr, pgx.ErrNoRows) {
				return gErr
			}
		}
		if payload.CheckRun.ID > 0 {
			row, gErr := q.GetGitHubCheckRunByGitHubID(tenantCtx, sqlcdb.GetGitHubCheckRunByGitHubIDParams{
				OrgID:            tc.OrgID,
				RepoID:           repoRow.ID,
				GithubCheckRunID: payload.CheckRun.ID,
			})
			if gErr == nil {
				checkRunRow = row
				checkRunFound = true
				return nil
			}
			if !errors.Is(gErr, pgx.ErrNoRows) {
				return gErr
			}
		}
		return nil
	}); err != nil {
		return GitHubWebhookResult{}, err
	}

	repoIDCopy := repoRow.ID
	if !checkRunFound {
		return GitHubWebhookResult{
			Action:          "ignored",
			Reason:          "check_run_not_found",
			RepoID:          &repoIDCopy,
			RequestedAction: requestedIdent,
			BurnInEnqueued:  []BurnInEnqueuedDTO{},
		}, nil
	}

	checkRunIDCopy := checkRunRow.ID
	actionTargets := decodeActionTargets(checkRunRow.ActionTargets)
	target, hasTarget := actionTargets[requestedIdent]
	if !hasTarget || target.QuarantineRecordID == uuid.Nil {
		return GitHubWebhookResult{
			Action:          "ignored",
			Reason:          "action_target_not_found",
			RepoID:          &repoIDCopy,
			CheckRunID:      &checkRunIDCopy,
			RequestedAction: requestedIdent,
			BurnInEnqueued:  []BurnInEnqueuedDTO{},
		}, nil
	}

	dedupeKey := buildGitHubCheckRunDedupeKey(deliveryID, repoRow.GithubFullName, payload.CheckRun.ID, requestedIdent, rawBody)
	specLabel := formatCheckRunSpecTitle(target.CanonicalName, target.VariantKey)

	refreshStaleCheckRun := func() {
		_ = tenant.WithTenantQueries(tenantCtx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
			return s.bumpAndEnqueueCheckRunRefreshTx(tenantCtx, q, tx, tc.OrgID, checkRunRow.ID, "")
		})
	}

	// Step 4: Execute the cycle-scoped interactive action through centralized domain services
	// with atomic dedupe + revision bump + Check Run PATCH refresh (Invariants #8, #9, #14, #24).
	recIDCopy := target.QuarantineRecordID

	switch target.Action {
	case CheckActionApproveQuarantine, CheckActionRejectQuarantine, CheckActionApproveUnquarantine, CheckActionRejectUnquarantine:
		if target.ApprovalRequestID == uuid.Nil {
			return GitHubWebhookResult{
				Action:          "ignored",
				Reason:          "missing_approval_request_id",
				RepoID:          &repoIDCopy,
				CheckRunID:      &checkRunIDCopy,
				RequestedAction: requestedIdent,
				BurnInEnqueued:  []BurnInEnqueuedDTO{},
			}, nil
		}
		decision := "approve"
		var modePtr *string
		var summary string
		switch target.Action {
		case CheckActionApproveQuarantine:
			m := policy.ModeSoftFail
			modePtr = &m
			summary = fmt.Sprintf("Approved quarantine (`soft_fail`) for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		case CheckActionRejectQuarantine:
			decision = "reject"
			summary = fmt.Sprintf("Rejected quarantine proposal for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		case CheckActionApproveUnquarantine:
			summary = fmt.Sprintf("Approved unquarantine (`HEALTHY`) for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		case CheckActionRejectUnquarantine:
			decision = "reject"
			summary = fmt.Sprintf("Rejected unquarantine for `%s` (kept `QUARANTINED`) by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		}
		expectedCycle := target.RecoveryCycle
		expectedState := target.ExpectedState
		decRes, err := s.decideApprovalRequestInternal(tenantCtx, DecideApprovalInput{
			QuarantineRecordID: target.QuarantineRecordID,
			ApprovalRequestID:  target.ApprovalRequestID,
			Decision:           decision,
			EnforcementMode:    modePtr,
			Notes:              fmt.Sprintf("Executed via GitHub Check Run action %q by @%s", requestedIdent, normalizedLogin),
			Surface:            DecisionSurfaceGitHubCheckRun,
		}, &checkRunWebhookTxHooks{
			ExternalTenantID: cfgRow.ExternalTenantID,
			DedupeKey:        dedupeKey,
			CheckRunID:       checkRunRow.ID,
			ActionSummary:    summary,
			ExpectedCycle:    &expectedCycle,
			ExpectedState:    &expectedState,
		})
		if err != nil {
			if errors.Is(err, errWebhookDuplicateDelivery) {
				return GitHubWebhookResult{
					Action:          "duplicate_ignored",
					Reason:          "delivery_already_processed",
					RepoID:          &repoIDCopy,
					CheckRunID:      &checkRunIDCopy,
					RequestedAction: requestedIdent,
					BurnInEnqueued:  []BurnInEnqueuedDTO{},
				}, nil
			}
			if isStaleCheckRunActionError(err) {
				refreshStaleCheckRun()
				return GitHubWebhookResult{
					Action:             "ignored",
					Reason:             "action_target_stale_or_already_resolved",
					RepoID:             &repoIDCopy,
					CheckRunID:         &checkRunIDCopy,
					RequestedAction:    requestedIdent,
					QuarantineRecordID: &recIDCopy,
					BurnInEnqueued:     []BurnInEnqueuedDTO{},
				}, nil
			}
			return GitHubWebhookResult{}, err
		}
		approvalIDCopy := decRes.Approval.ID
		return GitHubWebhookResult{
			Action:             "processed",
			RepoID:             &repoIDCopy,
			CheckRunID:         &checkRunIDCopy,
			RequestedAction:    requestedIdent,
			QuarantineRecordID: &recIDCopy,
			ApprovalRequestID:  &approvalIDCopy,
			BurnInEnqueued:     []BurnInEnqueuedDTO{},
		}, nil

	case CheckActionTriggerBurnIn, CheckActionTriggerHeartbeat:
		mode := RerunModeBurnIn
		triggerReason := "github_check_run_action"
		summary := fmt.Sprintf("Triggered Burn-In verification for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		if target.Action == CheckActionTriggerHeartbeat {
			mode = RerunModeHeartbeat
			summary = fmt.Sprintf("Triggered Heartbeat re-run for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		}
		expectedCycle := target.RecoveryCycle
		expectedState := target.ExpectedState
		rerunDTO, err := s.createRerunInternal(tenantCtx, CreateRerunInput{
			QuarantineRecordID: target.QuarantineRecordID,
			Mode:               mode,
			TriggerReason:      triggerReason,
		}, &checkRunWebhookTxHooks{
			ExternalTenantID: cfgRow.ExternalTenantID,
			DedupeKey:        dedupeKey,
			CheckRunID:       checkRunRow.ID,
			ActionSummary:    summary,
			ExpectedCycle:    &expectedCycle,
			ExpectedState:    &expectedState,
		})
		if err != nil {
			if errors.Is(err, errWebhookDuplicateDelivery) {
				return GitHubWebhookResult{
					Action:          "duplicate_ignored",
					Reason:          "delivery_already_processed",
					RepoID:          &repoIDCopy,
					CheckRunID:      &checkRunIDCopy,
					RequestedAction: requestedIdent,
					BurnInEnqueued:  []BurnInEnqueuedDTO{},
				}, nil
			}
			if isStaleCheckRunActionError(err) {
				refreshStaleCheckRun()
				return GitHubWebhookResult{
					Action:             "ignored",
					Reason:             "action_target_stale_or_already_resolved",
					RepoID:             &repoIDCopy,
					CheckRunID:         &checkRunIDCopy,
					RequestedAction:    requestedIdent,
					QuarantineRecordID: &recIDCopy,
					BurnInEnqueued:     []BurnInEnqueuedDTO{},
				}, nil
			}
			return GitHubWebhookResult{}, err
		}
		jobIDCopy := rerunDTO.ID
		return GitHubWebhookResult{
			Action:             "processed",
			RepoID:             &repoIDCopy,
			CheckRunID:         &checkRunIDCopy,
			RequestedAction:    requestedIdent,
			QuarantineRecordID: &recIDCopy,
			RerunJobID:         &jobIDCopy,
			BurnInEnqueued:     []BurnInEnqueuedDTO{},
		}, nil

	case CheckActionUndoAutoQuarantine:
		summary := fmt.Sprintf("Reverted policy-engine auto-quarantine for `%s` by @%s", sanitizeInlineCode(specLabel), normalizedLogin)
		expectedCycle := target.RecoveryCycle
		expectedState := target.ExpectedState
		_, err := s.revertQuarantineInternal(tenantCtx, RevertQuarantineInput{
			RecordID: target.QuarantineRecordID,
			Reason:   fmt.Sprintf("Reverted automated quarantine via GitHub Check Run 1-click Undo (@%s)", normalizedLogin),
			Surface:  DecisionSurfaceGitHubCheckRun,
		}, &checkRunWebhookTxHooks{
			ExternalTenantID: cfgRow.ExternalTenantID,
			DedupeKey:        dedupeKey,
			CheckRunID:       checkRunRow.ID,
			ActionSummary:    summary,
			ExpectedCycle:    &expectedCycle,
			ExpectedState:    &expectedState,
		})
		if err != nil {
			if errors.Is(err, errWebhookDuplicateDelivery) {
				return GitHubWebhookResult{
					Action:          "duplicate_ignored",
					Reason:          "delivery_already_processed",
					RepoID:          &repoIDCopy,
					CheckRunID:      &checkRunIDCopy,
					RequestedAction: requestedIdent,
					BurnInEnqueued:  []BurnInEnqueuedDTO{},
				}, nil
			}
			if isStaleCheckRunActionError(err) {
				refreshStaleCheckRun()
				return GitHubWebhookResult{
					Action:             "ignored",
					Reason:             "action_target_stale_or_already_resolved",
					RepoID:             &repoIDCopy,
					CheckRunID:         &checkRunIDCopy,
					RequestedAction:    requestedIdent,
					QuarantineRecordID: &recIDCopy,
					BurnInEnqueued:     []BurnInEnqueuedDTO{},
				}, nil
			}
			return GitHubWebhookResult{}, err
		}
		return GitHubWebhookResult{
			Action:             "processed",
			RepoID:             &repoIDCopy,
			CheckRunID:         &checkRunIDCopy,
			RequestedAction:    requestedIdent,
			QuarantineRecordID: &recIDCopy,
			BurnInEnqueued:     []BurnInEnqueuedDTO{},
		}, nil

	default:
		return GitHubWebhookResult{
			Action:          "ignored",
			Reason:          "unsupported_action_" + target.Action,
			RepoID:          &repoIDCopy,
			CheckRunID:      &checkRunIDCopy,
			RequestedAction: requestedIdent,
			BurnInEnqueued:  []BurnInEnqueuedDTO{},
		}, nil
	}
}

func isStaleCheckRunActionError(err error) bool {
	return errors.Is(err, ErrApprovalRequestAlreadyDecided) ||
		errors.Is(err, ErrApprovalRequestExpired) ||
		errors.Is(err, ErrRecordAlreadyResolved) ||
		errors.Is(err, ErrInvalidTransition) ||
		errors.Is(err, ErrActiveRerunExists) ||
		errors.Is(err, ErrNotReversibleAutonomy)
}

func buildGitHubCheckRunDedupeKey(deliveryID, repoFullName string, ghCheckRunID int64, ident string, rawBody []byte) string {
	if d := strings.TrimSpace(deliveryID); d != "" {
		return "github:delivery:" + d
	}
	sum := sha256.Sum256(rawBody)
	return fmt.Sprintf("github:check_run:%s#%d:%s:sha256:%s", strings.ToLower(repoFullName), ghCheckRunID, ident, hex.EncodeToString(sum[:]))
}

func buildCheckRunDetailsURL(appBaseURL string, repoID uuid.UUID) string {
	trimmed := strings.TrimRight(strings.TrimSpace(appBaseURL), "/")
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return fmt.Sprintf("%s/specs?repo_id=%s", trimmed, repoID.String())
}

func formatCheckRunSpecTitle(canonicalName, variant string) string {
	name := strings.TrimSpace(canonicalName)
	v := strings.TrimSpace(variant)
	if v == "" || v == "*" {
		return name
	}
	return fmt.Sprintf("%s [%s]", name, v)
}

func nonEmptyCheckRunPath(filePath string) string {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return ".github"
	}
	return p
}

func cleanCheckRunText(raw string) string {
	cleaned := checkRunANSIRegex.ReplaceAllString(raw, "")
	for _, re := range checkRunSensitivePatterns {
		if strings.Contains(re.String(), "(https?://)") {
			cleaned = re.ReplaceAllString(cleaned, "$1[REDACTED]@")
		} else {
			cleaned = re.ReplaceAllString(cleaned, "[REDACTED]")
		}
	}
	return strings.TrimSpace(cleaned)
}

func flattenMarkdownLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.Join(strings.Fields(s), " ")
}

func boundCheckRunRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func sanitizeInlineCode(raw string) string {
	cleaned := cleanCheckRunText(raw)
	cleaned = strings.ReplaceAll(cleaned, "`", "'")
	cleaned = strings.ReplaceAll(cleaned, "\r", " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	return cleaned
}

func buildCheckRunAnnotationMsg(r sqlcdb.ListTestRunResultsForCheckRunRow, fallback string) string {
	msg := cleanCheckRunText(r.ErrorMessage)
	if msg == "" {
		msg = fallback
	}
	if r.ErrorType != "" && !strings.Contains(msg, r.ErrorType) {
		msg = r.ErrorType + ": " + msg
	}
	return truncateError(msg, 1200)
}

func extractCheckRunLineNumber(filePath, stackTrace string) int {
	if strings.TrimSpace(stackTrace) == "" {
		return 1
	}
	normPath := strings.TrimSpace(filePath)
	for _, line := range strings.Split(stackTrace, "\n") {
		if normPath != "" && !strings.Contains(line, normPath) {
			continue
		}
		if m := checkRunLineRegex.FindStringSubmatch(line); len(m) >= 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1
}

func containsFoldString(list []string, target string) bool {
	trimmedTarget := strings.TrimSpace(target)
	if trimmedTarget == "" {
		return false
	}
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), trimmedTarget) {
			return true
		}
	}
	return false
}

func validateGitHubCheckRunSettings(gCfg GitHubWebhookSettings) error {
	if name := strings.TrimSpace(gCfg.CheckRunName); name != "" {
		if len(name) > 100 {
			return fmt.Errorf("%w: github settings.check_run_name exceeds 100 characters", ErrValidation)
		}
		for _, r := range name {
			if unicode.IsControl(r) {
				return fmt.Errorf("%w: github settings.check_run_name must not contain control characters", ErrValidation)
			}
		}
	}
	if rawURL := strings.TrimSpace(gCfg.AppBaseURL); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%w: github settings.app_base_url must be a clean https:// URL without userinfo, query, or fragment", ErrValidation)
		}
	}
	for _, login := range gCfg.AllowedApproverGitHubLogins {
		trimmed := strings.TrimSpace(login)
		if trimmed == "" || !github.ValidGitHubUsername(trimmed) {
			return fmt.Errorf("%w: invalid GitHub username %q in settings.allowed_approver_github_logins", ErrValidation, login)
		}
	}
	return nil
}

func decodeActionTargets(raw []byte) map[string]CheckRunActionTarget {
	out := map[string]CheckRunActionTarget{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func toGitHubCheckRunDTO(r sqlcdb.GithubCheckRun) GitHubCheckRunDTO {
	return GitHubCheckRunDTO{
		ID:                r.ID,
		OrgID:             r.OrgID,
		RepoID:            r.RepoID,
		TestRunID:         r.TestRunID,
		HeadSHA:           r.HeadSha,
		CheckName:         r.CheckName,
		GithubCheckRunID:  r.GithubCheckRunID,
		GithubHTMLURL:     r.GithubHtmlUrl,
		Conclusion:        r.Conclusion,
		SyncStatus:        r.SyncStatus,
		SyncError:         r.SyncError,
		Revision:          r.Revision,
		PublishedRevision: r.PublishedRevision,
		ActionTargets:     decodeActionTargets(r.ActionTargets),
		LastActionSummary: r.LastActionSummary,
		LastSyncedAt:      r.LastSyncedAt,
		CreatedAt:         r.CreatedAt,
		UpdatedAt:         r.UpdatedAt,
	}
}
