package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/jira"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/slack"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	JobKindSlackNotify = "slack.notify"
	JobKindJiraSync    = "jira.sync"

	JiraActionCreateTicket = "create_ticket"
	JiraActionAddComment   = "add_comment"
)

// SlackNotifyArgs carries tenant-scoped identity for asynchronous Slack Block Kit delivery.
type SlackNotifyArgs struct {
	OrgID              uuid.UUID  `json:"org_id" river:"unique"`
	QuarantineRecordID uuid.UUID  `json:"quarantine_record_id" river:"unique"`
	EventType          string     `json:"event_type" river:"unique"`
	DriftIncidentID    *uuid.UUID `json:"drift_incident_id,omitempty"`
	DriftVerdict       string     `json:"drift_verdict,omitempty"`
	DriftSummary       string     `json:"drift_summary,omitempty"`
	IdempotencyKey     string     `json:"idempotency_key" river:"unique"`
}

func (SlackNotifyArgs) Kind() string { return JobKindSlackNotify }

func (SlackNotifyArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// JiraSyncArgs carries tenant-scoped identity for asynchronous Jira ticket creation & updates.
type JiraSyncArgs struct {
	OrgID              uuid.UUID `json:"org_id" river:"unique"`
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id" river:"unique"`
	Action             string    `json:"action" river:"unique"`
	Comment            string    `json:"comment,omitempty"`
	IdempotencyKey     string    `json:"idempotency_key" river:"unique"`
}

func (JiraSyncArgs) Kind() string { return JobKindJiraSync }

func (JiraSyncArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

type integrationNotificationInput struct {
	EventType       string
	RecordID        uuid.UUID
	DriftIncidentID *uuid.UUID
	DriftVerdict    string
	DriftSummary    string
	IdempotencyKey  string
}

// enqueueIntegrationNotificationsTx transactionally enqueues async Slack & Jira River jobs
// inside the caller's open WithTenantTx transaction (Invariants #9, #12, #13).
// Only enqueues when a JobInserter is wired AND the org has an enabled config for that provider.
func enqueueIntegrationNotificationsTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	jobs JobInserter,
	orgID uuid.UUID,
	in integrationNotificationInput,
) error {
	if jobs == nil || tx == nil || orgID == uuid.Nil || in.RecordID == uuid.Nil {
		return nil
	}

	idem := strings.TrimSpace(in.IdempotencyKey)
	if idem == "" {
		idem = in.EventType + ":" + in.RecordID.String()
	}

	// Slack interactive Block Kit cards on proposal, drift detection, and burn-in approval.
	switch in.EventType {
	case "quarantine.proposed", "quarantine.drift.detected", "quarantine.burnin.passed":
		enabled, err := q.HasEnabledIntegrationConfig(ctx, sqlcdb.HasEnabledIntegrationConfigParams{
			OrgID:    orgID,
			Provider: IntegrationProviderSlack,
		})
		if err != nil {
			return err
		}
		if enabled {
			if _, err := jobs.InsertTx(ctx, tx, SlackNotifyArgs{
				OrgID:              orgID,
				QuarantineRecordID: in.RecordID,
				EventType:          in.EventType,
				DriftIncidentID:    in.DriftIncidentID,
				DriftVerdict:       in.DriftVerdict,
				DriftSummary:       in.DriftSummary,
				IdempotencyKey:     idem,
			}, nil); err != nil {
				return fmt.Errorf("enqueue slack.notify job: %w", err)
			}
		}
	}

	// Jira async ticket creation & lifecycle comments (never blocks quarantine activation — Invariant #13).
	var (
		jiraAction  string
		jiraComment string
		jiraIdem    string
	)
	switch in.EventType {
	case "quarantine.activated":
		jiraAction = JiraActionCreateTicket
		// Fixed per-record idempotency key guarantees River collapses duplicate activation enqueues.
		jiraIdem = "create:" + in.RecordID.String()
	case "quarantine.drift.detected":
		jiraAction = JiraActionAddComment
		verdictLabel := strings.TrimSpace(in.DriftVerdict)
		if verdictLabel == "" {
			verdictLabel = "NEW_FAILURE_SIGNATURE"
		}
		summary := strings.TrimSpace(in.DriftSummary)
		if summary == "" {
			summary = "Unrecognized failure signature detected during execution."
		}
		jiraComment = fmt.Sprintf("Quarantine Platform detected failure drift (%s): %s", verdictLabel, redactSensitiveText(summary))
		jiraIdem = "drift:" + idem
	case "quarantine.unquarantined":
		jiraAction = JiraActionAddComment
		jiraComment = "Quarantine Platform: spec verified and returned to HEALTHY (unquarantined)."
		jiraIdem = "unquarantined:" + idem
	}

	if jiraAction != "" {
		enabled, err := q.HasEnabledIntegrationConfig(ctx, sqlcdb.HasEnabledIntegrationConfigParams{
			OrgID:    orgID,
			Provider: IntegrationProviderJira,
		})
		if err != nil {
			return err
		}
		if enabled {
			// Reserve PENDING external_tickets row atomically with create_ticket enqueue so
			// concurrent add_comment jobs always observe PENDING and wait instead of dropping comments.
			if jiraAction == JiraActionCreateTicket {
				if _, err := q.UpsertPendingExternalTicket(ctx, sqlcdb.UpsertPendingExternalTicketParams{
					OrgID:              orgID,
					QuarantineRecordID: in.RecordID,
					Provider:           IntegrationProviderJira,
				}); err != nil {
					return fmt.Errorf("reserve pending external_ticket: %w", err)
				}
			}
			if _, err := jobs.InsertTx(ctx, tx, JiraSyncArgs{
				OrgID:              orgID,
				QuarantineRecordID: in.RecordID,
				Action:             jiraAction,
				Comment:            jiraComment,
				IdempotencyKey:     jiraIdem,
			}, nil); err != nil {
				return fmt.Errorf("enqueue jira.sync job: %w", err)
			}
		}
	}

	return nil
}

// SlackNotifyWorker delivers per-tenant Slack Block Kit interactive cards strictly outside
// any open database transaction (Invariants #3, #12, #23, #24).
type SlackNotifyWorker struct {
	river.WorkerDefaults[SlackNotifyArgs]
	pool          *pgxpool.Pool
	cipher        secrets.Cipher
	allowLoopback bool
	logger        *slog.Logger
}

func (w *SlackNotifyWorker) Work(ctx context.Context, job *river.Job[SlackNotifyArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.QuarantineRecordID == uuid.Nil {
		return river.JobCancel(errors.New("slack.notify requires non-nil org_id and quarantine_record_id"))
	}
	if w.cipher == nil || !w.cipher.Configured() {
		return river.JobCancel(ErrEncryptionNotConfigured)
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindSlackNotify,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 1: Short WithTenantTx read (FORCE ROW LEVEL SECURITY).
	var (
		cfgRow  sqlcdb.IntegrationConfig
		cardCtx sqlcdb.GetQuarantineNotificationContextRow
		skip    bool
	)
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		cRow, cErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderSlack,
		})
		if cErr != nil {
			if errors.Is(cErr, pgx.ErrNoRows) {
				skip = true
				return nil
			}
			return cErr
		}
		if !cRow.Enabled {
			skip = true
			return nil
		}
		cfgRow = cRow

		nRow, nErr := q.GetQuarantineNotificationContext(tenantCtx, sqlcdb.GetQuarantineNotificationContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.QuarantineRecordID,
		})
		if nErr != nil {
			if errors.Is(nErr, pgx.ErrNoRows) {
				skip = true
				return nil
			}
			return nErr
		}
		cardCtx = nRow
		return nil
	})
	if err != nil {
		return err
	}
	if skip {
		return nil
	}

	// Guard against posting stale interactive approval cards on delayed retries.
	if cardCtx.ResolvedAt != nil {
		return nil
	}
	if job.Args.EventType == "quarantine.proposed" && State(cardCtx.Status) != StateProposedQuarantine {
		return nil
	}
	if job.Args.EventType == "quarantine.burnin.passed" && State(cardCtx.Status) != StateProposedUnquarantine {
		return nil
	}

	// Step 2: Decrypt tenant credentials & send Slack message strictly outside any DB tx (Invariant #12).
	var settings SlackSettings
	_ = json.Unmarshal(cfgRow.Settings, &settings)

	aad := secrets.CredentialAAD(job.Args.OrgID.String(), IntegrationProviderSlack)
	rawCreds, err := w.cipher.Decrypt(aad, cfgRow.EncryptedCredentials, cfgRow.KeyVersion)
	if err != nil {
		if dbErr := w.recordNotificationFailure(tenantCtx, tc, job.Args, settings.DefaultChannel, "decrypt slack credentials failed"); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(errors.New("decrypt slack credentials failed"))
	}
	var creds SlackCredentials
	if err := json.Unmarshal(rawCreds, &creds); err != nil {
		if dbErr := w.recordNotificationFailure(tenantCtx, tc, job.Args, settings.DefaultChannel, "unmarshal slack credentials failed"); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(errors.New("unmarshal slack credentials failed"))
	}

	client, err := slack.NewClient(slack.ClientConfig{
		BaseURL:               cfgRow.BaseUrl,
		BotToken:              creds.BotToken,
		AllowInsecureLoopback: w.allowLoopback,
	})
	if err != nil {
		if dbErr := w.recordNotificationFailure(tenantCtx, tc, job.Args, settings.DefaultChannel, err.Error()); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(err)
	}

	recCycle := cardCtx.RecoveryCycle
	c := slack.CardContext{
		QuarantineRecordID: cardCtx.QuarantineRecordID,
		DriftIncidentID:    job.Args.DriftIncidentID,
		RecoveryCycle:      &recCycle,
		RepoFullName:       cardCtx.GithubFullName,
		Suite:              cardCtx.Suite,
		CanonicalName:      cardCtx.CanonicalName,
		FilePath:           cardCtx.FilePath,
		VariantKey:         cardCtx.VariantKey,
		EnforcementMode:    cardCtx.EnforcementMode,
		ReasonSummary:      redactSensitiveText(cardCtx.ReasonSummary),
		OwnerHandle:        cardCtx.OwnerHandle,
		DriftVerdict:       job.Args.DriftVerdict,
		DriftSummary:       redactSensitiveText(job.Args.DriftSummary),
		AppBaseURL:         settings.AppBaseURL,
	}

	var (
		fallbackText string
		blocks       []map[string]any
	)
	switch job.Args.EventType {
	case "quarantine.proposed":
		fallbackText, blocks = slack.BuildProposalCard(c)
	case "quarantine.drift.detected":
		fallbackText, blocks = slack.BuildDriftCard(c)
	case "quarantine.burnin.passed":
		fallbackText, blocks = slack.BuildBurnInPassedCard(c)
	default:
		return nil
	}

	resp, sendErr := client.PostMessage(ctx, slack.PostMessageRequest{
		Channel: settings.DefaultChannel,
		Text:    fallbackText,
		Blocks:  blocks,
	})

	// Step 3: Short WithTenantTx audit persistence (propagate DB errors BEFORE JobCancel — Invariant #24).
	if sendErr != nil {
		retryable := slack.IsRetryable(sendErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts
		if isFinal {
			if dbErr := w.recordNotificationFailure(tenantCtx, tc, job.Args, settings.DefaultChannel, sendErr.Error()); dbErr != nil {
				return dbErr
			}
		}
		if !retryable {
			return river.JobCancel(sendErr)
		}
		return sendErr
	}

	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		payload, _ := json.Marshal(map[string]any{
			"quarantine_record_id": job.Args.QuarantineRecordID,
			"event_type":           job.Args.EventType,
			"channel":              resp.Channel,
			"message_ts":           resp.TS,
		})
		_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "slack.notification.sent",
			AggregateID: job.Args.QuarantineRecordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		return err
	})
}

func (w *SlackNotifyWorker) recordNotificationFailure(
	tenantCtx context.Context,
	tc tenant.Context,
	args SlackNotifyArgs,
	channel string,
	errMsg string,
) error {
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		payload, _ := json.Marshal(map[string]any{
			"quarantine_record_id": args.QuarantineRecordID,
			"event_type":           args.EventType,
			"channel":              channel,
			"error":                truncateError(redactSensitiveText(errMsg), 500),
		})
		_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       args.OrgID,
			EventType:   "slack.notification.failed",
			AggregateID: args.QuarantineRecordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		return err
	})
}

// JiraSyncWorker asynchronously creates/comments Jira issues with idempotent max-1-ticket
// deduplication, automatic minimal-field 400 fallback, and River retries on 5xx/429 outages
// (Invariants #12, #13, #23, #24).
type JiraSyncWorker struct {
	river.WorkerDefaults[JiraSyncArgs]
	pool          *pgxpool.Pool
	cipher        secrets.Cipher
	allowLoopback bool
	logger        *slog.Logger
}

func (w *JiraSyncWorker) Work(ctx context.Context, job *river.Job[JiraSyncArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.QuarantineRecordID == uuid.Nil {
		return river.JobCancel(errors.New("jira.sync requires non-nil org_id and quarantine_record_id"))
	}
	if w.cipher == nil || !w.cipher.Configured() {
		return river.JobCancel(ErrEncryptionNotConfigured)
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindJiraSync,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 1: Short WithTenantTx read & idempotency slot reservation (FORCE ROW LEVEL SECURITY).
	var (
		cfgRow         sqlcdb.IntegrationConfig
		recCtx         sqlcdb.GetQuarantineNotificationContextRow
		existingTicket *sqlcdb.ExternalTicket
		skip           bool
		waitForTicket  bool
	)
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		cRow, cErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderJira,
		})
		if cErr != nil {
			if errors.Is(cErr, pgx.ErrNoRows) {
				skip = true
				return nil
			}
			return cErr
		}
		if !cRow.Enabled {
			skip = true
			return nil
		}
		cfgRow = cRow

		nRow, nErr := q.GetQuarantineNotificationContext(tenantCtx, sqlcdb.GetQuarantineNotificationContextParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.QuarantineRecordID,
		})
		if nErr != nil {
			if errors.Is(nErr, pgx.ErrNoRows) {
				skip = true
				return nil
			}
			return nErr
		}
		recCtx = nRow

		switch job.Args.Action {
		case JiraActionCreateTicket:
			tRow, tErr := q.UpsertPendingExternalTicket(tenantCtx, sqlcdb.UpsertPendingExternalTicketParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
			})
			if tErr != nil {
				return tErr
			}
			existingTicket = &tRow
			// Invariant #13 idempotency: if a Jira key is already bound, NEVER create a duplicate ticket.
			if strings.TrimSpace(tRow.ExternalKey) != "" {
				skip = true
			}
		case JiraActionAddComment:
			tRow, tErr := q.GetExternalTicketByRecord(tenantCtx, sqlcdb.GetExternalTicketByRecordParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
			})
			if tErr != nil {
				if errors.Is(tErr, pgx.ErrNoRows) {
					skip = true
					return nil
				}
				return tErr
			}
			existingTicket = &tRow
			if strings.TrimSpace(tRow.ExternalKey) == "" {
				if tRow.SyncStatus == "PENDING" && job.Attempt < job.MaxAttempts {
					waitForTicket = true
					return nil
				}
				skip = true
			}
		default:
			skip = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if waitForTicket {
		return errors.New("waiting for initial Jira ticket creation to finish before adding comment")
	}
	if skip {
		return nil
	}

	// Step 2: Decrypt tenant credentials & call Jira REST API strictly outside DB tx (Invariant #12).
	aad := secrets.CredentialAAD(job.Args.OrgID.String(), IntegrationProviderJira)
	rawCreds, err := w.cipher.Decrypt(aad, cfgRow.EncryptedCredentials, cfgRow.KeyVersion)
	if err != nil {
		decErr := errors.New("decrypt jira credentials failed")
		if dbErr := w.recordActionTerminalError(tenantCtx, tc, job.Args, existingTicket, decErr); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(decErr)
	}
	var creds JiraCredentials
	if err := json.Unmarshal(rawCreds, &creds); err != nil {
		unmarshalErr := errors.New("unmarshal jira credentials failed")
		if dbErr := w.recordActionTerminalError(tenantCtx, tc, job.Args, existingTicket, unmarshalErr); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(unmarshalErr)
	}
	var settings JiraSettings
	_ = json.Unmarshal(cfgRow.Settings, &settings)

	var fieldMappings map[string]any
	if len(cfgRow.FieldMappings) > 0 {
		_ = json.Unmarshal(cfgRow.FieldMappings, &fieldMappings)
	}

	client, err := jira.NewClient(jira.ClientConfig{
		BaseURL:               cfgRow.BaseUrl,
		Email:                 creds.Email,
		APIToken:              creds.APIToken,
		AllowInsecureLoopback: w.allowLoopback,
	})
	if err != nil {
		if dbErr := w.recordActionTerminalError(tenantCtx, tc, job.Args, existingTicket, err); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(err)
	}

	switch job.Args.Action {
	case JiraActionCreateTicket:
		redactedReason := redactSensitiveText(recCtx.ReasonSummary)
		summary := fmt.Sprintf("[Quarantined] %s (%s)", recCtx.CanonicalName, recCtx.GithubFullName)
		desc := fmt.Sprintf(
			"Quarantine Record: %s\nRepository: %s\nSuite: %s\nSpec File: %s\nVariant: %s\nEnforcement Mode: %s\nOwner: %s\nReason: %s",
			recCtx.QuarantineRecordID,
			recCtx.GithubFullName,
			recCtx.Suite,
			recCtx.FilePath,
			recCtx.VariantKey,
			recCtx.EnforcementMode,
			recCtx.OwnerHandle,
			redactedReason,
		)

		created, createErr := client.CreateIssue(ctx, jira.CreateIssueRequest{
			ProjectKey:    settings.ProjectKey,
			IssueType:     settings.IssueType,
			Summary:       summary,
			Description:   desc,
			FieldMappings: fieldMappings,
			TemplateVars: map[string]string{
				"quarantine_record_id": recCtx.QuarantineRecordID.String(),
				"repo_name":            recCtx.GithubFullName,
				"suite":                recCtx.Suite,
				"spec_name":            recCtx.CanonicalName,
				"file_path":            recCtx.FilePath,
				"variant":              recCtx.VariantKey,
				"enforcement_mode":     recCtx.EnforcementMode,
				"owner_handle":         recCtx.OwnerHandle,
				"reason_summary":       redactedReason,
			},
		})

		// Step 3: Short WithTenantTx persistence (propagate DB errors BEFORE JobCancel — Invariant #24).
		if createErr != nil {
			retryable := jira.IsRetryable(createErr)
			isFinal := !retryable || job.Attempt >= job.MaxAttempts
			if dbErr := w.recordSyncError(tenantCtx, tc, job.Args.QuarantineRecordID, createErr, isFinal); dbErr != nil {
				return dbErr
			}
			if !retryable {
				return river.JobCancel(createErr)
			}
			return createErr
		}

		syncStatus := "SYNCED"
		if created.UsedFallback {
			syncStatus = "SYNCED_FALLBACK"
		}
		return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			if _, err := q.MarkExternalTicketSynced(tenantCtx, sqlcdb.MarkExternalTicketSyncedParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
				ExternalKey:        created.Key,
				ExternalID:         created.ID,
				ExternalUrl:        created.BrowseURL,
				SyncStatus:         syncStatus,
				SyncError:          created.FallbackWarning,
				UsedFallback:       created.UsedFallback,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return nil
				}
				return err
			}
			payload, _ := json.Marshal(map[string]any{
				"quarantine_record_id": job.Args.QuarantineRecordID,
				"external_key":         created.Key,
				"external_url":         created.BrowseURL,
				"sync_status":          syncStatus,
				"used_fallback":        created.UsedFallback,
				"fallback_warning":     created.FallbackWarning,
			})
			_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       job.Args.OrgID,
				EventType:   "jira.ticket.synced",
				AggregateID: job.Args.QuarantineRecordID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     payload,
			})
			return err
		})

	case JiraActionAddComment:
		if existingTicket == nil || strings.TrimSpace(existingTicket.ExternalKey) == "" {
			return nil
		}
		redactedComment := redactSensitiveText(job.Args.Comment)
		commentErr := client.AddComment(ctx, existingTicket.ExternalKey, redactedComment)
		if commentErr != nil {
			retryable := jira.IsRetryable(commentErr)
			isFinal := !retryable || job.Attempt >= job.MaxAttempts
			if isFinal {
				if dbErr := w.recordCommentError(tenantCtx, tc, job.Args.QuarantineRecordID, existingTicket.ExternalKey, commentErr); dbErr != nil {
					return dbErr
				}
			}
			if !retryable {
				return river.JobCancel(commentErr)
			}
			return commentErr
		}
		return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			if _, err := q.TouchExternalTicketSynced(tenantCtx, sqlcdb.TouchExternalTicketSyncedParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
			}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			payload, _ := json.Marshal(map[string]any{
				"quarantine_record_id": job.Args.QuarantineRecordID,
				"external_key":         existingTicket.ExternalKey,
				"comment":              truncateError(redactedComment, 300),
			})
			_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       job.Args.OrgID,
				EventType:   "jira.ticket.commented",
				AggregateID: job.Args.QuarantineRecordID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     payload,
			})
			return err
		})
	}

	return nil
}

func (w *JiraSyncWorker) recordActionTerminalError(
	tenantCtx context.Context,
	tc tenant.Context,
	args JiraSyncArgs,
	existingTicket *sqlcdb.ExternalTicket,
	syncErr error,
) error {
	if args.Action == JiraActionCreateTicket {
		return w.recordSyncError(tenantCtx, tc, args.QuarantineRecordID, syncErr, true)
	}
	extKey := ""
	if existingTicket != nil {
		extKey = existingTicket.ExternalKey
	}
	return w.recordCommentError(tenantCtx, tc, args.QuarantineRecordID, extKey, syncErr)
}

func (w *JiraSyncWorker) recordCommentError(
	tenantCtx context.Context,
	tc tenant.Context,
	recordID uuid.UUID,
	externalKey string,
	commentErr error,
) error {
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		payload, _ := json.Marshal(map[string]any{
			"quarantine_record_id": recordID,
			"external_key":         externalKey,
			"error":                truncateError(redactSensitiveText(commentErr.Error()), 500),
		})
		_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "jira.ticket.comment_failed",
			AggregateID: recordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     payload,
		})
		return err
	})
}

func (w *JiraSyncWorker) recordSyncError(
	tenantCtx context.Context,
	tc tenant.Context,
	recordID uuid.UUID,
	syncErr error,
	isFinal bool,
) error {
	sanitizedErr := truncateError(redactSensitiveText(syncErr.Error()), 500)
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.MarkExternalTicketSyncError(tenantCtx, sqlcdb.MarkExternalTicketSyncErrorParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recordID,
			Provider:           IntegrationProviderJira,
			SyncError:          sanitizedErr,
			Column5:            isFinal,
		}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if isFinal {
			payload, _ := json.Marshal(map[string]any{
				"quarantine_record_id": recordID,
				"error":                sanitizedErr,
			})
			_, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       tc.OrgID,
				EventType:   "jira.ticket.sync_failed",
				AggregateID: recordID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     payload,
			})
			return err
		}
		return nil
	})
}

var (
	reAuthSchemeToken = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWTToken        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	rePrefixedSecret  = regexp.MustCompile(`\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{16,}|qtk_live_[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b`)
	reKVSecret        = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cookie|set-cookie)\s*[:=]\s*[^\s,;]+`)
)

// redactSensitiveText strips common credentials/tokens before sending tenant text to
// third-party Slack/Jira APIs or storing error summaries (CWE-201).
func redactSensitiveText(input string) string {
	if strings.TrimSpace(input) == "" {
		return ""
	}
	out := reAuthSchemeToken.ReplaceAllString(input, "$1 [REDACTED]")
	out = reJWTToken.ReplaceAllString(out, "[REDACTED_JWT]")
	out = rePrefixedSecret.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = reKVSecret.ReplaceAllString(out, "$1=[REDACTED]")
	return out
}
