package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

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

	defaultJiraCreateLease       = 30 * time.Second
	defaultJiraCommentWaitMax    = 10 * time.Minute
	defaultJiraCommentSnoozeStep = 2 * time.Second
)

// SlackNotifyArgs carries tenant-scoped identity for asynchronous Slack Block Kit delivery.
type SlackNotifyArgs struct {
	OrgID              uuid.UUID  `json:"org_id" river:"unique"`
	QuarantineRecordID uuid.UUID  `json:"quarantine_record_id" river:"unique"`
	EventType          string     `json:"event_type" river:"unique"`
	DriftIncidentID    *uuid.UUID `json:"drift_incident_id,omitempty"`
	DriftVerdict       string     `json:"drift_verdict,omitempty"`
	DriftSummary       string     `json:"drift_summary,omitempty"`
	SLATier            int16      `json:"sla_tier,omitempty"`
	SLATargetRole      string     `json:"sla_target_role,omitempty"`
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
	SLATier         int16
	SLATargetRole   string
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

	// Slack interactive Block Kit cards on proposal, policy-engine auto-activation (1-click Undo),
	// drift detection, burn-in approval, and SLA breach escalations.
	switch in.EventType {
	case "quarantine.proposed", "quarantine.autonomy.activated", "quarantine.drift.detected", "quarantine.burnin.passed", "quarantine.sla.breached":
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
				SLATier:            in.SLATier,
				SLATargetRole:      in.SLATargetRole,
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
	case "quarantine.activated", "quarantine.autonomy.activated":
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
	case "quarantine.spec.retired":
		jiraAction = JiraActionAddComment
		jiraComment = "Quarantine Platform: spec transitioned to RETIRED (quarantine history preserved)."
		jiraIdem = "retired:" + idem
	}

	if jiraAction != "" {
		siteRow, err := q.GetEnabledIntegrationSite(ctx, sqlcdb.GetEnabledIntegrationSiteParams{
			OrgID:    orgID,
			Provider: IntegrationProviderJira,
		})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			// Reserve PENDING external_tickets row bound to the active Jira site atomically with
			// create_ticket enqueue so concurrent add_comment jobs observe PENDING and snooze cleanly.
			if jiraAction == JiraActionCreateTicket {
				if _, err := q.UpsertPendingExternalTicket(ctx, sqlcdb.UpsertPendingExternalTicketParams{
					OrgID:              orgID,
					QuarantineRecordID: in.RecordID,
					Provider:           IntegrationProviderJira,
					ExternalTenantID:   siteRow.ExternalTenantID,
					SiteBaseUrl:        siteRow.BaseUrl,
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

	// Signed outbound agent webhooks on drift detection and SLA breach escalations (Slice 4B).
	if err := enqueueAgentWebhooksTx(ctx, q, tx, jobs, orgID, in, idem); err != nil {
		return err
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
				if job.Args.EventType == "quarantine.sla.breached" && job.Args.SLATier > 0 {
					if err := q.MarkSLADeliveryStatus(tenantCtx, sqlcdb.MarkSLADeliveryStatusParams{
						OrgID:             job.Args.OrgID,
						ID:                job.Args.QuarantineRecordID,
						SlaNotifiedTier:   job.Args.SLATier,
						SlaDeliveryStatus: "FAILED",
					}); err != nil {
						return err
					}
				}
				skip = true
				return nil
			}
			return cErr
		}
		if !cRow.Enabled {
			if job.Args.EventType == "quarantine.sla.breached" && job.Args.SLATier > 0 {
				if err := q.MarkSLADeliveryStatus(tenantCtx, sqlcdb.MarkSLADeliveryStatusParams{
					OrgID:             job.Args.OrgID,
					ID:                job.Args.QuarantineRecordID,
					SlaNotifiedTier:   job.Args.SLATier,
					SlaDeliveryStatus: "FAILED",
				}); err != nil {
					return err
				}
			}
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
	if job.Args.EventType == "quarantine.autonomy.activated" && State(cardCtx.Status) != StateQuarantined {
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

	// Redact ALL outward test-derived metadata before sending to Slack (CWE-201).
	recCycle := cardCtx.RecoveryCycle
	c := slack.CardContext{
		QuarantineRecordID: cardCtx.QuarantineRecordID,
		DriftIncidentID:    job.Args.DriftIncidentID,
		RecoveryCycle:      &recCycle,
		RepoFullName:       redactSensitiveText(cardCtx.GithubFullName),
		Suite:              redactSensitiveText(cardCtx.Suite),
		CanonicalName:      redactSensitiveText(cardCtx.CanonicalName),
		FilePath:           redactSensitiveText(cardCtx.FilePath),
		VariantKey:         redactSensitiveText(cardCtx.VariantKey),
		EnforcementMode:    cardCtx.EnforcementMode,
		ReasonSummary:      redactSensitiveText(cardCtx.ReasonSummary),
		OwnerHandle:        redactSensitiveText(cardCtx.OwnerHandle),
		OwnerTeam:          redactSensitiveText(cardCtx.OwnerTeam),
		SLATier:            job.Args.SLATier,
		SLATargetRole:      job.Args.SLATargetRole,
		SLADueAt:           cardCtx.SlaDueAt,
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
	case "quarantine.autonomy.activated":
		fallbackText, blocks = slack.BuildAutoQuarantinedCard(c)
	case "quarantine.drift.detected":
		fallbackText, blocks = slack.BuildDriftCard(c)
	case "quarantine.burnin.passed":
		fallbackText, blocks = slack.BuildBurnInPassedCard(c)
	case "quarantine.sla.breached":
		fallbackText, blocks = slack.BuildSLABreachCard(c)
	default:
		return nil
	}

	targetChannel := settings.DefaultChannel
	if job.Args.EventType == "quarantine.sla.breached" {
		switch job.Args.SLATier {
		case SLATierTeam:
			if ch := strings.TrimSpace(settings.EscalationTeamChannel); ch != "" {
				targetChannel = ch
			}
		case SLATierEM:
			if ch := strings.TrimSpace(settings.EscalationEMChannel); ch != "" {
				targetChannel = ch
			} else if ch := strings.TrimSpace(settings.EscalationTeamChannel); ch != "" {
				targetChannel = ch
			}
		}
	}

	resp, sendErr := client.PostMessage(ctx, slack.PostMessageRequest{
		Channel: targetChannel,
		Text:    fallbackText,
		Blocks:  blocks,
	})

	// Step 3: Short WithTenantTx audit persistence (propagate DB errors BEFORE JobCancel — Invariant #24).
	if sendErr != nil {
		retryable := slack.IsRetryable(sendErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts
		if isFinal {
			if dbErr := w.recordNotificationFailure(tenantCtx, tc, job.Args, targetChannel, sendErr.Error()); dbErr != nil {
				return dbErr
			}
		}
		if !retryable {
			return river.JobCancel(sendErr)
		}
		return sendErr
	}

	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if job.Args.EventType == "quarantine.sla.breached" && job.Args.SLATier > 0 {
			if err := q.MarkSLADeliveryStatus(tenantCtx, sqlcdb.MarkSLADeliveryStatusParams{
				OrgID:             job.Args.OrgID,
				ID:                job.Args.QuarantineRecordID,
				SlaNotifiedTier:   job.Args.SLATier,
				SlaDeliveryStatus: "DELIVERED",
			}); err != nil {
				return err
			}
		}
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
		if args.EventType == "quarantine.sla.breached" && args.SLATier > 0 {
			if err := q.MarkSLADeliveryStatus(tenantCtx, sqlcdb.MarkSLADeliveryStatusParams{
				OrgID:             args.OrgID,
				ID:                args.QuarantineRecordID,
				SlaNotifiedTier:   args.SLATier,
				SlaDeliveryStatus: "FAILED",
			}); err != nil {
				return err
			}
		}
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

// JiraSyncWorker asynchronously creates/comments Jira issues with durable per-record lease +
// remote JQL reconciliation (preventing duplicate remote issues on ambiguous retries),
// originating site binding, automatic minimal-field 400 fallback, and River retries on 5xx/429
// outages (Invariants #12, #13, #23, #24).
type JiraSyncWorker struct {
	river.WorkerDefaults[JiraSyncArgs]
	pool           *pgxpool.Pool
	cipher         secrets.Cipher
	allowLoopback  bool
	commentWaitMax time.Duration
	commentSnooze  time.Duration
	logger         *slog.Logger
}

func (w *JiraSyncWorker) commentWaitLimit() time.Duration {
	if w.commentWaitMax > 0 {
		return w.commentWaitMax
	}
	return defaultJiraCommentWaitMax
}

func (w *JiraSyncWorker) commentSnoozeDuration() time.Duration {
	if w.commentSnooze > 0 {
		return w.commentSnooze
	}
	return defaultJiraCommentSnoozeStep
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
	now := time.Now().UTC()

	// Step 1: Short WithTenantTx read, site check & lease/idempotency reservation (FORCE RLS).
	var (
		cfgRow              sqlcdb.IntegrationConfig
		recCtx              sqlcdb.GetQuarantineNotificationContextRow
		existingTicket      *sqlcdb.ExternalTicket
		previouslyAttempted bool
		skip                bool
		snoozeFor           time.Duration
		commentWaitTimedOut bool
	)
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		cRow, cErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    job.Args.OrgID,
			Provider: IntegrationProviderJira,
		})
		if cErr != nil || !cRow.Enabled {
			if cErr != nil && !errors.Is(cErr, pgx.ErrNoRows) {
				return cErr
			}
			// Resolve any durable PENDING reservation when Jira was disabled or removed before
			// ticket creation so dependent comments never wait indefinitely.
			if job.Args.Action == JiraActionCreateTicket {
				if _, err := q.MarkExternalTicketSyncError(tenantCtx, sqlcdb.MarkExternalTicketSyncErrorParams{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: job.Args.QuarantineRecordID,
					Provider:           IntegrationProviderJira,
					SyncError:          "jira integration disabled or removed before ticket creation",
					Column5:            true,
				}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
			}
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
			// Ensure reservation exists, then lock FOR UPDATE to serialize concurrent creates.
			if _, err := q.UpsertPendingExternalTicket(tenantCtx, sqlcdb.UpsertPendingExternalTicketParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
				ExternalTenantID:   cfgRow.ExternalTenantID,
				SiteBaseUrl:        cfgRow.BaseUrl,
			}); err != nil {
				return err
			}
			tRow, tErr := q.GetExternalTicketByRecordForUpdate(tenantCtx, sqlcdb.GetExternalTicketByRecordForUpdateParams{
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
				return nil
			}
			// Guard against Jira site replacement while create was pending.
			if tRow.ExternalTenantID != "" && tRow.ExternalTenantID != cfgRow.ExternalTenantID {
				if _, err := q.MarkExternalTicketSyncError(tenantCtx, sqlcdb.MarkExternalTicketSyncErrorParams{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: job.Args.QuarantineRecordID,
					Provider:           IntegrationProviderJira,
					SyncError:          "jira site changed before ticket creation completed",
					Column5:            true,
				}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				skip = true
				return nil
			}
			// If another worker currently holds an active create lease, snooze without burning retries.
			if tRow.CreateLeaseUntil != nil && tRow.CreateLeaseUntil.After(now) {
				snoozeFor = 300 * time.Millisecond
				return nil
			}
			previouslyAttempted = tRow.CreateAttemptedAt != nil
			leaseUntil := now.Add(defaultJiraCreateLease)
			claimed, claimErr := q.ClaimExternalTicketCreateLease(tenantCtx, sqlcdb.ClaimExternalTicketCreateLeaseParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: job.Args.QuarantineRecordID,
				Provider:           IntegrationProviderJira,
				CreateLeaseUntil:   &leaseUntil,
				ExternalTenantID:   cfgRow.ExternalTenantID,
				SiteBaseUrl:        cfgRow.BaseUrl,
			})
			if claimErr != nil {
				if errors.Is(claimErr, pgx.ErrNoRows) {
					skip = true
					return nil
				}
				return claimErr
			}
			existingTicket = &claimed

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
				if tRow.SyncStatus == "PENDING" {
					// Defer dependency wait via River JobSnooze (does NOT burn retry budget).
					if time.Since(job.CreatedAt) < w.commentWaitLimit() {
						snoozeFor = w.commentSnoozeDuration()
						return nil
					}
					commentWaitTimedOut = true
					return nil
				}
				// Ticket creation permanently FAILED; no remote ticket exists to comment on.
				skip = true
				return nil
			}
			// Preserve originating Jira site identity: never comment on an issue key against a
			// different Jira site after site replacement!
			if tRow.ExternalTenantID != "" && tRow.ExternalTenantID != cfgRow.ExternalTenantID {
				payload, _ := json.Marshal(map[string]any{
					"quarantine_record_id":    job.Args.QuarantineRecordID,
					"external_key":            tRow.ExternalKey,
					"ticket_external_tenant":  tRow.ExternalTenantID,
					"current_external_tenant": cfgRow.ExternalTenantID,
					"reason":                  "jira_site_changed_since_ticket_creation",
				})
				if _, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
					OrgID:       job.Args.OrgID,
					EventType:   "jira.ticket.site_mismatch",
					AggregateID: job.Args.QuarantineRecordID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     payload,
				}); err != nil {
					return err
				}
				skip = true
				return nil
			}
		default:
			skip = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if snoozeFor > 0 {
		return river.JobSnooze(snoozeFor)
	}
	if commentWaitTimedOut {
		timeoutErr := errors.New("timed out waiting for pending Jira ticket creation before posting comment")
		if dbErr := w.recordCommentError(tenantCtx, tc, job.Args.QuarantineRecordID, "", timeoutErr); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(timeoutErr)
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
		correlationTag := "qp-record-" + recCtx.QuarantineRecordID.String()

		// Remote reconciliation before retrying an ambiguous create: if a prior attempt already
		// contacted Jira and crashed or lost the response, search by deterministic correlation tag
		// first so retries NEVER create a duplicate remote Jira issue.
		var (
			created   jira.CreateIssueResult
			createErr error
		)
		if previouslyAttempted {
			existingRemote, findErr := client.FindIssueByCorrelationTag(ctx, settings.ProjectKey, correlationTag)
			if findErr != nil {
				retryable := jira.IsRetryable(findErr)
				isFinal := !retryable || job.Attempt >= job.MaxAttempts
				if dbErr := w.recordSyncError(tenantCtx, tc, job.Args.QuarantineRecordID, findErr, isFinal); dbErr != nil {
					return dbErr
				}
				if !retryable {
					return river.JobCancel(findErr)
				}
				return findErr
			}
			if existingRemote != nil {
				created = *existingRemote
			}
		}

		if created.Key == "" {
			// Redact ALL outward test-derived metadata before sending to Jira (CWE-201).
			redactedRepo := redactSensitiveText(recCtx.GithubFullName)
			redactedSuite := redactSensitiveText(recCtx.Suite)
			redactedSpec := redactSensitiveText(recCtx.CanonicalName)
			redactedFile := redactSensitiveText(recCtx.FilePath)
			redactedVariant := redactSensitiveText(recCtx.VariantKey)
			redactedOwner := redactSensitiveText(recCtx.OwnerHandle)
			redactedReason := redactSensitiveText(recCtx.ReasonSummary)

			summary := fmt.Sprintf("[Quarantined] %s (%s)", redactedSpec, redactedRepo)
			desc := fmt.Sprintf(
				"Quarantine Record: %s\nCorrelation: %s\nRepository: %s\nSuite: %s\nSpec File: %s\nVariant: %s\nEnforcement Mode: %s\nOwner: %s\nReason: %s",
				recCtx.QuarantineRecordID,
				correlationTag,
				redactedRepo,
				redactedSuite,
				redactedFile,
				redactedVariant,
				recCtx.EnforcementMode,
				redactedOwner,
				redactedReason,
			)

			created, createErr = client.CreateIssue(ctx, jira.CreateIssueRequest{
				ProjectKey:    settings.ProjectKey,
				IssueType:     settings.IssueType,
				Summary:       summary,
				Description:   desc,
				FieldMappings: fieldMappings,
				TemplateVars: map[string]string{
					"quarantine_record_id": recCtx.QuarantineRecordID.String(),
					"repo_name":            redactedRepo,
					"suite":                redactedSuite,
					"spec_name":            redactedSpec,
					"file_path":            redactedFile,
					"variant":              redactedVariant,
					"enforcement_mode":     recCtx.EnforcementMode,
					"owner_handle":         redactedOwner,
					"reason_summary":       redactedReason,
				},
			})
		}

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
			// Verify the organization's active Jira site did not change while create was in flight.
			liveCfg, cfgErr := q.GetIntegrationConfig(tenantCtx, sqlcdb.GetIntegrationConfigParams{
				OrgID:    job.Args.OrgID,
				Provider: IntegrationProviderJira,
			})
			if cfgErr != nil || !liveCfg.Enabled || liveCfg.ExternalTenantID != cfgRow.ExternalTenantID {
				return nil
			}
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
				ExternalTenantID:   cfgRow.ExternalTenantID,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return nil
				}
				return err
			}
			payload, _ := json.Marshal(map[string]any{
				"quarantine_record_id": job.Args.QuarantineRecordID,
				"external_tenant_id":   cfgRow.ExternalTenantID,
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
				ExternalTenantID:   cfgRow.ExternalTenantID,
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
	rePrefixedSecret  = regexp.MustCompile(`\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{16,}|qtk_live_[A-Za-z0-9_-]{10,}|qtk_agt_[A-Za-z0-9_-]{10,}|whsec_[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b`)
	// Matches both unquoted (password=secret, authToken=abc, cookie: abc) and quoted JSON/YAML keys and values
	// ({"password":"secret"}, {"authToken":"..."}, {"token":"..."}, {'api_key': 'xyz'}).
	reQuotedKVSecret = regexp.MustCompile(`(?i)(["'])(password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|id[_-]?token|session[_-]?token|token|cookie|set-cookie)(["'])\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)`)
	reKVSecret       = regexp.MustCompile(`(?i)\b(password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|id[_-]?token|session[_-]?token|token|cookie|set-cookie)\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)`)
)

// redactSensitiveText strips common credentials/tokens (including quoted JSON key-value pairs)
// before sending tenant text to third-party Slack/Jira APIs or storing error summaries (CWE-201).
func redactSensitiveText(input string) string {
	if strings.TrimSpace(input) == "" {
		return ""
	}
	out := reAuthSchemeToken.ReplaceAllString(input, "$1 [REDACTED]")
	out = reJWTToken.ReplaceAllString(out, "[REDACTED_JWT]")
	out = rePrefixedSecret.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = reQuotedKVSecret.ReplaceAllString(out, `$1$2$3:"[REDACTED]"`)
	out = reKVSecret.ReplaceAllString(out, "$1=[REDACTED]")
	return out
}
