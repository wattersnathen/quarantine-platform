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
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/agentwebhook"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	JobKindAgentWebhookDeliver = "agent_webhook.deliver"

	AgentWebhookEventDriftDetected  = "quarantine.drift.detected"
	AgentWebhookEventSLABreached    = "quarantine.sla.breached"
	AgentWebhookEventManualDispatch = "agent.dispatch.manual"

	defaultAgentTokenTTLMinutes = 60
	minAgentTokenTTLMinutes     = 5
	maxAgentTokenTTLMinutes     = 240
	minWebhookSecretLen         = 16
	maxWebhookNameLen           = 120
	maxDispatchReasonLen        = 500
)

var (
	defaultAgentWebhookEvents = []string{
		AgentWebhookEventDriftDetected,
		AgentWebhookEventSLABreached,
		AgentWebhookEventManualDispatch,
	}

	// Default scopes minted for short-lived single-record agent tokens (NEVER includes quarantine:approve).
	defaultScopedAgentTokenScopes = []string{
		ScopeQuarantineRead,
		ScopeQuarantinePropose,
	}
)

// AgentWebhookDeliverArgs carries tenant-scoped identity for async signed outbound webhook delivery.
type AgentWebhookDeliverArgs struct {
	OrgID      uuid.UUID `json:"org_id" river:"unique"`
	DeliveryID uuid.UUID `json:"delivery_id" river:"unique"`
}

func (AgentWebhookDeliverArgs) Kind() string { return JobKindAgentWebhookDeliver }

func (AgentWebhookDeliverArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// AgentWebhookDTO is the sanitized API representation of an outbound agent webhook.
// Plaintext signing secrets are NEVER included here.
type AgentWebhookDTO struct {
	ID                      uuid.UUID  `json:"id"`
	OrgID                   uuid.UUID  `json:"org_id"`
	RepoID                  *uuid.UUID `json:"repo_id"`
	Name                    string     `json:"name"`
	EndpointURL             string     `json:"endpoint_url"`
	SubscribedEvents        []string   `json:"subscribed_events"`
	TokenTTLMinutes         int32      `json:"token_ttl_minutes"`
	Enabled                 bool       `json:"enabled"`
	SigningSecretConfigured bool       `json:"signing_secret_configured"`
	CreatedByActor          string     `json:"created_by_actor"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

// CreateAgentWebhookInput captures POST /api/v1/agent-webhooks.
type CreateAgentWebhookInput struct {
	Name             string
	RepoID           *uuid.UUID
	EndpointURL      string
	SigningSecret    string // optional; auto-generated if empty
	SubscribedEvents []string
	TokenTTLMinutes  *int32
	Enabled          *bool
}

// CreateAgentWebhookResponse returns the created webhook metadata and one-time plaintext signing_secret.
type CreateAgentWebhookResponse struct {
	Webhook       AgentWebhookDTO `json:"webhook"`
	SigningSecret string          `json:"signing_secret"`
}

// UpdateAgentWebhookInput captures PUT /api/v1/agent-webhooks/{id}.
type UpdateAgentWebhookInput struct {
	WebhookID           uuid.UUID
	Name                *string
	RepoID              *uuid.UUID
	ClearRepoID         bool
	EndpointURL         *string
	SigningSecret       *string
	RotateSigningSecret bool
	SubscribedEvents    []string
	SubscribedEventsSet bool
	TokenTTLMinutes     *int32
	Enabled             *bool
}

// UpdateAgentWebhookResponse returns the updated webhook metadata and optional rotated signing_secret.
type UpdateAgentWebhookResponse struct {
	Webhook       AgentWebhookDTO `json:"webhook"`
	SigningSecret string          `json:"signing_secret,omitempty"`
}

// AgentWebhookDeliveryDTO is the API representation of an agent_webhook_deliveries row.
type AgentWebhookDeliveryDTO struct {
	ID                 uuid.UUID  `json:"id"`
	OrgID              uuid.UUID  `json:"org_id"`
	WebhookID          *uuid.UUID `json:"webhook_id"`
	WebhookName        string     `json:"webhook_name"`
	EndpointURL        string     `json:"endpoint_url"`
	QuarantineRecordID uuid.UUID  `json:"quarantine_record_id"`
	RepoID             uuid.UUID  `json:"repo_id"`
	EventType          string     `json:"event_type"`
	IdempotencyKey     string     `json:"idempotency_key"`
	Status             string     `json:"status"`
	AttemptCount       int32      `json:"attempt_count"`
	HTTPStatus         *int32     `json:"http_status"`
	LastError          string     `json:"last_error"`
	TriggeredByActor   string     `json:"triggered_by_actor"`
	DeliveredAt        *time.Time `json:"delivered_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// DispatchAgentInput captures POST /api/v1/quarantines/{id}/dispatch-agent.
type DispatchAgentInput struct {
	QuarantineRecordID uuid.UUID
	WebhookID          *uuid.UUID
	DriftIncidentID    *uuid.UUID
	Reason             string
}

// DispatchAgentResponse is returned by POST /api/v1/quarantines/{id}/dispatch-agent.
type DispatchAgentResponse struct {
	Deliveries []AgentWebhookDeliveryDTO `json:"deliveries"`
}

type agentWebhookTriggerPayload struct {
	DriftIncidentID *uuid.UUID `json:"drift_incident_id,omitempty"`
	DriftVerdict    string     `json:"drift_verdict,omitempty"`
	DriftSummary    string     `json:"drift_summary,omitempty"`
	SLATier         int16      `json:"sla_tier,omitempty"`
	SLATargetRole   string     `json:"sla_target_role,omitempty"`
	Reason          string     `json:"reason,omitempty"`
}

func agentWebhookSecretAAD(orgID, webhookID uuid.UUID) []byte {
	return secrets.CredentialAAD(orgID.String(), "agent_webhook:"+webhookID.String())
}

func normalizeAgentWebhookEvents(events []string) ([]string, error) {
	if len(events) == 0 {
		out := make([]string, len(defaultAgentWebhookEvents))
		copy(out, defaultAgentWebhookEvents)
		return out, nil
	}
	seen := make(map[string]bool, len(events))
	out := make([]string, 0, len(events))
	for _, ev := range events {
		trimmed := strings.TrimSpace(ev)
		switch trimmed {
		case AgentWebhookEventDriftDetected, AgentWebhookEventSLABreached, AgentWebhookEventManualDispatch:
			if !seen[trimmed] {
				seen[trimmed] = true
				out = append(out, trimmed)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported agent webhook event %q", ErrValidation, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one subscribed event is required", ErrValidation)
	}
	return out, nil
}

func validateAgentWebhookTTL(ttl *int32, fallback int32) (int32, error) {
	if ttl == nil {
		return fallback, nil
	}
	if *ttl < minAgentTokenTTLMinutes || *ttl > maxAgentTokenTTLMinutes {
		return 0, fmt.Errorf("%w: token_ttl_minutes must be between %d and %d", ErrValidation, minAgentTokenTTLMinutes, maxAgentTokenTTLMinutes)
	}
	return *ttl, nil
}

func toAgentWebhookDTO(row sqlcdb.AgentWebhook) AgentWebhookDTO {
	return AgentWebhookDTO{
		ID:                      row.ID,
		OrgID:                   row.OrgID,
		RepoID:                  row.RepoID,
		Name:                    row.Name,
		EndpointURL:             row.EndpointUrl,
		SubscribedEvents:        nonNilStringSlice(row.SubscribedEvents),
		TokenTTLMinutes:         row.TokenTtlMinutes,
		Enabled:                 row.Enabled,
		SigningSecretConfigured: len(row.EncryptedSigningSecret) > 0,
		CreatedByActor:          row.CreatedByActor,
		CreatedAt:               row.CreatedAt,
		UpdatedAt:               row.UpdatedAt,
	}
}

func toAgentWebhookDeliveryDTO(row sqlcdb.AgentWebhookDelivery) AgentWebhookDeliveryDTO {
	var httpStatus *int32
	if row.HttpStatus.Valid {
		v := row.HttpStatus.Int32
		httpStatus = &v
	}
	return AgentWebhookDeliveryDTO{
		ID:                 row.ID,
		OrgID:              row.OrgID,
		WebhookID:          row.WebhookID,
		WebhookName:        row.WebhookName,
		EndpointURL:        row.EndpointUrl,
		QuarantineRecordID: row.QuarantineRecordID,
		RepoID:             row.RepoID,
		EventType:          row.EventType,
		IdempotencyKey:     row.IdempotencyKey,
		Status:             row.Status,
		AttemptCount:       row.AttemptCount,
		HTTPStatus:         httpStatus,
		LastError:          row.LastError,
		TriggeredByActor:   row.TriggeredByActor,
		DeliveredAt:        row.DeliveredAt,
		CreatedAt:          row.CreatedAt,
		UpdatedAt:          row.UpdatedAt,
	}
}

// ListAgentWebhooks lists configured outbound agent webhooks in the authenticated organization.
func (s *Service) ListAgentWebhooks(ctx context.Context, repoID *uuid.UUID) ([]AgentWebhookDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return nil, ErrRecordScopeMismatch
	}
	repoFilter := repoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return nil, ErrRepoScopeMismatch
		}
		repoFilter = tc.RepoID
	}

	var items []AgentWebhookDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rows, err := q.ListAgentWebhooks(ctx, sqlcdb.ListAgentWebhooksParams{
			OrgID:  tc.OrgID,
			RepoID: repoFilter,
		})
		if err != nil {
			return err
		}
		items = make([]AgentWebhookDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toAgentWebhookDTO(r))
		}
		return nil
	})
	return items, err
}

// GetAgentWebhook returns sanitized metadata for one outbound agent webhook.
func (s *Service) GetAgentWebhook(ctx context.Context, webhookID uuid.UUID) (AgentWebhookDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return AgentWebhookDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return AgentWebhookDTO{}, ErrRecordScopeMismatch
	}

	var dto AgentWebhookDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetAgentWebhookByID(ctx, sqlcdb.GetAgentWebhookByIDParams{
			OrgID: tc.OrgID,
			ID:    webhookID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if tc.RepoID != nil && (row.RepoID == nil || *row.RepoID != *tc.RepoID) {
			return ErrRepoScopeMismatch
		}
		dto = toAgentWebhookDTO(row)
		return nil
	})
	return dto, err
}

// CreateAgentWebhook registers an outbound signed agent webhook subscription (org-wide human approver only).
func (s *Service) CreateAgentWebhook(ctx context.Context, in CreateAgentWebhookInput) (CreateAgentWebhookResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return CreateAgentWebhookResponse{}, tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "create agent webhook"); err != nil {
		return CreateAgentWebhookResponse{}, err
	}
	if tc.RepoID != nil || tc.IsRecordScoped() {
		return CreateAgentWebhookResponse{}, fmt.Errorf("%w: org-wide human credentials are required to manage agent webhooks", ErrRepoScopeMismatch)
	}

	cipher := s.getIntegrationCipher()
	if !cipher.Configured() {
		return CreateAgentWebhookResponse{}, ErrEncryptionNotConfigured
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > maxWebhookNameLen {
		return CreateAgentWebhookResponse{}, fmt.Errorf("%w: name is required and must be <= %d characters", ErrValidation, maxWebhookNameLen)
	}
	endpointURL := strings.TrimSpace(in.EndpointURL)
	if err := agentwebhook.ValidateEndpointURL(endpointURL, s.allowLoopbackIntegrations()); err != nil {
		return CreateAgentWebhookResponse{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
	}
	events, err := normalizeAgentWebhookEvents(in.SubscribedEvents)
	if err != nil {
		return CreateAgentWebhookResponse{}, err
	}
	ttl, err := validateAgentWebhookTTL(in.TokenTTLMinutes, defaultAgentTokenTTLMinutes)
	if err != nil {
		return CreateAgentWebhookResponse{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	plaintextSecret := strings.TrimSpace(in.SigningSecret)
	if plaintextSecret == "" {
		var genErr error
		plaintextSecret, genErr = agentwebhook.GenerateSigningSecret()
		if genErr != nil {
			return CreateAgentWebhookResponse{}, genErr
		}
	} else if len(plaintextSecret) < minWebhookSecretLen {
		return CreateAgentWebhookResponse{}, fmt.Errorf("%w: signing_secret must be at least %d characters", ErrValidation, minWebhookSecretLen)
	}

	webhookID := uuid.New()
	aad := agentWebhookSecretAAD(tc.OrgID, webhookID)
	encryptedSecret, keyVer, err := cipher.Encrypt(aad, []byte(plaintextSecret))
	if err != nil {
		return CreateAgentWebhookResponse{}, fmt.Errorf("encrypt webhook signing secret: %w", err)
	}

	var resp CreateAgentWebhookResponse
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if in.RepoID != nil {
			if _, rErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.RepoID,
			}); rErr != nil {
				if errors.Is(rErr, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return rErr
			}
		}

		created, err := q.CreateAgentWebhook(ctx, sqlcdb.CreateAgentWebhookParams{
			ID:                     webhookID,
			OrgID:                  tc.OrgID,
			RepoID:                 in.RepoID,
			Name:                   name,
			EndpointUrl:            endpointURL,
			EncryptedSigningSecret: encryptedSecret,
			KeyVersion:             keyVer,
			SubscribedEvents:       events,
			TokenTtlMinutes:        ttl,
			Enabled:                enabled,
			CreatedByActor:         tc.ActorID,
		})
		if err != nil {
			return err
		}

		evPayload, _ := json.Marshal(map[string]any{
			"webhook_id":        created.ID,
			"repo_id":           created.RepoID,
			"name":              created.Name,
			"subscribed_events": created.SubscribedEvents,
			"token_ttl_minutes": created.TokenTtlMinutes,
			"enabled":           created.Enabled,
		})
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "agent.webhook.created",
			AggregateID: created.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		resp = CreateAgentWebhookResponse{
			Webhook:       toAgentWebhookDTO(created),
			SigningSecret: plaintextSecret,
		}
		return nil
	})
	return resp, err
}

// UpdateAgentWebhook updates an outbound agent webhook (org-wide human approver only).
// Changing endpoint_url requires explicitly supplying a replacement signing_secret or rotate_signing_secret=true
// so a retained signing secret is never silently redirected to a different endpoint (CWE-862).
func (s *Service) UpdateAgentWebhook(ctx context.Context, in UpdateAgentWebhookInput) (UpdateAgentWebhookResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return UpdateAgentWebhookResponse{}, tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "update agent webhook"); err != nil {
		return UpdateAgentWebhookResponse{}, err
	}
	if tc.RepoID != nil || tc.IsRecordScoped() {
		return UpdateAgentWebhookResponse{}, fmt.Errorf("%w: org-wide human credentials are required to manage agent webhooks", ErrRepoScopeMismatch)
	}

	cipher := s.getIntegrationCipher()
	if !cipher.Configured() {
		return UpdateAgentWebhookResponse{}, ErrEncryptionNotConfigured
	}

	var resp UpdateAgentWebhookResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		cur, err := q.GetAgentWebhookByIDForUpdate(ctx, sqlcdb.GetAgentWebhookByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.WebhookID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		nextName := cur.Name
		if in.Name != nil {
			trimmed := strings.TrimSpace(*in.Name)
			if trimmed == "" || len([]rune(trimmed)) > maxWebhookNameLen {
				return fmt.Errorf("%w: name must be non-empty and <= %d characters", ErrValidation, maxWebhookNameLen)
			}
			nextName = trimmed
		}

		nextRepoID := cur.RepoID
		if in.ClearRepoID {
			nextRepoID = nil
		} else if in.RepoID != nil {
			if _, rErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.RepoID,
			}); rErr != nil {
				if errors.Is(rErr, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return rErr
			}
			nextRepoID = in.RepoID
		}

		nextEndpoint := cur.EndpointUrl
		endpointChanged := false
		if in.EndpointURL != nil {
			trimmed := strings.TrimSpace(*in.EndpointURL)
			if err := agentwebhook.ValidateEndpointURL(trimmed, s.allowLoopbackIntegrations()); err != nil {
				return fmt.Errorf("%w: %s", ErrValidation, err.Error())
			}
			endpointChanged = trimmed != cur.EndpointUrl
			nextEndpoint = trimmed
		}

		nextEvents := cur.SubscribedEvents
		if in.SubscribedEventsSet || len(in.SubscribedEvents) > 0 {
			if len(in.SubscribedEvents) == 0 {
				return fmt.Errorf("%w: subscribed_events must contain at least one event", ErrValidation)
			}
			normEvents, err := normalizeAgentWebhookEvents(in.SubscribedEvents)
			if err != nil {
				return err
			}
			nextEvents = normEvents
		}

		nextTTL, err := validateAgentWebhookTTL(in.TokenTTLMinutes, cur.TokenTtlMinutes)
		if err != nil {
			return err
		}

		nextEnabled := cur.Enabled
		if in.Enabled != nil {
			nextEnabled = *in.Enabled
		}

		nextEncSecret := cur.EncryptedSigningSecret
		nextKeyVer := cur.KeyVersion
		returnedSecret := ""
		explicitSecret := ""
		if in.SigningSecret != nil {
			explicitSecret = strings.TrimSpace(*in.SigningSecret)
		}

		if endpointChanged && explicitSecret == "" && !in.RotateSigningSecret {
			return fmt.Errorf("%w: changing endpoint_url requires supplying a new signing_secret or rotate_signing_secret=true", ErrValidation)
		}
		if explicitSecret != "" {
			if len(explicitSecret) < minWebhookSecretLen {
				return fmt.Errorf("%w: signing_secret must be at least %d characters", ErrValidation, minWebhookSecretLen)
			}
			enc, kv, encErr := cipher.Encrypt(agentWebhookSecretAAD(tc.OrgID, cur.ID), []byte(explicitSecret))
			if encErr != nil {
				return fmt.Errorf("encrypt webhook signing secret: %w", encErr)
			}
			nextEncSecret = enc
			nextKeyVer = kv
			returnedSecret = explicitSecret
		} else if in.RotateSigningSecret {
			gen, genErr := agentwebhook.GenerateSigningSecret()
			if genErr != nil {
				return genErr
			}
			enc, kv, encErr := cipher.Encrypt(agentWebhookSecretAAD(tc.OrgID, cur.ID), []byte(gen))
			if encErr != nil {
				return fmt.Errorf("encrypt rotated webhook signing secret: %w", encErr)
			}
			nextEncSecret = enc
			nextKeyVer = kv
			returnedSecret = gen
		}

		updated, err := q.UpdateAgentWebhook(ctx, sqlcdb.UpdateAgentWebhookParams{
			OrgID:                  tc.OrgID,
			ID:                     cur.ID,
			RepoID:                 nextRepoID,
			Name:                   nextName,
			EndpointUrl:            nextEndpoint,
			EncryptedSigningSecret: nextEncSecret,
			KeyVersion:             nextKeyVer,
			SubscribedEvents:       nextEvents,
			TokenTtlMinutes:        nextTTL,
			Enabled:                nextEnabled,
		})
		if err != nil {
			return err
		}

		evPayload, _ := json.Marshal(map[string]any{
			"webhook_id":        updated.ID,
			"repo_id":           updated.RepoID,
			"name":              updated.Name,
			"subscribed_events": updated.SubscribedEvents,
			"token_ttl_minutes": updated.TokenTtlMinutes,
			"enabled":           updated.Enabled,
			"secret_rotated":    returnedSecret != "",
		})
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "agent.webhook.updated",
			AggregateID: updated.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		resp = UpdateAgentWebhookResponse{
			Webhook:       toAgentWebhookDTO(updated),
			SigningSecret: returnedSecret,
		}
		return nil
	})
	return resp, err
}

// DeleteAgentWebhook removes an outbound agent webhook while preserving historical delivery audit rows.
func (s *Service) DeleteAgentWebhook(ctx context.Context, webhookID uuid.UUID) error {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "delete agent webhook"); err != nil {
		return err
	}
	if tc.RepoID != nil || tc.IsRecordScoped() {
		return fmt.Errorf("%w: org-wide human credentials are required to manage agent webhooks", ErrRepoScopeMismatch)
	}

	return tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		n, err := q.DeleteAgentWebhook(ctx, sqlcdb.DeleteAgentWebhookParams{
			OrgID: tc.OrgID,
			ID:    webhookID,
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		evPayload, _ := json.Marshal(map[string]any{
			"webhook_id": webhookID,
		})
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "agent.webhook.deleted",
			AggregateID: webhookID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}
		return nil
	})
}

// DispatchAgentForQuarantine manually triggers outbound signed coding-agent webhook deliveries
// for a quarantine record (human user principals ONLY — agents cannot recursively dispatch agents).
func (s *Service) DispatchAgentForQuarantine(ctx context.Context, in DispatchAgentInput) (DispatchAgentResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DispatchAgentResponse{}, tenant.ErrMissingTenantContext
	}
	// Prevent agent-spawns-agent recursion and unauthorized token minting: only human users may dispatch agents.
	if tc.IsAgent() {
		return DispatchAgentResponse{}, fmt.Errorf("%w: agent principals cannot manually dispatch agent webhooks", ErrAgentApprovalForbidden)
	}
	if tc.ActorType != tenant.ActorTypeUser {
		return DispatchAgentResponse{}, fmt.Errorf("%w: manual agent dispatch requires a human user principal", ErrHumanApprovalRequired)
	}
	if !tc.AllowsQuarantineRecord(in.QuarantineRecordID) {
		return DispatchAgentResponse{}, ErrRecordScopeMismatch
	}
	if !s.getIntegrationCipher().Configured() {
		return DispatchAgentResponse{}, ErrEncryptionNotConfigured
	}
	jobs := s.jobInserter()
	if jobs == nil {
		return DispatchAgentResponse{}, ErrJobQueueUnavailable
	}

	reason := truncateError(strings.TrimSpace(in.Reason), maxDispatchReasonLen)

	var resp DispatchAgentResponse
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		meta, err := q.GetQuarantineNotificationContext(ctx, sqlcdb.GetQuarantineNotificationContextParams{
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
		if meta.ResolvedAt != nil {
			return ErrRecordAlreadyResolved
		}

		// Validate optional drift_incident_id belongs to this quarantine record.
		var driftVerdict, driftSummary string
		if in.DriftIncidentID != nil {
			inc, iErr := q.GetDriftIncidentByID(ctx, sqlcdb.GetDriftIncidentByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.DriftIncidentID,
			})
			if iErr != nil {
				if errors.Is(iErr, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return iErr
			}
			if inc.QuarantineRecordID != in.QuarantineRecordID {
				return ErrNotFound
			}
			driftVerdict = inc.LlmVerdict
			driftSummary = inc.Explanation
		}

		var targets []sqlcdb.AgentWebhook
		if in.WebhookID != nil {
			wh, wErr := q.GetAgentWebhookByID(ctx, sqlcdb.GetAgentWebhookByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.WebhookID,
			})
			if wErr != nil {
				if errors.Is(wErr, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return wErr
			}
			if !wh.Enabled {
				return fmt.Errorf("%w: target agent webhook is disabled", ErrValidation)
			}
			if wh.RepoID != nil && *wh.RepoID != meta.RepoID {
				return fmt.Errorf("%w: target agent webhook is scoped to a different repository", ErrValidation)
			}
			targets = []sqlcdb.AgentWebhook{wh}
		} else {
			list, lErr := q.ListEnabledAgentWebhooksForEvent(ctx, sqlcdb.ListEnabledAgentWebhooksForEventParams{
				OrgID:   tc.OrgID,
				RepoID:  &meta.RepoID,
				Column3: AgentWebhookEventManualDispatch,
			})
			if lErr != nil {
				return lErr
			}
			if len(list) == 0 {
				return fmt.Errorf("%w: no enabled agent webhooks subscribed to %s for this repository", ErrValidation, AgentWebhookEventManualDispatch)
			}
			targets = list
		}

		trigJSON, err := json.Marshal(agentWebhookTriggerPayload{
			DriftIncidentID: in.DriftIncidentID,
			DriftVerdict:    driftVerdict,
			DriftSummary:    driftSummary,
			Reason:          reason,
		})
		if err != nil {
			return err
		}

		dispatchNonce := uuid.NewString()
		deliveries := make([]AgentWebhookDeliveryDTO, 0, len(targets))
		for _, wh := range targets {
			whID := wh.ID
			idemKey := fmt.Sprintf("manual:%s:%s", in.QuarantineRecordID.String(), dispatchNonce)
			delRow, dErr := q.CreateAgentWebhookDelivery(ctx, sqlcdb.CreateAgentWebhookDeliveryParams{
				OrgID:              tc.OrgID,
				WebhookID:          &whID,
				WebhookName:        wh.Name,
				EndpointUrl:        wh.EndpointUrl,
				QuarantineRecordID: in.QuarantineRecordID,
				RepoID:             meta.RepoID,
				EventType:          AgentWebhookEventManualDispatch,
				IdempotencyKey:     idemKey,
				TriggerPayload:     trigJSON,
				TriggeredByActor:   tc.ActorID,
			})
			if dErr != nil {
				return dErr
			}
			if _, err := jobs.InsertTx(ctx, tx, AgentWebhookDeliverArgs{
				OrgID:      tc.OrgID,
				DeliveryID: delRow.ID,
			}, nil); err != nil {
				return fmt.Errorf("enqueue agent_webhook.deliver job: %w", err)
			}
			deliveries = append(deliveries, toAgentWebhookDeliveryDTO(delRow))
		}

		evPayload, _ := json.Marshal(map[string]any{
			"quarantine_record_id": in.QuarantineRecordID,
			"delivery_count":       len(deliveries),
			"drift_incident_id":    in.DriftIncidentID,
			"reason":               reason,
		})
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "agent.dispatch.requested",
			AggregateID: in.QuarantineRecordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		resp = DispatchAgentResponse{Deliveries: deliveries}
		return nil
	})
	return resp, err
}

// ListAgentWebhookDeliveriesByQuarantine lists outbound agent dispatch deliveries for one record.
func (s *Service) ListAgentWebhookDeliveriesByQuarantine(ctx context.Context, recordID uuid.UUID) ([]AgentWebhookDeliveryDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return nil, ErrRecordScopeMismatch
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return nil, ErrRecordScopeMismatch
	}

	var items []AgentWebhookDeliveryDTO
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

		rows, err := q.ListAgentWebhookDeliveriesByRecord(ctx, sqlcdb.ListAgentWebhookDeliveriesByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recordID,
		})
		if err != nil {
			return err
		}
		items = make([]AgentWebhookDeliveryDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toAgentWebhookDeliveryDTO(r))
		}
		return nil
	})
	return items, err
}

// enqueueAgentWebhooksTx transactionally creates idempotent PENDING delivery rows and enqueues
// AgentWebhookDeliverArgs inside the caller's open WithTenantTx for drift and SLA events (Invariant #9).
func enqueueAgentWebhooksTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tx pgx.Tx,
	jobs JobInserter,
	orgID uuid.UUID,
	in integrationNotificationInput,
	idem string,
) error {
	if jobs == nil || tx == nil || orgID == uuid.Nil || in.RecordID == uuid.Nil {
		return nil
	}
	if in.EventType != AgentWebhookEventDriftDetected && in.EventType != AgentWebhookEventSLABreached {
		return nil
	}
	// Defense-in-depth (Domain 1A): agent-initiated actions must never trigger outbound agent webhooks
	// or mint new short-lived agent bearer tokens.
	if tc, ok := tenant.FromContext(ctx); ok && tc.IsAgent() {
		return nil
	}

	meta, err := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
		OrgID: orgID,
		ID:    in.RecordID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}

	repoID := meta.RepoID
	webhooks, err := q.ListEnabledAgentWebhooksForEvent(ctx, sqlcdb.ListEnabledAgentWebhooksForEventParams{
		OrgID:   orgID,
		RepoID:  &repoID,
		Column3: in.EventType,
	})
	if err != nil {
		return err
	}
	if len(webhooks) == 0 {
		return nil
	}

	trigJSON, err := json.Marshal(agentWebhookTriggerPayload{
		DriftIncidentID: in.DriftIncidentID,
		DriftVerdict:    in.DriftVerdict,
		DriftSummary:    in.DriftSummary,
		SLATier:         in.SLATier,
		SLATargetRole:   in.SLATargetRole,
	})
	if err != nil {
		return err
	}

	actor := "system:event_bus"
	if tc, ok := tenant.FromContext(ctx); ok && strings.TrimSpace(tc.ActorID) != "" {
		actor = tc.ActorID
	}

	for _, wh := range webhooks {
		whID := wh.ID
		delRow, dErr := q.CreateAgentWebhookDelivery(ctx, sqlcdb.CreateAgentWebhookDeliveryParams{
			OrgID:              orgID,
			WebhookID:          &whID,
			WebhookName:        wh.Name,
			EndpointUrl:        wh.EndpointUrl,
			QuarantineRecordID: in.RecordID,
			RepoID:             repoID,
			EventType:          in.EventType,
			IdempotencyKey:     idem,
			TriggerPayload:     trigJSON,
			TriggeredByActor:   actor,
		})
		if dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				// Already enqueued for this (org_id, webhook_id, idempotency_key).
				continue
			}
			return dErr
		}
		if _, err := jobs.InsertTx(ctx, tx, AgentWebhookDeliverArgs{
			OrgID:      orgID,
			DeliveryID: delRow.ID,
		}, nil); err != nil {
			return fmt.Errorf("enqueue agent_webhook.deliver job: %w", err)
		}
	}
	return nil
}

// AgentWebhookDeliverWorker mints a short-lived single-record-scoped agent bearer token,
// signs the redacted webhook payload with HMAC-SHA256, and delivers it strictly outside any
// open database transaction with SSRF & redirect protection (Invariants #12, #15, #23, #24).
type AgentWebhookDeliverWorker struct {
	river.WorkerDefaults[AgentWebhookDeliverArgs]
	pool          *pgxpool.Pool
	cipher        secrets.Cipher
	allowLoopback bool
	logger        *slog.Logger
}

func (w *AgentWebhookDeliverWorker) Work(ctx context.Context, job *river.Job[AgentWebhookDeliverArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.DeliveryID == uuid.Nil {
		return river.JobCancel(errors.New("agent_webhook.deliver requires non-nil org_id and delivery_id"))
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindAgentWebhookDeliver,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	if w.cipher == nil || !w.cipher.Configured() {
		if dbErr := w.recordDeliveryError(tenantCtx, tc, job.Args.DeliveryID, uuid.Nil, 0, ErrEncryptionNotConfigured.Error(), true, nil); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(ErrEncryptionNotConfigured)
	}

	// Step 1: Short WithTenantTx read & short-lived single-record token minting (FORCE RLS).
	var (
		delivery        sqlcdb.AgentWebhookDelivery
		webhook         sqlcdb.AgentWebhook
		cardCtx         sqlcdb.GetQuarantineNotificationContextRow
		tokenID         uuid.UUID
		tokenPlaintext  string
		tokenExpiresAt  time.Time
		skip            bool
		terminalReason  string
		signingSecret   string
		redactedContext agentWebhookTriggerPayload
	)

	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		dRow, dErr := q.GetAgentWebhookDeliveryByID(tenantCtx, sqlcdb.GetAgentWebhookDeliveryByIDParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.DeliveryID,
		})
		if dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				skip = true
				return nil
			}
			return dErr
		}
		delivery = dRow
		// State-guarded idempotency: never re-deliver already DELIVERED or FAILED rows.
		if dRow.Status != "PENDING" {
			skip = true
			return nil
		}
		if dRow.WebhookID == nil {
			terminalReason = "agent webhook was deleted before delivery"
			return nil
		}

		wRow, wErr := q.GetAgentWebhookByID(tenantCtx, sqlcdb.GetAgentWebhookByIDParams{
			OrgID: job.Args.OrgID,
			ID:    *dRow.WebhookID,
		})
		if wErr != nil {
			if errors.Is(wErr, pgx.ErrNoRows) {
				terminalReason = "agent webhook was deleted before delivery"
				return nil
			}
			return wErr
		}
		if !wRow.Enabled {
			terminalReason = "agent webhook is disabled"
			return nil
		}
		// Re-verify CWE-862 repo scope at dispatch time in case webhook repo_id was narrowed while queued.
		if wRow.RepoID != nil && *wRow.RepoID != dRow.RepoID {
			terminalReason = "agent webhook repository scope no longer matches quarantine record"
			return nil
		}
		webhook = wRow

		// Lock quarantine_records FOR UPDATE to serialize against concurrent terminal transitions
		// (HEALTHY/RETIRED -> RevokeAgentScopedTokensByRecord) so we never mint a live token for a closed record.
		recLocked, lockErr := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    dRow.QuarantineRecordID,
		})
		if lockErr != nil {
			if errors.Is(lockErr, pgx.ErrNoRows) {
				terminalReason = "quarantine record not found"
				return nil
			}
			return lockErr
		}
		if recLocked.ResolvedAt != nil {
			terminalReason = "quarantine record was resolved before agent delivery"
			return nil
		}

		nRow, nErr := q.GetQuarantineNotificationContext(tenantCtx, sqlcdb.GetQuarantineNotificationContextParams{
			OrgID: job.Args.OrgID,
			ID:    dRow.QuarantineRecordID,
		})
		if nErr != nil {
			if errors.Is(nErr, pgx.ErrNoRows) {
				terminalReason = "quarantine record not found"
				return nil
			}
			return nErr
		}
		if nRow.RepoID != dRow.RepoID {
			terminalReason = "quarantine record repository mismatch"
			return nil
		}
		cardCtx = nRow

		// Decrypt webhook signing secret using tenant+webhook AAD before minting token.
		rawSecret, decErr := w.cipher.Decrypt(agentWebhookSecretAAD(job.Args.OrgID, wRow.ID), wRow.EncryptedSigningSecret, wRow.KeyVersion)
		if decErr != nil {
			terminalReason = "decrypt agent webhook signing secret failed"
			return nil
		}
		signingSecret = strings.TrimSpace(string(rawSecret))
		if signingSecret == "" {
			terminalReason = "decrypted agent webhook signing secret is empty"
			return nil
		}

		// Note: Do NOT blindly revoke earlier attempts' tokens before retrying, because a prior
		// attempt may have timed out or crashed after the remote receiver already accepted the
		// dispatch and deduplicated on delivery_id. Definitively rejected attempts (non-2xx HTTP
		// or pre-egress redirect/SSRF block) already revoke their own token immediately in Step 3,
		// and exhausted FAILED deliveries revoke all delivery tokens atomically on terminal failure
		// (both in recordDeliveryError and in repairOrphanedPendingAgentDeliveriesTx).
		delID := dRow.ID

		// Mint short-lived single-record-scoped agent bearer token (actor_type='agent', NO quarantine:approve).
		plaintext, prefix, hash, tokErr := tenant.GenerateAgentScopedToken()
		if tokErr != nil {
			return tokErr
		}
		ttlMin := int(wRow.TokenTtlMinutes)
		if ttlMin < minAgentTokenTTLMinutes || ttlMin > maxAgentTokenTTLMinutes {
			ttlMin = defaultAgentTokenTTLMinutes
		}
		expiresAt := time.Now().UTC().Add(time.Duration(ttlMin) * time.Minute)
		tokRow, createErr := q.CreateAgentScopedToken(tenantCtx, sqlcdb.CreateAgentScopedTokenParams{
			OrgID:              job.Args.OrgID,
			RepoID:             nRow.RepoID,
			QuarantineRecordID: nRow.QuarantineRecordID,
			DeliveryID:         &delID,
			TokenPrefix:        prefix,
			TokenHash:          hash,
			Scopes:             defaultScopedAgentTokenScopes,
			IssuedForEvent:     dRow.EventType,
			IssuedByActor:      dRow.TriggeredByActor,
			ExpiresAt:          expiresAt,
		})
		if createErr != nil {
			return createErr
		}
		tokenID = tokRow.ID
		tokenPlaintext = plaintext
		tokenExpiresAt = tokRow.ExpiresAt
		return nil
	})
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	if terminalReason != "" {
		if dbErr := w.recordDeliveryError(tenantCtx, tc, delivery.ID, delivery.QuarantineRecordID, 0, terminalReason, true, nil); dbErr != nil {
			return dbErr
		}
		return river.JobCancel(errors.New(terminalReason))
	}

	// Step 2: Build redacted payload & deliver signed webhook strictly outside DB tx (Invariant #12 & #23).
	if len(delivery.TriggerPayload) > 0 {
		_ = json.Unmarshal(delivery.TriggerPayload, &redactedContext)
	}
	payload := agentwebhook.Payload{
		DeliveryID:         delivery.ID,
		EventType:          delivery.EventType,
		OccurredAt:         time.Now().UTC(),
		OrgID:              job.Args.OrgID,
		RepoID:             cardCtx.RepoID,
		RepoGithubFullName: redactSensitiveText(cardCtx.GithubFullName),
		QuarantineRecordID: cardCtx.QuarantineRecordID,
		TestSpecID:         cardCtx.TestSpecID,
		Spec: agentwebhook.SpecPayload{
			Suite:           redactSensitiveText(cardCtx.Suite),
			FilePath:        redactSensitiveText(cardCtx.FilePath),
			CanonicalName:   redactSensitiveText(cardCtx.CanonicalName),
			VariantKey:      redactSensitiveText(cardCtx.VariantKey),
			Status:          cardCtx.Status,
			EnforcementMode: cardCtx.EnforcementMode,
			OwnerHandle:     redactSensitiveText(cardCtx.OwnerHandle),
			OwnerTeam:       redactSensitiveText(cardCtx.OwnerTeam),
			ReasonSummary:   redactSensitiveText(cardCtx.ReasonSummary),
		},
		Context: agentwebhook.ContextPayload{
			DriftIncidentID: redactedContext.DriftIncidentID,
			DriftVerdict:    redactedContext.DriftVerdict,
			DriftSummary:    redactSensitiveText(redactedContext.DriftSummary),
			SLATier:         redactedContext.SLATier,
			SLATargetRole:   redactedContext.SLATargetRole,
			Reason:          redactSensitiveText(redactedContext.Reason),
		},
		MCP: agentwebhook.MCPPayload{
			ResourceURI:   fmt.Sprintf("quarantine://records/%s/bundle", cardCtx.QuarantineRecordID.String()),
			RepoActiveURI: fmt.Sprintf("quarantine://repos/%s/active", cardCtx.RepoID.String()),
			EndpointPath:  "/mcp",
		},
		AgentAuth: agentwebhook.AgentAuthPayload{
			TokenType:                "Bearer",
			AccessToken:              tokenPlaintext,
			TokenID:                  tokenID,
			ExpiresAt:                tokenExpiresAt,
			Scopes:                   append([]string(nil), defaultScopedAgentTokenScopes...),
			ScopedQuarantineRecordID: cardCtx.QuarantineRecordID,
		},
	}

	client := agentwebhook.NewClient(agentwebhook.ClientConfig{
		AllowInsecureLoopback: w.allowLoopback,
	})
	sendResp, sendErr := client.Send(ctx, agentwebhook.SendRequest{
		EndpointURL:   webhook.EndpointUrl,
		SigningSecret: signingSecret,
		Payload:       payload,
		Now:           time.Now().UTC(),
	})

	// Step 3: Short WithTenantTx persistence (propagate DB errors BEFORE JobCancel — Invariant #24).
	if sendErr != nil {
		retryable := agentwebhook.IsRetryable(sendErr)
		isFinal := !retryable || job.Attempt >= job.MaxAttempts
		statusCode := 0
		var de *agentwebhook.DeliveryError
		if errors.As(sendErr, &de) {
			statusCode = de.StatusCode
		}
		// Revoke this attempt's minted token when the remote definitively rejected the request
		// (non-2xx HTTP status), when outbound delivery was blocked pre-egress (redirect/SSRF),
		// or on terminal exhaustion (isFinal, revoking all tokens for the FAILED delivery).
		// On ambiguous mid-flight transport errors that will be retried, avoid revoking a
		// credential the receiver may have already accepted.
		var revokeTokenID *uuid.UUID
		if statusCode > 0 || !retryable || isFinal {
			tid := tokenID
			revokeTokenID = &tid
		}
		if dbErr := w.recordDeliveryError(tenantCtx, tc, delivery.ID, cardCtx.QuarantineRecordID, statusCode, sendErr.Error(), isFinal, revokeTokenID); dbErr != nil {
			return dbErr
		}
		if !retryable {
			return river.JobCancel(sendErr)
		}
		return sendErr
	}

	// Use a detached bounded context for post-HTTP persistence/cleanup so a job cancellation
	// immediately after a 2xx acknowledgment cannot prevent persisting DELIVERED or revoking
	// a duplicate attempt's token (CWE-613).
	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(tenantCtx), 5*time.Second)
	defer persistCancel()

	return tenant.WithTenantQueries(persistCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.MarkAgentWebhookDeliverySucceeded(persistCtx, sqlcdb.MarkAgentWebhookDeliverySucceededParams{
			OrgID:      job.Args.OrgID,
			ID:         delivery.ID,
			HttpStatus: pgtype.Int4{Int32: int32(sendResp.StatusCode), Valid: true},
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Another worker already finalized this delivery; revoke this duplicate attempt's token.
				return q.RevokeAgentScopedToken(persistCtx, sqlcdb.RevokeAgentScopedTokenParams{
					OrgID: job.Args.OrgID,
					ID:    tokenID,
				})
			}
			return err
		}

		// Audit event intentionally omits plaintext access_token; records only token_id + expiry.
		evPayload, _ := json.Marshal(map[string]any{
			"delivery_id":          delivery.ID,
			"webhook_id":           webhook.ID,
			"event_type":           delivery.EventType,
			"quarantine_record_id": cardCtx.QuarantineRecordID,
			"http_status":          sendResp.StatusCode,
			"agent_token_id":       tokenID,
			"agent_token_expires":  tokenExpiresAt,
		})
		_, err := q.InsertDomainEvent(persistCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "agent.webhook.delivered",
			AggregateID: cardCtx.QuarantineRecordID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		})
		return err
	})
}

func (w *AgentWebhookDeliverWorker) recordDeliveryError(
	tenantCtx context.Context,
	tc tenant.Context,
	deliveryID uuid.UUID,
	recordID uuid.UUID,
	httpStatus int,
	errMsg string,
	isFinal bool,
	revokeTokenID *uuid.UUID,
) error {
	// Detach from job cancellation with a bounded timeout so canceled deliveries still
	// revoke rejected/failed tokens and persist delivery status cleanly (CWE-613).
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(tenantCtx), 5*time.Second)
	defer cancel()

	return tenant.WithTenantQueries(cleanupCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if isFinal {
			delID := deliveryID
			if err := q.RevokeAgentScopedTokensByDelivery(cleanupCtx, sqlcdb.RevokeAgentScopedTokensByDeliveryParams{
				OrgID:      tc.OrgID,
				DeliveryID: &delID,
			}); err != nil {
				return err
			}
		} else if revokeTokenID != nil && *revokeTokenID != uuid.Nil {
			if err := q.RevokeAgentScopedToken(cleanupCtx, sqlcdb.RevokeAgentScopedTokenParams{
				OrgID: tc.OrgID,
				ID:    *revokeTokenID,
			}); err != nil {
				return err
			}
		}

		var statusParam pgtype.Int4
		if httpStatus > 0 {
			statusParam = pgtype.Int4{Int32: int32(httpStatus), Valid: true}
		}
		if _, err := q.MarkAgentWebhookDeliveryError(cleanupCtx, sqlcdb.MarkAgentWebhookDeliveryErrorParams{
			OrgID:      tc.OrgID,
			ID:         deliveryID,
			HttpStatus: statusParam,
			LastError:  truncateError(redactSensitiveText(errMsg), 500),
			Column5:    isFinal,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Delivery already moved out of PENDING (DELIVERED/FAILED); do not emit a duplicate event.
				return nil
			}
			return err
		}

		if isFinal && recordID != uuid.Nil {
			evPayload, _ := json.Marshal(map[string]any{
				"delivery_id":          deliveryID,
				"quarantine_record_id": recordID,
				"http_status":          httpStatus,
				"error":                truncateError(redactSensitiveText(errMsg), 500),
			})
			if _, err := q.InsertDomainEvent(cleanupCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       tc.OrgID,
				EventType:   "agent.webhook.failed",
				AggregateID: recordID,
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
