-- name: LookupAgentScopedTokenByHash :one
SELECT id, org_id, repo_id, quarantine_record_id, scopes, expires_at
FROM auth_lookup_agent_scoped_token($1);

-- name: CreateAgentWebhook :one
INSERT INTO agent_webhooks (
    id,
    org_id,
    repo_id,
    name,
    endpoint_url,
    encrypted_signing_secret,
    key_version,
    subscribed_events,
    token_ttl_minutes,
    enabled,
    created_by_actor
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at;

-- name: GetAgentWebhookByID :one
SELECT id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at
FROM agent_webhooks
WHERE org_id = $1 AND id = $2;

-- name: GetAgentWebhookByIDForUpdate :one
SELECT id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at
FROM agent_webhooks
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: ListAgentWebhooks :many
SELECT id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at
FROM agent_webhooks
WHERE org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id'))
ORDER BY created_at DESC, id DESC;

-- name: ListEnabledAgentWebhooksForEvent :many
SELECT id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at
FROM agent_webhooks
WHERE org_id = $1
  AND enabled = true
  AND (repo_id IS NULL OR repo_id = $2)
  AND ($3::text = ANY(subscribed_events))
ORDER BY created_at ASC, id ASC;

-- name: UpdateAgentWebhook :one
UPDATE agent_webhooks
SET repo_id = $3,
    name = $4,
    endpoint_url = $5,
    encrypted_signing_secret = $6,
    key_version = $7,
    subscribed_events = $8,
    token_ttl_minutes = $9,
    enabled = $10,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, name, endpoint_url, encrypted_signing_secret, key_version, subscribed_events, token_ttl_minutes, enabled, created_by_actor, created_at, updated_at;

-- name: DeleteAgentWebhook :execrows
DELETE FROM agent_webhooks
WHERE org_id = $1 AND id = $2;

-- name: CreateAgentWebhookDelivery :one
INSERT INTO agent_webhook_deliveries (
    org_id,
    webhook_id,
    webhook_name,
    endpoint_url,
    quarantine_record_id,
    repo_id,
    event_type,
    idempotency_key,
    trigger_payload,
    status,
    triggered_by_actor
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'PENDING', $10)
ON CONFLICT (org_id, webhook_id, idempotency_key) WHERE webhook_id IS NOT NULL DO NOTHING
RETURNING id, org_id, webhook_id, webhook_name, endpoint_url, quarantine_record_id, repo_id, event_type, idempotency_key, trigger_payload, status, attempt_count, http_status, last_error, triggered_by_actor, delivered_at, created_at, updated_at;

-- name: GetAgentWebhookDeliveryByID :one
SELECT id, org_id, webhook_id, webhook_name, endpoint_url, quarantine_record_id, repo_id, event_type, idempotency_key, trigger_payload, status, attempt_count, http_status, last_error, triggered_by_actor, delivered_at, created_at, updated_at
FROM agent_webhook_deliveries
WHERE org_id = $1 AND id = $2;

-- name: ListAgentWebhookDeliveriesByRecord :many
SELECT id, org_id, webhook_id, webhook_name, endpoint_url, quarantine_record_id, repo_id, event_type, idempotency_key, trigger_payload, status, attempt_count, http_status, last_error, triggered_by_actor, delivered_at, created_at, updated_at
FROM agent_webhook_deliveries
WHERE org_id = $1 AND quarantine_record_id = $2
ORDER BY created_at DESC, id DESC
LIMIT 50;

-- name: MarkAgentWebhookDeliverySucceeded :one
UPDATE agent_webhook_deliveries
SET status = 'DELIVERED',
    attempt_count = attempt_count + 1,
    http_status = $3,
    last_error = '',
    delivered_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND status = 'PENDING'
RETURNING id, org_id, webhook_id, webhook_name, endpoint_url, quarantine_record_id, repo_id, event_type, idempotency_key, trigger_payload, status, attempt_count, http_status, last_error, triggered_by_actor, delivered_at, created_at, updated_at;

-- name: MarkAgentWebhookDeliveryError :one
UPDATE agent_webhook_deliveries
SET status = CASE WHEN $5::boolean THEN 'FAILED' ELSE status END,
    attempt_count = attempt_count + 1,
    http_status = $3,
    last_error = $4,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND status = 'PENDING'
RETURNING id, org_id, webhook_id, webhook_name, endpoint_url, quarantine_record_id, repo_id, event_type, idempotency_key, trigger_payload, status, attempt_count, http_status, last_error, triggered_by_actor, delivered_at, created_at, updated_at;

-- name: CreateAgentScopedToken :one
INSERT INTO agent_scoped_tokens (
    org_id,
    repo_id,
    quarantine_record_id,
    delivery_id,
    token_prefix,
    token_hash,
    scopes,
    issued_for_event,
    issued_by_actor,
    expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING id, org_id, repo_id, quarantine_record_id, delivery_id, token_prefix, scopes, issued_for_event, issued_by_actor, expires_at, last_used_at, revoked_at, created_at;

-- name: RevokeAgentScopedToken :exec
UPDATE agent_scoped_tokens
SET revoked_at = now()
WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL;

-- name: RevokeAgentScopedTokensByRecord :exec
UPDATE agent_scoped_tokens
SET revoked_at = now()
WHERE org_id = $1 AND quarantine_record_id = $2 AND revoked_at IS NULL;

-- name: RevokeAgentScopedTokensByDelivery :exec
UPDATE agent_scoped_tokens
SET revoked_at = now()
WHERE org_id = $1 AND delivery_id = $2 AND revoked_at IS NULL;
