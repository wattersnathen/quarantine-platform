-- name: UpsertIntegrationConfig :one
INSERT INTO integration_configs (
    org_id,
    provider,
    external_tenant_id,
    base_url,
    encrypted_credentials,
    key_version,
    settings,
    field_mappings,
    enabled
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (org_id, provider) DO UPDATE
SET external_tenant_id = EXCLUDED.external_tenant_id,
    base_url = EXCLUDED.base_url,
    encrypted_credentials = EXCLUDED.encrypted_credentials,
    key_version = EXCLUDED.key_version,
    settings = EXCLUDED.settings,
    field_mappings = EXCLUDED.field_mappings,
    enabled = EXCLUDED.enabled,
    updated_at = now()
RETURNING id, org_id, provider, external_tenant_id, base_url, encrypted_credentials, key_version, settings, field_mappings, enabled, created_at, updated_at;

-- name: GetIntegrationConfig :one
SELECT id, org_id, provider, external_tenant_id, base_url, encrypted_credentials, key_version, settings, field_mappings, enabled, created_at, updated_at
FROM integration_configs
WHERE org_id = $1 AND provider = $2;

-- name: GetIntegrationConfigForUpdate :one
SELECT id, org_id, provider, external_tenant_id, base_url, encrypted_credentials, key_version, settings, field_mappings, enabled, created_at, updated_at
FROM integration_configs
WHERE org_id = $1 AND provider = $2
FOR UPDATE;

-- name: HasEnabledIntegrationConfig :one
SELECT EXISTS (
    SELECT 1
    FROM integration_configs
    WHERE org_id = $1 AND provider = $2 AND enabled = true
)::boolean AS enabled;

-- name: DeleteIntegrationConfig :execrows
DELETE FROM integration_configs
WHERE org_id = $1 AND provider = $2;

-- name: LookupWebhookIntegrationConfig :one
SELECT id, org_id, provider, external_tenant_id, base_url, encrypted_credentials, key_version, settings, field_mappings, enabled, created_at, updated_at
FROM webhook_lookup_integration_config($1, $2);

-- name: UpsertPendingExternalTicket :one
INSERT INTO external_tickets (
    org_id,
    quarantine_record_id,
    provider,
    sync_status
)
VALUES ($1, $2, $3, 'PENDING')
ON CONFLICT (org_id, quarantine_record_id, provider) DO UPDATE
SET updated_at = now()
RETURNING id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at;

-- name: GetExternalTicketByRecord :one
SELECT id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at
FROM external_tickets
WHERE org_id = $1 AND quarantine_record_id = $2 AND provider = $3;

-- name: ListExternalTicketsByRecord :many
SELECT id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at
FROM external_tickets
WHERE org_id = $1 AND quarantine_record_id = $2
ORDER BY created_at DESC;

-- name: GetExternalTicketByKey :one
SELECT id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at
FROM external_tickets
WHERE org_id = $1 AND provider = $2 AND external_key = $3;

-- name: MarkExternalTicketSynced :one
UPDATE external_tickets
SET external_key = $4,
    external_id = $5,
    external_url = $6,
    sync_status = $7,
    sync_error = $8,
    used_fallback = $9,
    last_synced_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND provider = $3
  AND external_key = ''
RETURNING id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at;

-- name: TouchExternalTicketSynced :one
UPDATE external_tickets
SET last_synced_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND provider = $3
  AND external_key <> ''
RETURNING id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at;

-- name: MarkExternalTicketSyncError :one
UPDATE external_tickets
SET sync_status = CASE WHEN $5::boolean THEN 'FAILED' ELSE sync_status END,
    sync_error = $4,
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND provider = $3
  AND external_key = ''
RETURNING id, org_id, quarantine_record_id, provider, external_key, external_id, external_url, sync_status, sync_error, used_fallback, last_synced_at, created_at, updated_at;

-- name: GetQuarantineNotificationContext :one
SELECT
    qr.id AS quarantine_record_id,
    qr.org_id,
    qr.test_spec_id,
    qr.status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.recovery_cycle,
    ts.repo_id,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.test_title,
    ts.variant_key,
    r.github_full_name
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id
 AND ts.id = qr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id
 AND r.id = ts.repo_id
WHERE qr.org_id = $1 AND qr.id = $2;
