-- +goose Up
-- +goose StatementBegin

-- 1. integration_configs: Per-tenant Slack & Jira integration settings with envelope-encrypted credentials.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: org_id-leading indexes.
-- Invariant #23: Globally unique (provider, external_tenant_id) binds each verified external Slack
--                workspace or Jira site exclusively to one organization (prevents hijacking, CWE-862).
CREATE TABLE integration_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('slack', 'jira')),
    external_tenant_id TEXT NOT NULL DEFAULT '',
    base_url TEXT NOT NULL DEFAULT '',
    encrypted_credentials BYTEA NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    field_mappings JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider),
    UNIQUE (org_id, id)
);

CREATE INDEX idx_integration_configs_org_provider
    ON integration_configs (org_id, provider);

CREATE UNIQUE INDEX idx_integration_configs_provider_ext_tenant
    ON integration_configs (provider, external_tenant_id)
    WHERE external_tenant_id <> '';

ALTER TABLE integration_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_configs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON integration_configs
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 2. external_tickets: Resilient async Jira ticket links per quarantine_record, bound to the
-- originating Jira site (external_tenant_id + site_base_url) so site reconfigurations never
-- cross-link unrelated same-key issues across Jira sites.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #10: DELETE is omitted from app_user grants to preserve ticket audit history.
-- Invariant #13: UNIQUE (org_id, quarantine_record_id, provider) guarantees max 1 ticket per QuarantineRecord.
CREATE TABLE external_tickets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    quarantine_record_id UUID NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('jira')),
    external_tenant_id TEXT NOT NULL DEFAULT '',
    site_base_url TEXT NOT NULL DEFAULT '',
    external_key TEXT NOT NULL DEFAULT '',
    external_id TEXT NOT NULL DEFAULT '',
    external_url TEXT NOT NULL DEFAULT '',
    sync_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        sync_status IN ('PENDING', 'SYNCED', 'SYNCED_FALLBACK', 'FAILED')
    ),
    sync_error TEXT NOT NULL DEFAULT '',
    used_fallback BOOLEAN NOT NULL DEFAULT false,
    create_attempted_at TIMESTAMPTZ,
    create_lease_until TIMESTAMPTZ,
    last_done_event_ts BIGINT NOT NULL DEFAULT 0,
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    UNIQUE (org_id, quarantine_record_id, provider),
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_external_tickets_org_record
    ON external_tickets (org_id, quarantine_record_id, created_at DESC);

CREATE UNIQUE INDEX idx_external_tickets_org_provider_tenant_key
    ON external_tickets (org_id, provider, external_tenant_id, external_key)
    WHERE external_key <> '';

ALTER TABLE external_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_tickets FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON external_tickets
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 3. processed_webhook_events: Transactional idempotency log for inbound webhooks (e.g. Jira Done)
-- so delayed redeliveries can never initiate a duplicate recovery cycle after Burn-In finishes.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: org_id-leading index.
CREATE TABLE processed_webhook_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('jira', 'slack')),
    external_tenant_id TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    quarantine_record_id UUID,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider, external_tenant_id, dedupe_key)
);

CREATE INDEX idx_processed_webhook_events_org_provider
    ON processed_webhook_events (org_id, provider, processed_at DESC);

ALTER TABLE processed_webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE processed_webhook_events FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON processed_webhook_events
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 4. Narrow SECURITY DEFINER boundary lookup used strictly at inbound webhook verification
-- to locate the encrypted config row for HMAC verification before trusting any payload
-- or entering tenant.WithTenantTx (Invariant #19). Does NOT weaken FORCE RLS for app_user.
CREATE OR REPLACE FUNCTION webhook_lookup_integration_config(
    p_provider TEXT,
    p_external_tenant_id TEXT
)
RETURNS SETOF integration_configs
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT ic.*
    FROM integration_configs ic
    WHERE ic.provider = p_provider
      AND ic.external_tenant_id = p_external_tenant_id
      AND p_external_tenant_id <> ''
      AND ic.enabled = true
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION webhook_lookup_integration_config(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION webhook_lookup_integration_config(TEXT, TEXT) TO app_user;

-- Least-privilege grants for app_user.
-- external_tickets and processed_webhook_events omit DELETE to preserve audit & dedupe history (Invariant #10).
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE integration_configs TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE external_tickets TO app_user;
GRANT SELECT, INSERT ON TABLE processed_webhook_events TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS webhook_lookup_integration_config(TEXT, TEXT);
DROP TABLE IF EXISTS processed_webhook_events;
DROP TABLE IF EXISTS external_tickets;
DROP TABLE IF EXISTS integration_configs;
-- +goose StatementEnd
