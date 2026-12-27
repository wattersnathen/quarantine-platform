-- +goose Up
-- +goose StatementBegin

-- Slice 4B: Tenant-scoped outbound agent webhooks, durable delivery logs, and
-- short-lived single-record-scoped agent bearer tokens.
-- Invariant #1: Every tenant table includes org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: Every secondary index leads with org_id.
-- Invariant #10: Audit tables (deliveries & scoped tokens) omit DELETE for app_user.
-- Invariant #15: DB-level CHECK guarantees agent_scoped_tokens can NEVER hold quarantine:approve.
-- Invariant #23: Webhook signing secrets are stored envelope-encrypted at rest (AES-256-GCM + tenant AAD).

-- 1. agent_webhooks: Per-org (and optionally per-repo) signed outbound webhook subscriptions
-- for dispatching external coding agents on drift, SLA breaches, or manual clicks.
CREATE TABLE agent_webhooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repo_id UUID,
    name TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    encrypted_signing_secret BYTEA NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    subscribed_events TEXT[] NOT NULL DEFAULT ARRAY[
        'quarantine.drift.detected',
        'quarantine.sla.breached',
        'agent.dispatch.manual'
    ]::text[],
    token_ttl_minutes INTEGER NOT NULL DEFAULT 60 CHECK (token_ttl_minutes BETWEEN 5 AND 240),
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_by_actor TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (length(trim(name)) > 0),
    CHECK (length(trim(endpoint_url)) > 0),
    CHECK (
        array_length(subscribed_events, 1) > 0
        AND subscribed_events <@ ARRAY[
            'quarantine.drift.detected',
            'quarantine.sla.breached',
            'agent.dispatch.manual'
        ]::text[]
    ),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_agent_webhooks_org_enabled
    ON agent_webhooks (org_id, enabled, created_at DESC);

CREATE INDEX idx_agent_webhooks_org_repo
    ON agent_webhooks (org_id, repo_id)
    WHERE repo_id IS NOT NULL;

ALTER TABLE agent_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_webhooks FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON agent_webhooks
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 2. agent_webhook_deliveries: Durable idempotent delivery log for outbound agent dispatches.
-- Snapshots webhook_name + endpoint_url so audit history survives webhook deletion (Invariant #10).
CREATE TABLE agent_webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    webhook_id UUID,
    webhook_name TEXT NOT NULL DEFAULT '',
    endpoint_url TEXT NOT NULL DEFAULT '',
    quarantine_record_id UUID NOT NULL,
    repo_id UUID NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN ('quarantine.drift.detected', 'quarantine.sla.breached', 'agent.dispatch.manual')
    ),
    idempotency_key TEXT NOT NULL,
    trigger_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    http_status INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    triggered_by_actor TEXT NOT NULL,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, webhook_id) REFERENCES agent_webhooks(org_id, id) ON DELETE SET NULL (webhook_id),
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_agent_webhook_deliveries_idempotency
    ON agent_webhook_deliveries (org_id, webhook_id, idempotency_key)
    WHERE webhook_id IS NOT NULL;

CREATE INDEX idx_agent_webhook_deliveries_org_record
    ON agent_webhook_deliveries (org_id, quarantine_record_id, created_at DESC);

CREATE INDEX idx_agent_webhook_deliveries_org_webhook
    ON agent_webhook_deliveries (org_id, webhook_id, created_at DESC)
    WHERE webhook_id IS NOT NULL;

ALTER TABLE agent_webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_webhook_deliveries FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON agent_webhook_deliveries
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 3. agent_scoped_tokens: Short-lived, single-record-scoped agent bearer tokens (qtk_agt_...)
-- minted exclusively when dispatching an external coding agent for a specific quarantine record.
-- Always executes as actor_type='agent' and is bounded strictly to (org_id, repo_id, quarantine_record_id).
CREATE TABLE agent_scoped_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    quarantine_record_id UUID NOT NULL,
    delivery_id UUID,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL,
    issued_for_event TEXT NOT NULL,
    issued_by_actor TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (array_length(scopes, 1) > 0),
    CONSTRAINT chk_agent_scoped_token_cannot_approve CHECK (
        NOT ('quarantine:approve' = ANY(scopes))
    ),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, delivery_id) REFERENCES agent_webhook_deliveries(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_agent_scoped_tokens_org_record
    ON agent_scoped_tokens (org_id, quarantine_record_id, created_at DESC);

CREATE INDEX idx_agent_scoped_tokens_org_expires
    ON agent_scoped_tokens (org_id, expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE agent_scoped_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_scoped_tokens FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON agent_scoped_tokens
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 4. Narrow SECURITY DEFINER lookup used strictly at the auth middleware boundary to resolve
-- an incoming short-lived agent token hash to its owning org/repo/record without weakening RLS.
CREATE OR REPLACE FUNCTION auth_lookup_agent_scoped_token(p_token_hash TEXT)
RETURNS SETOF agent_scoped_tokens
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT t.*
    FROM agent_scoped_tokens t
    WHERE t.token_hash = p_token_hash
      AND t.revoked_at IS NULL
      AND t.expires_at > now()
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION auth_lookup_agent_scoped_token(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup_agent_scoped_token(TEXT) TO app_user;

-- Least-privilege grants for non-superuser app_user.
-- Delivery & token audit tables intentionally omit DELETE (Invariant #10).
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE agent_webhooks TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE agent_webhook_deliveries TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE agent_scoped_tokens TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM agent_webhook_deliveries)
       OR EXISTS (SELECT 1 FROM agent_scoped_tokens) THEN
        RAISE EXCEPTION 'Refusing destructive rollback of 00013: agent_webhook_deliveries or agent_scoped_tokens contain durable audit records; archive history before rolling back';
    END IF;
END
$$;

DROP FUNCTION IF EXISTS auth_lookup_agent_scoped_token(TEXT);
DROP TABLE IF EXISTS agent_scoped_tokens;
DROP TABLE IF EXISTS agent_webhook_deliveries;
DROP TABLE IF EXISTS agent_webhooks;
-- +goose StatementEnd
