-- +goose Up
-- +goose StatementBegin

-- Narrow SECURITY DEFINER boundary function used strictly AFTER cryptographic
-- verification of a Clerk RS256 JWT (valid signature, issuer, exp/nbf, and non-empty org_id).
-- Resolves external_auth_org_id -> internal organizations.id (idempotently provisioning
-- the organization row on first verified login) without weakening FORCE ROW LEVEL SECURITY
-- on organizations for app_user.
CREATE OR REPLACE FUNCTION auth_resolve_external_org(
    p_external_org_id TEXT,
    p_org_slug TEXT DEFAULT NULL,
    p_org_name TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_org_id UUID;
    v_slug TEXT;
    v_name TEXT;
BEGIN
    IF p_external_org_id IS NULL OR btrim(p_external_org_id) = '' THEN
        RETURN NULL;
    END IF;

    SELECT id INTO v_org_id
    FROM organizations
    WHERE external_auth_org_id = p_external_org_id
    LIMIT 1;

    IF v_org_id IS NOT NULL THEN
        RETURN v_org_id;
    END IF;

    v_slug := COALESCE(NULLIF(btrim(p_org_slug), ''), lower(p_external_org_id));
    v_name := COALESCE(NULLIF(btrim(p_org_name), ''), v_slug);

    BEGIN
        INSERT INTO organizations (slug, name, external_auth_org_id)
        VALUES (v_slug, v_name, p_external_org_id)
        ON CONFLICT (external_auth_org_id) DO NOTHING
        RETURNING id INTO v_org_id;
    EXCEPTION WHEN unique_violation THEN
        -- Fallback if a different org already claimed the human-readable slug.
        v_slug := v_slug || '-' || substr(md5(p_external_org_id), 1, 8);
        INSERT INTO organizations (slug, name, external_auth_org_id)
        VALUES (v_slug, v_name, p_external_org_id)
        ON CONFLICT (external_auth_org_id) DO NOTHING
        RETURNING id INTO v_org_id;
    END;

    IF v_org_id IS NULL THEN
        SELECT id INTO v_org_id
        FROM organizations
        WHERE external_auth_org_id = p_external_org_id
        LIMIT 1;
    END IF;

    RETURN v_org_id;
END;
$$;

REVOKE ALL ON FUNCTION auth_resolve_external_org(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_resolve_external_org(TEXT, TEXT, TEXT) TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS auth_resolve_external_org(TEXT, TEXT, TEXT);
-- +goose StatementEnd
