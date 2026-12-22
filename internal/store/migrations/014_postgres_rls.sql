-- PostgreSQL Row-Level Security (RLS) with HMAC-SHA256 signed session context.
-- Enforces project RBAC, user ownership, service token scoping, and zero-secret-read
-- MCP isolation directly inside PostgreSQL for the unprivileged baoan_app role.

-- 1. Store keyed value_hash metadata on secrets so MCP metadata/drift queries
--    never need SELECT access to secret_versions.
ALTER TABLE secrets
    ADD COLUMN IF NOT EXISTS value_hash TEXT NOT NULL DEFAULT '';

-- 2. Private RLS signing secret (accessible ONLY to table owner & SECURITY DEFINER helpers).
CREATE TABLE IF NOT EXISTS _baoan_rls_config (
    id          INT PRIMARY KEY CHECK (id = 1),
    signing_key BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO _baoan_rls_config(id, signing_key)
VALUES (
    1,
    sha256(convert_to(
        gen_random_uuid()::text || ':' || gen_random_uuid()::text || ':' || gen_random_uuid()::text || ':' || clock_timestamp()::text,
        'UTF8'
    ))
)
ON CONFLICT (id) DO NOTHING;

REVOKE ALL ON TABLE _baoan_rls_config FROM PUBLIC;

-- 3. Pure-SQL RFC 2104 HMAC-SHA256 (zero PostgreSQL extension dependencies).
CREATE OR REPLACE FUNCTION baoan_rls_hmac_sha256(secret bytea, msg bytea)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    k    bytea := secret;
    ipad bytea := decode(repeat('36', 64), 'hex');
    opad bytea := decode(repeat('5c', 64), 'hex');
    i    int;
    kb   int;
BEGIN
    IF octet_length(k) > 64 THEN
        k := sha256(k);
    END IF;
    FOR i IN 0 .. octet_length(k) - 1 LOOP
        kb := get_byte(k, i);
        ipad := set_byte(ipad, i, kb # 54);
        opad := set_byte(opad, i, kb # 92);
    END LOOP;
    RETURN sha256(opad || sha256(ipad || msg));
END;
$$;

-- Constant-time bytea comparison to avoid timing side channels on HMAC verification.
CREATE OR REPLACE FUNCTION baoan_rls_ct_equal(a bytea, b bytea)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    i    int;
    diff int := 0;
BEGIN
    IF octet_length(a) <> octet_length(b) THEN
        RETURN FALSE;
    END IF;
    FOR i IN 0 .. octet_length(a) - 1 LOOP
        diff := diff | (get_byte(a, i) # get_byte(b, i));
    END LOOP;
    RETURN diff = 0;
END;
$$;

-- 4. Verify HMAC-signed session context in current_setting('baoan.ctx', true).
--    Format: "<standard_base64_json>.<hex_hmac_sha256>".
--    Fails closed to {"actor_type":"anonymous"} on any missing, tampered, or expired context.
CREATE OR REPLACE FUNCTION baoan_rls_claims()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    raw_ctx     text;
    dot_pos     int;
    payload_b64 text;
    sig_hex     text;
    sig_bytes   bytea;
    secret_key  bytea;
    expected    bytea;
    claims      jsonb;
    exp_ts      bigint;
BEGIN
    raw_ctx := current_setting('baoan.ctx', true);
    IF raw_ctx IS NULL OR raw_ctx = '' THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    dot_pos := strpos(raw_ctx, '.');
    IF dot_pos <= 1 OR dot_pos >= length(raw_ctx) THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    payload_b64 := substr(raw_ctx, 1, dot_pos - 1);
    sig_hex := substr(raw_ctx, dot_pos + 1);
    IF length(sig_hex) <> 64 THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    SELECT signing_key INTO secret_key FROM _baoan_rls_config WHERE id = 1;
    IF secret_key IS NULL THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    sig_bytes := decode(sig_hex, 'hex');
    expected := baoan_rls_hmac_sha256(secret_key, convert_to(payload_b64, 'UTF8'));
    IF NOT baoan_rls_ct_equal(sig_bytes, expected) THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    claims := convert_from(decode(payload_b64, 'base64'), 'UTF8')::jsonb;
    exp_ts := COALESCE((claims->>'exp')::bigint, 0);
    IF exp_ts < extract(epoch from now())::bigint THEN
        RETURN '{"actor_type":"anonymous"}'::jsonb;
    END IF;

    RETURN claims;
EXCEPTION WHEN OTHERS THEN
    RETURN '{"actor_type":"anonymous"}'::jsonb;
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_actor_type()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT COALESCE(baoan_rls_claims()->>'actor_type', 'anonymous');
$$;

CREATE OR REPLACE FUNCTION baoan_rls_user_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    raw text;
BEGIN
    raw := baoan_rls_claims()->>'user_id';
    IF raw IS NULL OR raw = '' THEN
        RETURN NULL;
    END IF;
    RETURN raw::uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_user_role()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT lower(COALESCE(baoan_rls_claims()->>'user_role', ''));
$$;

CREATE OR REPLACE FUNCTION baoan_rls_is_system()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT baoan_rls_actor_type() = 'system';
$$;

CREATE OR REPLACE FUNCTION baoan_rls_mcp_unrestricted()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT jsonb_typeof(baoan_rls_claims()->'project_ids') <> 'array'
        OR jsonb_array_length(baoan_rls_claims()->'project_ids') = 0;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_is_org_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT baoan_rls_actor_type() = 'system'
        OR (baoan_rls_actor_type() = 'user' AND baoan_rls_user_role() IN ('owner', 'admin'))
        OR (baoan_rls_actor_type() = 'mcp_token' AND baoan_rls_user_role() IN ('owner', 'admin') AND baoan_rls_mcp_unrestricted());
$$;

CREATE OR REPLACE FUNCTION baoan_rls_is_org_owner()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT baoan_rls_actor_type() = 'system'
        OR (baoan_rls_actor_type() = 'user' AND baoan_rls_user_role() = 'owner')
        OR (baoan_rls_actor_type() = 'mcp_token' AND baoan_rls_user_role() = 'owner' AND baoan_rls_mcp_unrestricted());
$$;

CREATE OR REPLACE FUNCTION baoan_rls_role_rank(r text)
RETURNS int
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT CASE lower(COALESCE(r, ''))
        WHEN 'owner'  THEN 4
        WHEN 'admin'  THEN 3
        WHEN 'editor' THEN 2
        WHEN 'viewer' THEN 1
        ELSE 0
    END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_has_scope(req_scope text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT COALESCE((baoan_rls_claims()->'scopes') ? req_scope, FALSE)
        OR COALESCE((baoan_rls_claims()->'scopes') ? '*', FALSE);
$$;

-- Central project RBAC evaluator (SECURITY DEFINER avoids infinite recursion on project_members).
CREATE OR REPLACE FUNCTION baoan_rls_project_access(proj_id uuid, min_role text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    claims  jsonb;
    atype   text;
    uid     uuid;
    urole   text;
    req     int;
    pm_role text;
BEGIN
    IF proj_id IS NULL THEN
        RETURN FALSE;
    END IF;

    claims := baoan_rls_claims();
    atype := COALESCE(claims->>'actor_type', 'anonymous');
    req := baoan_rls_role_rank(min_role);

    IF atype = 'system' THEN
        RETURN TRUE;
    END IF;

    IF atype = 'project_worker' THEN
        RETURN COALESCE(claims->>'project_id', '') = proj_id::text;
    END IF;

    IF atype = 'agent_session' THEN
        RETURN req <= 1 AND COALESCE(claims->>'project_id', '') = proj_id::text;
    END IF;

    IF atype = 'service_token' THEN
        RETURN COALESCE(claims->>'project_id', '') = proj_id::text;
    END IF;

    IF atype = 'mcp_token' THEN
        IF jsonb_typeof(claims->'project_ids') = 'array' AND jsonb_array_length(claims->'project_ids') > 0 THEN
            IF NOT ((claims->'project_ids') ? proj_id::text) THEN
                RETURN FALSE;
            END IF;
        END IF;
    ELSIF atype <> 'user' THEN
        RETURN FALSE;
    END IF;

    urole := lower(COALESCE(claims->>'user_role', ''));
    IF urole = 'owner' THEN
        RETURN TRUE;
    END IF;
    IF urole = 'admin' AND req <= 3 THEN
        RETURN TRUE;
    END IF;

    BEGIN
        uid := NULLIF(claims->>'user_id', '')::uuid;
    EXCEPTION WHEN OTHERS THEN
        RETURN FALSE;
    END;
    IF uid IS NULL THEN
        RETURN FALSE;
    END IF;

    SELECT pm.role INTO pm_role
    FROM project_members pm
    WHERE pm.project_id = proj_id AND pm.user_id = uid
    LIMIT 1;

    RETURN baoan_rls_role_rank(pm_role) >= req;
END;
$$;

-- Allows a non-admin creator to RETURNING their brand-new project and seed themselves as owner
-- atomically inside CreateProject before any project_members row exists.
CREATE OR REPLACE FUNCTION baoan_rls_project_has_no_members(proj_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT NOT EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = proj_id);
$$;

CREATE OR REPLACE FUNCTION baoan_rls_can_seed_project_owner(proj_id uuid, target_uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT baoan_rls_actor_type() IN ('user', 'mcp_token')
       AND target_uid = baoan_rls_user_id()
       AND EXISTS (SELECT 1 FROM projects p WHERE p.id = proj_id AND p.created_by = baoan_rls_user_id())
       AND NOT EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = proj_id);
$$;

-- Enforces environment-level scoping for service_token and agent_session actors.
CREATE OR REPLACE FUNCTION baoan_rls_env_allowed(target_env_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    claims jsonb;
    atype  text;
    eslug  text;
BEGIN
    claims := baoan_rls_claims();
    atype := COALESCE(claims->>'actor_type', 'anonymous');

    IF atype = 'agent_session' THEN
        RETURN COALESCE(claims->>'env_id', '') = target_env_id::text;
    END IF;

    IF atype = 'service_token' THEN
        IF COALESCE((claims->'envs') ? '*', FALSE) THEN
            RETURN TRUE;
        END IF;
        SELECT e.slug INTO eslug FROM environments e WHERE e.id = target_env_id LIMIT 1;
        IF eslug IS NULL THEN
            RETURN FALSE;
        END IF;
        RETURN COALESCE((claims->'envs') ? eslug, FALSE);
    END IF;

    RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_secret_access(sec_id uuid, min_role text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    pid uuid;
    eid uuid;
BEGIN
    SELECT s.project_id, s.environment_id INTO pid, eid FROM secrets s WHERE s.id = sec_id LIMIT 1;
    IF pid IS NULL THEN
        RETURN FALSE;
    END IF;
    RETURN baoan_rls_project_access(pid, min_role) AND baoan_rls_env_allowed(eid);
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_sync_access(s_id uuid, min_role text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    pid uuid;
BEGIN
    SELECT sy.project_id INTO pid FROM secret_syncs sy WHERE sy.id = s_id LIMIT 1;
    IF pid IS NULL THEN
        RETURN FALSE;
    END IF;
    RETURN baoan_rls_project_access(pid, min_role);
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_bundle_access(b_id uuid, min_role text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    pid uuid;
BEGIN
    SELECT ab.project_id INTO pid FROM agent_bundles ab WHERE ab.id = b_id LIMIT 1;
    IF pid IS NULL THEN
        RETURN FALSE;
    END IF;
    RETURN baoan_rls_project_access(pid, min_role);
END;
$$;

CREATE OR REPLACE FUNCTION baoan_rls_can_see_user(target_uid uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    uid uuid;
BEGIN
    IF baoan_rls_is_org_admin() THEN
        RETURN TRUE;
    END IF;
    IF baoan_rls_actor_type() NOT IN ('user', 'mcp_token') THEN
        RETURN FALSE;
    END IF;
    uid := baoan_rls_user_id();
    IF uid IS NULL THEN
        RETURN FALSE;
    END IF;
    IF target_uid = uid THEN
        RETURN TRUE;
    END IF;
    -- Teammates sharing a project are visible for project member listings,
    -- project admins/owners can resolve teammates by email when adding project members,
    -- and project-restricted org-admin MCP tokens can view members of their allowed projects.
    RETURN EXISTS (
        SELECT 1
        FROM project_members pm1
        JOIN project_members pm2 ON pm2.project_id = pm1.project_id
        WHERE pm1.user_id = uid AND pm2.user_id = target_uid
    ) OR EXISTS (
        SELECT 1
        FROM project_members pm
        WHERE pm.user_id = uid AND pm.role IN ('owner', 'admin')
    ) OR (
        baoan_rls_actor_type() = 'mcp_token'
        AND baoan_rls_user_role() IN ('owner', 'admin')
        AND EXISTS (
            SELECT 1
            FROM project_members pm
            WHERE pm.user_id = target_uid AND baoan_rls_project_access(pm.project_id, 'viewer')
        )
    );
END;
$$;

-- Pin search_path on every SECURITY DEFINER function to the active schema + pg_catalog
-- (prevents search_path hijacking in both public and isolated test schemas).
DO $$
DECLARE
    s text := quote_ident(current_schema());
BEGIN
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_claims() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_actor_type() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_user_id() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_user_role() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_is_system() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_mcp_unrestricted() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_is_org_admin() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_is_org_owner() SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_has_scope(text) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_project_access(uuid, text) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_project_has_no_members(uuid) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_can_seed_project_owner(uuid, uuid) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_env_allowed(uuid) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_secret_access(uuid, text) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_sync_access(uuid, text) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_bundle_access(uuid, text) SET search_path = %s, pg_catalog', s, s);
    EXECUTE format('ALTER FUNCTION %s.baoan_rls_can_see_user(uuid) SET search_path = %s, pg_catalog', s, s);
END $$;

-- ============================================================================
-- 5. Enable & Force Row-Level Security Policies on all 28 application tables.
-- ============================================================================

-- 1) projects
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_projects_select ON projects;
CREATE POLICY rls_projects_select ON projects FOR SELECT
    USING (
        baoan_rls_project_access(id, 'viewer')
        OR (
            baoan_rls_actor_type() IN ('user', 'mcp_token')
            AND created_by = baoan_rls_user_id()
            AND baoan_rls_project_has_no_members(id)
        )
    );
DROP POLICY IF EXISTS rls_projects_insert ON projects;
CREATE POLICY rls_projects_insert ON projects FOR INSERT
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND baoan_rls_user_id() IS NOT NULL
        )
        OR (
            baoan_rls_actor_type() = 'mcp_token'
            AND baoan_rls_user_id() IS NOT NULL
            AND baoan_rls_has_scope('projects:write')
            AND baoan_rls_mcp_unrestricted()
        )
    );
DROP POLICY IF EXISTS rls_projects_update ON projects;
CREATE POLICY rls_projects_update ON projects FOR UPDATE
    USING (
        baoan_rls_actor_type() <> 'service_token'
        AND baoan_rls_project_access(id, 'admin')
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    )
    WITH CHECK (
        baoan_rls_actor_type() <> 'service_token'
        AND baoan_rls_project_access(id, 'admin')
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );
DROP POLICY IF EXISTS rls_projects_delete ON projects;
CREATE POLICY rls_projects_delete ON projects FOR DELETE
    USING (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(id, 'owner')
    );

-- 2) project_members
ALTER TABLE project_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_members FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_project_members_select ON project_members;
CREATE POLICY rls_project_members_select ON project_members FOR SELECT
    USING (
        baoan_rls_actor_type() <> 'service_token'
        AND baoan_rls_project_access(project_id, 'viewer')
    );
DROP POLICY IF EXISTS rls_project_members_insert ON project_members;
CREATE POLICY rls_project_members_insert ON project_members FOR INSERT
    WITH CHECK (
        (
            baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
            AND baoan_rls_project_access(project_id, 'admin')
        )
        OR baoan_rls_can_seed_project_owner(project_id, user_id)
    );
DROP POLICY IF EXISTS rls_project_members_update ON project_members;
CREATE POLICY rls_project_members_update ON project_members FOR UPDATE
    USING (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    )
    WITH CHECK (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    );
DROP POLICY IF EXISTS rls_project_members_delete ON project_members;
CREATE POLICY rls_project_members_delete ON project_members FOR DELETE
    USING (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    );

-- 3) environments
ALTER TABLE environments ENABLE ROW LEVEL SECURITY;
ALTER TABLE environments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_environments_select ON environments;
CREATE POLICY rls_environments_select ON environments FOR SELECT
    USING (baoan_rls_project_access(project_id, 'viewer'));
DROP POLICY IF EXISTS rls_environments_insert ON environments;
CREATE POLICY rls_environments_insert ON environments FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );
DROP POLICY IF EXISTS rls_environments_update ON environments;
CREATE POLICY rls_environments_update ON environments FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );
DROP POLICY IF EXISTS rls_environments_delete ON environments;
CREATE POLICY rls_environments_delete ON environments FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );

-- 4) secrets (metadata row; ciphertext lives in secret_versions)
ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_secrets_select ON secrets;
CREATE POLICY rls_secrets_select ON secrets FOR SELECT
    USING (
        baoan_rls_project_access(project_id, 'viewer')
        AND baoan_rls_env_allowed(environment_id)
    );
DROP POLICY IF EXISTS rls_secrets_insert ON secrets;
CREATE POLICY rls_secrets_insert ON secrets FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND baoan_rls_env_allowed(environment_id)
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
    );
DROP POLICY IF EXISTS rls_secrets_update ON secrets;
CREATE POLICY rls_secrets_update ON secrets FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'editor')
        AND baoan_rls_env_allowed(environment_id)
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND baoan_rls_env_allowed(environment_id)
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
    );
DROP POLICY IF EXISTS rls_secrets_delete ON secrets;
CREATE POLICY rls_secrets_delete ON secrets FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'editor')
        AND baoan_rls_env_allowed(environment_id)
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
    );

-- 5) secret_versions (HARD ZERO-SECRET-READ FOR MCP ENFORCED IN POSTGRESQL!)
ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_secret_versions_select ON secret_versions;
CREATE POLICY rls_secret_versions_select ON secret_versions FOR SELECT
    USING (
        baoan_rls_actor_type() <> 'mcp_token'
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:read'))
        AND baoan_rls_secret_access(secret_id, 'viewer')
    );
DROP POLICY IF EXISTS rls_secret_versions_insert ON secret_versions;
CREATE POLICY rls_secret_versions_insert ON secret_versions FOR INSERT
    WITH CHECK (
        baoan_rls_secret_access(secret_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
    );
DROP POLICY IF EXISTS rls_secret_versions_update ON secret_versions;
CREATE POLICY rls_secret_versions_update ON secret_versions FOR UPDATE
    USING (baoan_rls_is_system())
    WITH CHECK (baoan_rls_is_system());
DROP POLICY IF EXISTS rls_secret_versions_delete ON secret_versions;
CREATE POLICY rls_secret_versions_delete ON secret_versions FOR DELETE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_secret_access(secret_id, 'editor')
            AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('secrets:write'))
            AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('secrets:write'))
        )
    );

-- 6) service_tokens
ALTER TABLE service_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_service_tokens_all ON service_tokens;
DROP POLICY IF EXISTS rls_service_tokens_select ON service_tokens;
CREATE POLICY rls_service_tokens_select ON service_tokens FOR SELECT
    USING (
        baoan_rls_actor_type() <> 'service_token'
        AND baoan_rls_project_access(project_id, 'admin')
    );
DROP POLICY IF EXISTS rls_service_tokens_insert ON service_tokens;
CREATE POLICY rls_service_tokens_insert ON service_tokens FOR INSERT
    WITH CHECK (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    );
DROP POLICY IF EXISTS rls_service_tokens_update ON service_tokens;
CREATE POLICY rls_service_tokens_update ON service_tokens FOR UPDATE
    USING (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    )
    WITH CHECK (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    );
DROP POLICY IF EXISTS rls_service_tokens_delete ON service_tokens;
CREATE POLICY rls_service_tokens_delete ON service_tokens FOR DELETE
    USING (
        baoan_rls_actor_type() NOT IN ('service_token', 'mcp_token')
        AND baoan_rls_project_access(project_id, 'admin')
    );

-- 7) sync_connections (project_id IS NULL = organization-wide connection)
ALTER TABLE sync_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_connections FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_sync_connections_select ON sync_connections;
CREATE POLICY rls_sync_connections_select ON sync_connections FOR SELECT
    USING (
        (project_id IS NULL AND baoan_rls_actor_type() IN ('system', 'user', 'mcp_token', 'service_token', 'project_worker'))
        OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'viewer'))
    );
DROP POLICY IF EXISTS rls_sync_connections_write ON sync_connections;
CREATE POLICY rls_sync_connections_write ON sync_connections FOR INSERT
    WITH CHECK (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_sync_connections_update ON sync_connections;
CREATE POLICY rls_sync_connections_update ON sync_connections FOR UPDATE
    USING (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    )
    WITH CHECK (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_sync_connections_delete ON sync_connections;
CREATE POLICY rls_sync_connections_delete ON sync_connections FOR DELETE
    USING (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );

-- 8) secret_syncs
ALTER TABLE secret_syncs ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_syncs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_secret_syncs_select ON secret_syncs;
CREATE POLICY rls_secret_syncs_select ON secret_syncs FOR SELECT
    USING (baoan_rls_project_access(project_id, 'viewer'));
DROP POLICY IF EXISTS rls_secret_syncs_insert ON secret_syncs;
CREATE POLICY rls_secret_syncs_insert ON secret_syncs FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_secret_syncs_update ON secret_syncs;
CREATE POLICY rls_secret_syncs_update ON secret_syncs FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_secret_syncs_delete ON secret_syncs;
CREATE POLICY rls_secret_syncs_delete ON secret_syncs FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );

-- 9) sync_runs
ALTER TABLE sync_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_sync_runs_select ON sync_runs;
CREATE POLICY rls_sync_runs_select ON sync_runs FOR SELECT
    USING (baoan_rls_sync_access(sync_id, 'viewer'));
DROP POLICY IF EXISTS rls_sync_runs_insert ON sync_runs;
CREATE POLICY rls_sync_runs_insert ON sync_runs FOR INSERT
    WITH CHECK (
        baoan_rls_sync_access(sync_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_sync_runs_update ON sync_runs;
CREATE POLICY rls_sync_runs_update ON sync_runs FOR UPDATE
    USING (
        baoan_rls_sync_access(sync_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    )
    WITH CHECK (
        baoan_rls_sync_access(sync_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );
DROP POLICY IF EXISTS rls_sync_runs_delete ON sync_runs;
CREATE POLICY rls_sync_runs_delete ON sync_runs FOR DELETE
    USING (
        baoan_rls_sync_access(sync_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('syncs:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('syncs:manage'))
    );

-- 10) agent_bundles
ALTER TABLE agent_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_bundles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agent_bundles_select ON agent_bundles;
CREATE POLICY rls_agent_bundles_select ON agent_bundles FOR SELECT
    USING (baoan_rls_project_access(project_id, 'viewer'));
DROP POLICY IF EXISTS rls_agent_bundles_insert ON agent_bundles;
CREATE POLICY rls_agent_bundles_insert ON agent_bundles FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );
DROP POLICY IF EXISTS rls_agent_bundles_update ON agent_bundles;
CREATE POLICY rls_agent_bundles_update ON agent_bundles FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );
DROP POLICY IF EXISTS rls_agent_bundles_delete ON agent_bundles;
CREATE POLICY rls_agent_bundles_delete ON agent_bundles FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );

-- 11) agent_sessions
ALTER TABLE agent_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agent_sessions_select ON agent_sessions;
CREATE POLICY rls_agent_sessions_select ON agent_sessions FOR SELECT
    USING (baoan_rls_bundle_access(bundle_id, 'viewer'));
DROP POLICY IF EXISTS rls_agent_sessions_insert ON agent_sessions;
CREATE POLICY rls_agent_sessions_insert ON agent_sessions FOR INSERT
    WITH CHECK (
        baoan_rls_bundle_access(bundle_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );
DROP POLICY IF EXISTS rls_agent_sessions_update ON agent_sessions;
CREATE POLICY rls_agent_sessions_update ON agent_sessions FOR UPDATE
    USING (
        baoan_rls_bundle_access(bundle_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    )
    WITH CHECK (
        baoan_rls_bundle_access(bundle_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );
DROP POLICY IF EXISTS rls_agent_sessions_delete ON agent_sessions;
CREATE POLICY rls_agent_sessions_delete ON agent_sessions FOR DELETE
    USING (
        baoan_rls_bundle_access(bundle_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('agent:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('agent:manage'))
    );

-- 12) agent_audit_events (append-only for non-system actors)
ALTER TABLE agent_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agent_audit_select ON agent_audit_events;
CREATE POLICY rls_agent_audit_select ON agent_audit_events FOR SELECT
    USING (baoan_rls_bundle_access(bundle_id, 'viewer'));
DROP POLICY IF EXISTS rls_agent_audit_insert ON agent_audit_events;
CREATE POLICY rls_agent_audit_insert ON agent_audit_events FOR INSERT
    WITH CHECK (
        baoan_rls_is_system()
        OR baoan_rls_bundle_access(bundle_id, 'viewer')
    );
DROP POLICY IF EXISTS rls_agent_audit_immutable ON agent_audit_events;
CREATE POLICY rls_agent_audit_immutable ON agent_audit_events FOR DELETE
    USING (baoan_rls_is_system());

-- 13) radar_sources
ALTER TABLE radar_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE radar_sources FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_radar_sources_select ON radar_sources;
CREATE POLICY rls_radar_sources_select ON radar_sources FOR SELECT
    USING (baoan_rls_project_access(project_id, 'viewer'));
DROP POLICY IF EXISTS rls_radar_sources_insert ON radar_sources;
CREATE POLICY rls_radar_sources_insert ON radar_sources FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_sources_update ON radar_sources;
CREATE POLICY rls_radar_sources_update ON radar_sources FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_sources_delete ON radar_sources;
CREATE POLICY rls_radar_sources_delete ON radar_sources FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );

-- 14) radar_rules
ALTER TABLE radar_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE radar_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_radar_rules_select ON radar_rules;
CREATE POLICY rls_radar_rules_select ON radar_rules FOR SELECT
    USING (
        (project_id IS NULL AND baoan_rls_actor_type() <> 'anonymous')
        OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'viewer'))
    );
DROP POLICY IF EXISTS rls_radar_rules_insert ON radar_rules;
CREATE POLICY rls_radar_rules_insert ON radar_rules FOR INSERT
    WITH CHECK (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_rules_update ON radar_rules;
CREATE POLICY rls_radar_rules_update ON radar_rules FOR UPDATE
    USING (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    )
    WITH CHECK (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_rules_delete ON radar_rules;
CREATE POLICY rls_radar_rules_delete ON radar_rules FOR DELETE
    USING (
        (
            (project_id IS NULL AND baoan_rls_is_org_admin())
            OR (project_id IS NOT NULL AND baoan_rls_project_access(project_id, 'admin'))
        )
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );

-- 15) radar_findings
ALTER TABLE radar_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE radar_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_radar_findings_select ON radar_findings;
CREATE POLICY rls_radar_findings_select ON radar_findings FOR SELECT
    USING (baoan_rls_project_access(project_id, 'viewer'));
DROP POLICY IF EXISTS rls_radar_findings_insert ON radar_findings;
CREATE POLICY rls_radar_findings_insert ON radar_findings FOR INSERT
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_findings_update ON radar_findings;
CREATE POLICY rls_radar_findings_update ON radar_findings FOR UPDATE
    USING (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    )
    WITH CHECK (
        baoan_rls_project_access(project_id, 'editor')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );
DROP POLICY IF EXISTS rls_radar_findings_delete ON radar_findings;
CREATE POLICY rls_radar_findings_delete ON radar_findings FOR DELETE
    USING (
        baoan_rls_project_access(project_id, 'admin')
        AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('radar:manage'))
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('radar:manage'))
    );

-- 16) user_project_favorites (strictly own favorites on accessible projects)
ALTER TABLE user_project_favorites ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_project_favorites FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_user_project_favorites_all ON user_project_favorites;
CREATE POLICY rls_user_project_favorites_all ON user_project_favorites FOR ALL
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() IN ('user', 'mcp_token')
            AND user_id = baoan_rls_user_id()
            AND baoan_rls_project_access(project_id, 'viewer')
        )
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() IN ('user', 'mcp_token')
            AND user_id = baoan_rls_user_id()
            AND baoan_rls_project_access(project_id, 'viewer')
        )
    );

-- 17) audit_logs (append-only immutable for non-system actors; org admins see all, viewers see project logs)
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_audit_logs_select ON audit_logs;
CREATE POLICY rls_audit_logs_select ON audit_logs FOR SELECT
    USING (
        baoan_rls_is_org_admin()
        OR (
            project_id IS NOT NULL
            AND baoan_rls_project_access(project_id, 'viewer')
            AND (baoan_rls_actor_type() <> 'service_token' OR baoan_rls_has_scope('audit:read'))
        )
    );
DROP POLICY IF EXISTS rls_audit_logs_insert ON audit_logs;
CREATE POLICY rls_audit_logs_insert ON audit_logs FOR INSERT
    WITH CHECK (baoan_rls_actor_type() <> 'anonymous');
DROP POLICY IF EXISTS rls_audit_logs_update ON audit_logs;
CREATE POLICY rls_audit_logs_update ON audit_logs FOR UPDATE
    USING (baoan_rls_is_system())
    WITH CHECK (baoan_rls_is_system());
DROP POLICY IF EXISTS rls_audit_logs_delete ON audit_logs;
CREATE POLICY rls_audit_logs_delete ON audit_logs FOR DELETE
    USING (baoan_rls_is_system());

-- 18) mcp_tokens (strictly user's own tokens)
ALTER TABLE mcp_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_mcp_tokens_all ON mcp_tokens;
CREATE POLICY rls_mcp_tokens_all ON mcp_tokens FOR ALL
    USING (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    );

-- 19) sessions (strictly user's own sessions)
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_sessions_all ON sessions;
CREATE POLICY rls_sessions_all ON sessions FOR ALL
    USING (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    );

-- 20) user_identities (strictly own linked SSO identities)
ALTER TABLE user_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_identities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_user_identities_all ON user_identities;
CREATE POLICY rls_user_identities_all ON user_identities FOR ALL
    USING (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    );

-- 21) user_recovery_codes (strictly own MFA recovery codes)
ALTER TABLE user_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_recovery_codes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_user_recovery_codes_all ON user_recovery_codes;
CREATE POLICY rls_user_recovery_codes_all ON user_recovery_codes FOR ALL
    USING (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (baoan_rls_actor_type() = 'user' AND user_id = baoan_rls_user_id())
    );

-- 22) users
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_users_select ON users;
CREATE POLICY rls_users_select ON users FOR SELECT
    USING (baoan_rls_can_see_user(id));
DROP POLICY IF EXISTS rls_users_insert ON users;
CREATE POLICY rls_users_insert ON users FOR INSERT
    WITH CHECK (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );
DROP POLICY IF EXISTS rls_users_update ON users;
CREATE POLICY rls_users_update ON users FOR UPDATE
    USING (
        (baoan_rls_actor_type() IN ('system', 'user') AND baoan_rls_is_org_admin())
        OR (baoan_rls_actor_type() = 'user' AND id = baoan_rls_user_id())
    )
    WITH CHECK (
        (baoan_rls_actor_type() IN ('system', 'user') AND baoan_rls_is_org_admin())
        OR (baoan_rls_actor_type() = 'user' AND id = baoan_rls_user_id())
    );
DROP POLICY IF EXISTS rls_users_delete ON users;
CREATE POLICY rls_users_delete ON users FOR DELETE
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );

-- 23) user_invites
ALTER TABLE user_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_invites FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_user_invites_all ON user_invites;
CREATE POLICY rls_user_invites_all ON user_invites FOR ALL
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    )
    WITH CHECK (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );

-- 24) sso_providers
ALTER TABLE sso_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_providers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_sso_providers_all ON sso_providers;
CREATE POLICY rls_sso_providers_all ON sso_providers FOR ALL
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    )
    WITH CHECK (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );

-- 25) smtp_settings (MCP org-admin read-only status; writes strictly user/system org-admin)
ALTER TABLE smtp_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE smtp_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_smtp_settings_all ON smtp_settings;
DROP POLICY IF EXISTS rls_smtp_settings_select ON smtp_settings;
CREATE POLICY rls_smtp_settings_select ON smtp_settings FOR SELECT
    USING (
        baoan_rls_is_org_admin()
        OR (baoan_rls_actor_type() = 'mcp_token' AND baoan_rls_user_role() IN ('owner', 'admin'))
    );
DROP POLICY IF EXISTS rls_smtp_settings_insert ON smtp_settings;
CREATE POLICY rls_smtp_settings_insert ON smtp_settings FOR INSERT
    WITH CHECK (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );
DROP POLICY IF EXISTS rls_smtp_settings_update ON smtp_settings;
CREATE POLICY rls_smtp_settings_update ON smtp_settings FOR UPDATE
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    )
    WITH CHECK (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );
DROP POLICY IF EXISTS rls_smtp_settings_delete ON smtp_settings;
CREATE POLICY rls_smtp_settings_delete ON smtp_settings FOR DELETE
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );

-- 26) global_settings
ALTER TABLE global_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE global_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_global_settings_select ON global_settings;
CREATE POLICY rls_global_settings_select ON global_settings FOR SELECT
    USING (baoan_rls_actor_type() <> 'anonymous');
DROP POLICY IF EXISTS rls_global_settings_write ON global_settings;
CREATE POLICY rls_global_settings_write ON global_settings FOR INSERT
    WITH CHECK (
        baoan_rls_is_org_admin()
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );
DROP POLICY IF EXISTS rls_global_settings_update ON global_settings;
CREATE POLICY rls_global_settings_update ON global_settings FOR UPDATE
    USING (
        baoan_rls_is_org_admin()
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    )
    WITH CHECK (
        baoan_rls_is_org_admin()
        AND (baoan_rls_actor_type() <> 'mcp_token' OR baoan_rls_has_scope('projects:write'))
    );
DROP POLICY IF EXISTS rls_global_settings_delete ON global_settings;
CREATE POLICY rls_global_settings_delete ON global_settings FOR DELETE
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );

-- 27) password_reset_tokens (system-only: never directly accessible to any authenticated role)
ALTER TABLE password_reset_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_reset_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_password_reset_tokens_all ON password_reset_tokens;
CREATE POLICY rls_password_reset_tokens_all ON password_reset_tokens FOR ALL
    USING (baoan_rls_is_system())
    WITH CHECK (baoan_rls_is_system());

-- 28) jobs (worker system reads/updates; authenticated actors may enqueue background jobs)
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_jobs_select ON jobs;
CREATE POLICY rls_jobs_select ON jobs FOR SELECT
    USING (baoan_rls_is_system());
DROP POLICY IF EXISTS rls_jobs_insert ON jobs;
CREATE POLICY rls_jobs_insert ON jobs FOR INSERT
    WITH CHECK (baoan_rls_actor_type() <> 'anonymous');
DROP POLICY IF EXISTS rls_jobs_update ON jobs;
CREATE POLICY rls_jobs_update ON jobs FOR UPDATE
    USING (baoan_rls_is_system())
    WITH CHECK (baoan_rls_is_system());
DROP POLICY IF EXISTS rls_jobs_delete ON jobs;
CREATE POLICY rls_jobs_delete ON jobs FOR DELETE
    USING (baoan_rls_is_system());
