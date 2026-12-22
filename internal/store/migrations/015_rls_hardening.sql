-- RLS Hardening & Managed-Postgres Compatibility:
-- 1. Switch tables from FORCE to NO FORCE ROW LEVEL SECURITY (while keeping ENABLE ROW LEVEL SECURITY).
--    PostgreSQL strictly enforces RLS on every non-owner, non-superuser, non-bypassrls role (baoan_app),
--    while allowing the table owner (primary migration/pre-auth/worker pool) to operate cleanly on
--    managed PostgreSQL services (AWS RDS, Cloud SQL, Neon, etc.) where the primary role is not SUPERUSER.
-- 2. Prevent horizontal/vertical role self-escalation directly in SQL policies on users,
--    user_invites, and project_members.

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'users', 'sessions', 'projects', 'project_members', 'environments',
        'secrets', 'secret_versions', 'service_tokens', 'audit_logs',
        'sync_connections', 'secret_syncs', 'sync_runs', 'jobs',
        'agent_bundles', 'agent_sessions', 'agent_audit_events',
        'radar_sources', 'radar_rules', 'radar_findings',
        'user_identities', 'sso_providers', 'user_invites',
        'user_recovery_codes', 'smtp_settings', 'password_reset_tokens',
        'global_settings', 'user_project_favorites', 'mcp_tokens'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', current_schema(), tbl);
        EXECUTE format('ALTER TABLE %I.%I NO FORCE ROW LEVEL SECURITY', current_schema(), tbl);
    END LOOP;
END $$;

-- Harden users policies: members cannot self-escalate their own role;
-- org admins (non-owners) cannot create, modify, promote, or delete owner/admin accounts.
DROP POLICY IF EXISTS rls_users_insert ON users;
CREATE POLICY rls_users_insert ON users FOR INSERT
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    );

DROP POLICY IF EXISTS rls_users_update ON users;
CREATE POLICY rls_users_update ON users FOR UPDATE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
                OR id = baoan_rls_user_id()
            )
        )
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND id <> baoan_rls_user_id() AND role = 'member')
                OR (id = baoan_rls_user_id() AND role = baoan_rls_user_role())
            )
        )
    );

DROP POLICY IF EXISTS rls_users_delete ON users;
CREATE POLICY rls_users_delete ON users FOR DELETE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    );

-- Harden user_invites: org admins (non-owners) can only create/modify/revoke member invites.
DROP POLICY IF EXISTS rls_user_invites_all ON user_invites;
DROP POLICY IF EXISTS rls_user_invites_select ON user_invites;
CREATE POLICY rls_user_invites_select ON user_invites FOR SELECT
    USING (
        baoan_rls_actor_type() IN ('system', 'user')
        AND baoan_rls_is_org_admin()
    );
DROP POLICY IF EXISTS rls_user_invites_insert ON user_invites;
CREATE POLICY rls_user_invites_insert ON user_invites FOR INSERT
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    );
DROP POLICY IF EXISTS rls_user_invites_update ON user_invites;
CREATE POLICY rls_user_invites_update ON user_invites FOR UPDATE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    );
DROP POLICY IF EXISTS rls_user_invites_delete ON user_invites;
CREATE POLICY rls_user_invites_delete ON user_invites FOR DELETE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                baoan_rls_is_org_owner()
                OR (baoan_rls_is_org_admin() AND role = 'member')
            )
        )
    );

-- Harden project_members: only project owners (or org owners) may assign, modify, or remove project 'owner' rows.
DROP POLICY IF EXISTS rls_project_members_insert ON project_members;
CREATE POLICY rls_project_members_insert ON project_members FOR INSERT
    WITH CHECK (
        baoan_rls_is_system()
        OR baoan_rls_can_seed_project_owner(project_id, user_id)
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                (role = 'owner' AND baoan_rls_project_access(project_id, 'owner'))
                OR (role <> 'owner' AND baoan_rls_project_access(project_id, 'admin'))
            )
        )
    );

DROP POLICY IF EXISTS rls_project_members_update ON project_members;
CREATE POLICY rls_project_members_update ON project_members FOR UPDATE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                (role = 'owner' AND baoan_rls_project_access(project_id, 'owner'))
                OR (role <> 'owner' AND baoan_rls_project_access(project_id, 'admin'))
            )
        )
    )
    WITH CHECK (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                (role = 'owner' AND baoan_rls_project_access(project_id, 'owner'))
                OR (role <> 'owner' AND baoan_rls_project_access(project_id, 'admin'))
            )
        )
    );

DROP POLICY IF EXISTS rls_project_members_delete ON project_members;
CREATE POLICY rls_project_members_delete ON project_members FOR DELETE
    USING (
        baoan_rls_is_system()
        OR (
            baoan_rls_actor_type() = 'user'
            AND (
                (role = 'owner' AND baoan_rls_project_access(project_id, 'owner'))
                OR (role <> 'owner' AND baoan_rls_project_access(project_id, 'admin'))
            )
        )
    );
