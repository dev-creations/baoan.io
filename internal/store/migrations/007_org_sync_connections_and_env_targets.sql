-- Allow organization-wide (team-scoped) sync connections reusable across all projects
ALTER TABLE sync_connections
    ALTER COLUMN project_id DROP NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sync_connections_org
    ON sync_connections(created_at DESC)
    WHERE project_id IS NULL;

-- Allow multi-environment ("*" / all project environments) secret syncs
ALTER TABLE secret_syncs
    ALTER COLUMN environment_id DROP NOT NULL;

-- Store per-environment Coolify deployment targets (application/service UUIDs) on each project environment
ALTER TABLE environments
    ADD COLUMN IF NOT EXISTS coolify_targets JSONB NOT NULL DEFAULT '[]'::jsonb;
