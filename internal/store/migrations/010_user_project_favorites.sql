-- Per-user favorite/pinned projects for fast navigation across large workspaces.

CREATE TABLE IF NOT EXISTS user_project_favorites (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, project_id)
);

CREATE INDEX IF NOT EXISTS idx_user_project_favorites_user
    ON user_project_favorites(user_id, created_at DESC);
