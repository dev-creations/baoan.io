-- Build vs. Runtime classification for secrets and per-sync secret scope filtering.

ALTER TABLE secrets
    ADD COLUMN IF NOT EXISTS usage_scope TEXT NOT NULL DEFAULT 'runtime';

ALTER TABLE secret_syncs
    ADD COLUMN IF NOT EXISTS secret_scope TEXT NOT NULL DEFAULT 'all';
