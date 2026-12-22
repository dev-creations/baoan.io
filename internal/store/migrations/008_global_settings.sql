-- Global workspace settings (e.g. default environments created for new projects).

CREATE TABLE IF NOT EXISTS global_settings (
    id                   TEXT PRIMARY KEY,
    default_environments JSONB NOT NULL DEFAULT '[{"slug":"development","name":"Development"},{"slug":"staging","name":"Staging"},{"slug":"production","name":"Production"}]'::jsonb,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
