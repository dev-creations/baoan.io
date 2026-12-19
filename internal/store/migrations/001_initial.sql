-- Baoan (baoan.io) Initial PostgreSQL Schema
-- Covers Core Vault, Unlimited Sync Engine, Agent Vault, Radar Secret Scanning, and Job Queue.

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'member', -- admin | member
    oidc_sub      TEXT UNIQUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS projects (
    id            UUID PRIMARY KEY,
    slug          TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    encrypted_dek BYTEA NOT NULL,
    dek_nonce     BYTEA NOT NULL,
    key_version   INT NOT NULL DEFAULT 1,
    created_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS project_members (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'editor', -- admin | editor | viewer
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, user_id)
);

CREATE TABLE IF NOT EXISTS environments (
    id         UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    slug       TEXT NOT NULL,
    name       TEXT NOT NULL,
    position   INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_environments_project ON environments(project_id);

CREATE TABLE IF NOT EXISTS secrets (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id  UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    folder_path     TEXT NOT NULL DEFAULT '/',
    key             TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    current_version INT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, environment_id, folder_path, key)
);
CREATE INDEX IF NOT EXISTS idx_secrets_lookup ON secrets(project_id, environment_id, folder_path);

CREATE TABLE IF NOT EXISTS secret_versions (
    id          UUID PRIMARY KEY,
    secret_id   UUID NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version     INT NOT NULL,
    ciphertext  BYTEA NOT NULL,
    nonce       BYTEA NOT NULL,
    key_version INT NOT NULL DEFAULT 1,
    comment     TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (secret_id, version)
);
CREATE INDEX IF NOT EXISTS idx_secret_versions_secret ON secret_versions(secret_id, version DESC);

CREATE TABLE IF NOT EXISTS service_tokens (
    id                UUID PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    token_prefix      TEXT NOT NULL,
    token_hash        TEXT NOT NULL UNIQUE,
    scopes            JSONB NOT NULL DEFAULT '["secrets:read"]'::jsonb,
    environment_slugs JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    expires_at        TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    last_used_at      TIMESTAMPTZ,
    created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_service_tokens_project ON service_tokens(project_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            UUID PRIMARY KEY,
    actor_type    TEXT NOT NULL, -- user | service_token | system | agent
    actor_id      TEXT NOT NULL DEFAULT '',
    actor_label   TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id   TEXT NOT NULL DEFAULT '',
    project_id    UUID REFERENCES projects(id) ON DELETE SET NULL,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_project ON audit_logs(project_id, created_at DESC);

-- Phase 1: Unlimited Sync Engine
CREATE TABLE IF NOT EXISTS sync_connections (
    id               UUID PRIMARY KEY,
    project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    provider         TEXT NOT NULL, -- webhook | dotenv_file | github_actions | cloudflare_workers | vercel | kubernetes
    encrypted_config BYTEA NOT NULL,
    config_nonce     BYTEA NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sync_connections_project ON sync_connections(project_id);

CREATE TABLE IF NOT EXISTS secret_syncs (
    id             UUID PRIMARY KEY,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    folder_path    TEXT NOT NULL DEFAULT '/',
    connection_id  UUID NOT NULL REFERENCES sync_connections(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    target_config  JSONB NOT NULL DEFAULT '{}'::jsonb,
    auto_sync      BOOLEAN NOT NULL DEFAULT TRUE,
    delete_removed BOOLEAN NOT NULL DEFAULT FALSE,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    last_synced_at TIMESTAMPTZ,
    last_status    TEXT NOT NULL DEFAULT 'never', -- never | success | failed | running
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_secret_syncs_env ON secret_syncs(project_id, environment_id);

CREATE TABLE IF NOT EXISTS sync_runs (
    id            UUID PRIMARY KEY,
    sync_id       UUID NOT NULL REFERENCES secret_syncs(id) ON DELETE CASCADE,
    trigger       TEXT NOT NULL DEFAULT 'manual', -- manual | auto | drift
    status        TEXT NOT NULL DEFAULT 'running', -- running | success | failed
    added_count   INT NOT NULL DEFAULT 0,
    updated_count INT NOT NULL DEFAULT 0,
    deleted_count INT NOT NULL DEFAULT 0,
    diff_summary  JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT NOT NULL DEFAULT '',
    started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_sync_runs_sync ON sync_runs(sync_id, started_at DESC);

-- Postgres-native async job queue (no Redis required)
CREATE TABLE IF NOT EXISTS jobs (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL, -- sync.run | radar.scan_repo
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL DEFAULT 'pending', -- pending | running | completed | failed
    attempts     INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    run_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at    TIMESTAMPTZ,
    last_error   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_jobs_dequeue ON jobs(status, run_at) WHERE status = 'pending';

-- Phase 2: Agent Vault (Zero-Credential MITM + MCP Proxy)
CREATE TABLE IF NOT EXISTS agent_bundles (
    id             UUID PRIMARY KEY,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    folder_path    TEXT NOT NULL DEFAULT '/',
    name           TEXT NOT NULL,
    description    TEXT NOT NULL DEFAULT '',
    default_action TEXT NOT NULL DEFAULT 'deny', -- deny | passthrough
    rules          JSONB NOT NULL DEFAULT '[]'::jsonb,
    mcp_policy     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_bundles_project ON agent_bundles(project_id);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id           UUID PRIMARY KEY,
    bundle_id    UUID NOT NULL REFERENCES agent_bundles(id) ON DELETE CASCADE,
    label        TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    created_by   UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_bundle ON agent_sessions(bundle_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_audit_events (
    id                      UUID PRIMARY KEY,
    session_id              UUID REFERENCES agent_sessions(id) ON DELETE SET NULL,
    bundle_id               UUID NOT NULL REFERENCES agent_bundles(id) ON DELETE CASCADE,
    protocol                TEXT NOT NULL DEFAULT 'https', -- http | https | mcp
    method                  TEXT NOT NULL DEFAULT '',
    target_host             TEXT NOT NULL DEFAULT '',
    target_path             TEXT NOT NULL DEFAULT '',
    mcp_tool                TEXT NOT NULL DEFAULT '',
    decision                TEXT NOT NULL, -- injected | passthrough | blocked_host | blocked_ssrf | blocked_mcp
    status_code             INT NOT NULL DEFAULT 0,
    injected_secrets        JSONB NOT NULL DEFAULT '[]'::jsonb,
    redacted_response_count INT NOT NULL DEFAULT 0,
    latency_ms              INT NOT NULL DEFAULT 0,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_audit_bundle ON agent_audit_events(bundle_id, created_at DESC);

-- Phase 3: Radar (Secret Scanning)
CREATE TABLE IF NOT EXISTS radar_sources (
    id                  UUID PRIMARY KEY,
    project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    provider            TEXT NOT NULL DEFAULT 'github', -- github | gitlab | git_url | manual
    repo_url            TEXT NOT NULL DEFAULT '',
    branch              TEXT NOT NULL DEFAULT 'main',
    webhook_secret_hash TEXT NOT NULL DEFAULT '',
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    last_scanned_at     TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_radar_sources_project ON radar_sources(project_id);

CREATE TABLE IF NOT EXISTS radar_rules (
    id                UUID PRIMARY KEY,
    project_id        UUID REFERENCES projects(id) ON DELETE CASCADE,
    rule_id           TEXT NOT NULL,
    name              TEXT NOT NULL,
    pattern           TEXT NOT NULL,
    entropy_threshold DOUBLE PRECISION NOT NULL DEFAULT 0,
    severity          TEXT NOT NULL DEFAULT 'high', -- critical | high | medium | low
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, rule_id)
);

CREATE TABLE IF NOT EXISTS radar_findings (
    id                     UUID PRIMARY KEY,
    source_id              UUID REFERENCES radar_sources(id) ON DELETE SET NULL,
    project_id             UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    rule_id                TEXT NOT NULL,
    rule_name              TEXT NOT NULL DEFAULT '',
    severity               TEXT NOT NULL DEFAULT 'high',
    file_path              TEXT NOT NULL DEFAULT '',
    line_number            INT NOT NULL DEFAULT 0,
    commit_sha             TEXT NOT NULL DEFAULT '',
    author                 TEXT NOT NULL DEFAULT '',
    fingerprint            TEXT NOT NULL,
    match_preview_redacted TEXT NOT NULL DEFAULT '',
    status                 TEXT NOT NULL DEFAULT 'open', -- open | ignored | resolved
    resolved_by            TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_radar_findings_project ON radar_findings(project_id, status, created_at DESC);
