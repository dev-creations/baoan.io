-- v0.4: Encrypted Radar webhook secrets (for strict GitHub X-Hub-Signature-256 HMAC verification)
-- and project_members backfill for project creators.

ALTER TABLE radar_sources
    ADD COLUMN IF NOT EXISTS encrypted_webhook_secret BYTEA,
    ADD COLUMN IF NOT EXISTS webhook_secret_nonce BYTEA;

INSERT INTO project_members(project_id, user_id, role)
SELECT id, created_by, 'admin'
FROM projects
WHERE created_by IS NOT NULL
ON CONFLICT (project_id, user_id) DO NOTHING;
