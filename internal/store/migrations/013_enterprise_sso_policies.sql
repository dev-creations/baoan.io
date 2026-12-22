-- Enterprise SSO & Authentication Policies (organization-wide).

ALTER TABLE global_settings
    ADD COLUMN IF NOT EXISTS disable_local_registration BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS enforce_sso                BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS enforce_sso_allow_owner    BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS sso_auto_provision         BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS sso_allowed_domains        JSONB   NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS sso_role_mappings          JSONB   NOT NULL DEFAULT '[]'::jsonb;
