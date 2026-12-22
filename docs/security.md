# Security Architecture

This document summarizes Baoan's cryptographic model, access control architecture, and web hardening defaults.

---

## Encryption Model

Baoan uses two-tier **AES-256-GCM envelope encryption**:

```text
BAOAN_MASTER_KEY (32 bytes)
  └── Encrypts per-project DEK (32 random bytes, AES-256-GCM + AAD)
        └── Encrypts each secret version (AES-256-GCM + random 12-byte nonce + AAD)
```

- **Authenticated Associated Data (AAD):**
  - Every project DEK is bound to `baoan:project-dek:<project_id>:v<key_version>`.
  - Every secret version ciphertext is bound to `baoan:secret:<project_id>:<env_id>:<key>:v<version>`.
  - Every encrypted sync connection credential is bound to `baoan:sync-conn:<project_id>:<connection_id>`.
  - Every encrypted secret-scanning webhook secret is bound to `baoan:radar-webhook:<project_id>:<source_id>`.
  - Every encrypted secret-scanning private-repository access token is bound to `baoan:radar-token:<project_id>:<source_id>`.
  - Every encrypted SSO provider client secret is bound to `baoan:sso-provider:<provider>`.
  - Every encrypted user TOTP secret is bound to `baoan:user-totp:<user_id>`.
  - Every encrypted SMTP server password is bound to `baoan:smtp-settings:default`.
  - AAD binding prevents ciphertext substitution or cross-project/cross-environment replay at the database layer.
- **Unique nonces:** A cryptographically random 96-bit nonce (`crypto/rand`) is generated for every encryption operation.

---

## Authentication & Token Hygiene

- **Passwords:** Hashed using **Argon2id** (`m=65536`, `t=3`, `p=1`, 16-byte random salt) and verified in constant time. Changing a password automatically invalidates all other active sessions for that account.
- **Sessions & Tokens:** Browser sessions (`bn_sess_...`), project service tokens (`bn_live_...`), and Agent Vault session tokens (`bn_ag_...`) are generated with 256 bits of entropy. Only their **SHA-256 digest** is persisted in PostgreSQL — plaintext tokens are shown once at creation time.
- **Two-Factor Authentication (2FA / TOTP):** Users can enable RFC 6238 TOTP (6-digit SHA-1 authenticator apps with offline QR SVG enrollment) and 8 single-use SHA-256-hashed recovery codes under **Profile** (`/profile`). TOTP secrets are encrypted at rest with `BAOAN_MASTER_KEY`, codes are protected against 30-second step replay, and password login enforces an HMAC-signed short-lived MFA challenge before issuing a session.
- **Active Sessions, Invitations & Password Resets:** Users can inspect and revoke active browser sessions (individually or all other devices) in **Profile**. Admins and owners can issue single-use expiring team invite links (and optionally email them via SMTP), and users can self-service reset forgotten passwords via single-use 1-hour SHA-256-hashed reset tokens (`bn_rst_...`). Password reset endpoints enforce constant-behavior anti-enumeration responses, never persist plaintext reset links in the background job queue, revoke all active browser sessions on completion, and require signing in fresh (preserving 2FA enforcement).
- **Authentication Rate Limiting:** `/api/v1/auth/login`, `/api/v1/auth/login/totp`, `/api/v1/auth/setup`, `/api/v1/auth/invite/*`, `/api/v1/auth/forgot-password`, and `/api/v1/auth/reset-password/*` enforce a sliding-window per-IP rate limit (10 requests per 5 minutes) and return HTTP `429 Too Many Requests` with `Retry-After`.
- **SSO Hardening (Google, GitHub, GitLab, Custom OIDC):** OAuth2/OIDC callbacks validate an HMAC-SHA256-signed HttpOnly state cookie bound to the provider, flow mode (`login` vs `link`), target user ID, and PKCE S256 verifier. Email-based linking and provisioning strictly require verified emails from the identity provider, SSO can bootstrap the very first organization **Owner** account on an empty database, and setting `BAOAN_DISABLE_LOCAL_REGISTRATION=true` enforces SSO-only registration across initial setup and team invitations. Users cannot disconnect their last sign-in method without setting a password or linking another provider.

---

## Role-Based Access Control (RBAC)

### Organization Roles
- **Owner:** Full organization control, including managing **Owner** and **Admin** accounts and **SSO Providers** in **Team**, reading global audit logs, and break-glass **Owner** privileges across all projects (ensuring projects can never become orphaned). The first account created during setup (or via initial SSO login) receives the **Owner** role. The last organization owner cannot be demoted or deleted.
- **Admin:** Sees all projects with at least project **Admin** access (or **Owner** on projects they created or were explicitly granted ownership of), reads global audit logs, configures **SSO Providers**, and manages **Member** accounts in **Team**. Cannot assign or modify **Owner**/**Admin** organization roles and cannot delete projects unless explicitly a project owner.
- **Member:** Accesses only projects they are explicitly assigned to under **Project → Access**.

### Project Roles
| Capability | Viewer | Editor | Admin | Owner |
| :--- | :---: | :---: | :---: | :---: |
| View & export secrets, version history, audit logs | Yes | Yes | Yes | Yes |
| Create, edit, import, delete, and roll back secrets | — | Yes | Yes | Yes |
| Run existing syncs, issue/revoke Agent Vault sessions, triage findings | — | Yes | Yes | Yes |
| Create/delete sync connections & syncs, Agent policies, Radar sources/rules | — | — | Yes | Yes |
| Manage service tokens and non-owner project members (`viewer`, `editor`, `admin`) | — | — | Yes | Yes |
| Grant, change, or revoke project **Owner** membership | — | — | — | Yes |
| Permanently delete the project | — | — | — | Yes |

Project creators automatically receive the **Owner** role on the project. To prevent orphaned projects, the last explicit project owner cannot be demoted or removed until another owner is assigned.

### Service Token Scopes
Machine tokens are scoped to a single project, optional environment list, optional expiration date, and explicit scopes (`secrets:read`, `secrets:write`, `syncs:manage`, `agent:manage`, `radar:manage`, `audit:read`). Service tokens can never delete projects or manage user memberships.

---

## Database-Level Isolation (PostgreSQL Row-Level Security)

As defense-in-depth beneath the application layer, Baoan enforces **PostgreSQL Row-Level Security (`ENABLE ROW LEVEL SECURITY`)** across all 28 application tables:

- **Unprivileged Application Role:** Authenticated API, MCP, and Agent Vault queries run through a dedicated `NOSUPERUSER NOBYPASSRLS` non-owner PostgreSQL role (`baoan_app`), separate from the migration/worker connection pool.
  - On self-hosted PostgreSQL instances where the primary database user has `CREATEROLE` or `SUPERUSER`, Baoan automatically provisions and connects as `baoan_app` with zero manual setup.
  - On restricted managed PostgreSQL providers (such as AWS RDS, Cloud SQL, or Neon where the primary role is not a superuser and lacks `CREATEROLE`), configure `BAOAN_APP_DATABASE_URL` pointing to a pre-created `NOSUPERUSER NOBYPASSRLS` role (not a member of the table owner role) with DML grants on the application tables. Baoan verifies at startup that the app role cannot bypass RLS.
  - Live enforcement status is reported via `"rls_enforced": true` on `GET /api/v1/health`.
- **HMAC-SHA256 Signed Session Context:** Before executing authenticated queries, Baoan signs the verified caller context (`actor_type`, `user_id`, `user_role`, `project_id`, `project_ids`, `envs`, `scopes`, `exp`) with a 256-bit secret stored in `_baoan_rls_config` (inaccessible to `baoan_app`) and binds it to the transaction via `SET LOCAL baoan.ctx`. `SECURITY DEFINER` SQL helpers verify the HMAC-SHA256 signature and expiration inside PostgreSQL and fail closed to `anonymous` (0 rows visible) on any missing, forged, tampered, or expired context.
- **Database-Enforced Zero-Secret-Read for MCP:** `secret_versions` `SELECT` policies explicitly deny `actor_type = 'mcp_token'` — even for MCP tokens owned by an organization Owner. MCP key listings and cross-environment drift checks read metadata (`secrets.value_hash`) without ever touching `secret_versions`.
- **Audit Immutability & Personal Credential Isolation:** `audit_logs` is append-only for all non-system actors (`UPDATE`/`DELETE` affect 0 rows even for organization owners), and personal credentials (`sessions`, `mcp_tokens`, `user_identities`, `user_recovery_codes`) are strictly isolated to `user_id = baoan_rls_user_id()`.

---

## Web & Network Hardening

- **Strict Same-Origin CORS by default:** Cross-origin credentialed requests are rejected unless the requesting origin is explicitly listed in `BAOAN_ALLOWED_ORIGINS`.
- **Security Headers:** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and a restrictive `Content-Security-Policy`.
- **Signed Webhooks:** GitHub webhooks require valid `X-Hub-Signature-256` HMAC-SHA256 verification; GitLab webhooks require constant-time `X-Gitlab-Token` verification.
- **SSRF Protection:** The Agent Vault proxy resolves target DNS and validates the resolved IP at the socket dialer (`net.Dialer.Control`) before opening TCP connections, blocking loopback, private networks, and cloud metadata endpoints (`169.254.169.254`) against DNS rebinding.

---

## Reporting Vulnerabilities

If you discover a security issue, please report it privately to the maintainers via GitHub Security Advisories on the repository rather than opening a public issue.
