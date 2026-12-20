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
  - AAD binding prevents ciphertext substitution or cross-project/cross-environment replay at the database layer.
- **Unique nonces:** A cryptographically random 96-bit nonce (`crypto/rand`) is generated for every encryption operation.

---

## Authentication & Token Hygiene

- **Passwords:** Hashed using **Argon2id** (`m=65536`, `t=3`, `p=1`, 16-byte random salt) and verified in constant time. Changing a password automatically invalidates all other active sessions for that account.
- **Sessions & Tokens:** Browser sessions (`bn_sess_...`), project service tokens (`bn_live_...`), and Agent Vault session tokens (`bn_ag_...`) are generated with 256 bits of entropy. Only their **SHA-256 digest** is persisted in PostgreSQL — plaintext tokens are shown once at creation time.
- **Authentication Rate Limiting:** `/api/v1/auth/login` and `/api/v1/auth/setup` enforce a sliding-window per-IP rate limit (10 requests per 5 minutes) and return HTTP `429 Too Many Requests` with `Retry-After`.

---

## Role-Based Access Control (RBAC)

### Organization Roles
- **Admin:** Full access to all projects, organization user management (**Team**), and global audit logs.
- **Member:** Accesses only projects they are explicitly assigned to under **Access & Audit → Members**.

### Project Roles
| Capability | Viewer | Editor | Admin |
| :--- | :---: | :---: | :---: |
| View & export secrets, version history, audit logs | Yes | Yes | Yes |
| Create, edit, import, delete, and roll back secrets | — | Yes | Yes |
| Run existing syncs, issue/revoke Agent Vault sessions, triage findings | — | Yes | Yes |
| Create/delete sync connections & syncs, Agent policies, Radar sources/rules | — | — | Yes |
| Manage service tokens, project members, and delete project | — | — | Yes |

### Service Token Scopes
Machine tokens are scoped to a single project, optional environment list, optional expiration date, and explicit scopes (`secrets:read`, `secrets:write`, `syncs:manage`, `agent:manage`, `radar:manage`).

---

## Web & Network Hardening

- **Strict Same-Origin CORS by default:** Cross-origin credentialed requests are rejected unless the requesting origin is explicitly listed in `BAOAN_ALLOWED_ORIGINS`.
- **Security Headers:** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and a restrictive `Content-Security-Policy`.
- **Signed Webhooks:** GitHub webhooks require valid `X-Hub-Signature-256` HMAC-SHA256 verification; GitLab webhooks require constant-time `X-Gitlab-Token` verification.
- **SSRF Protection:** The Agent Vault proxy resolves target DNS and validates the resolved IP at the socket dialer (`net.Dialer.Control`) before opening TCP connections, blocking loopback, private networks, and cloud metadata endpoints (`169.254.169.254`) against DNS rebinding.

---

## Reporting Vulnerabilities

If you discover a security issue, please report it privately to the maintainers via GitHub Security Advisories on the repository rather than opening a public issue.
