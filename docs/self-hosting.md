# Self-Hosting Baoan

This guide explains how to deploy, secure, back up, and operate Baoan in production.

Baoan runs as a single Go server binary (with the web UI embedded) and requires only **PostgreSQL 15+** — no Redis or external message broker is needed.

---

## Prerequisites

- **Docker** (24+) and **Docker Compose** (or a container platform such as Coolify, Kubernetes, Nomad, or Fly.io)
- **PostgreSQL 15+**
- A domain with **TLS/HTTPS** terminated by a reverse proxy (Traefik, Caddy, Nginx, or Cloudflare Tunnel)

---

## 1. Generate a Production Master Key

Baoan uses AES-256-GCM envelope encryption. Every project gets its own random 256-bit Data Encryption Key (DEK), which is encrypted with your root `BAOAN_MASTER_KEY`.

Generate a 32-byte (64 hex character) master key:

```bash
openssl rand -hex 32
```

> **Important backup rule:** Store `BAOAN_MASTER_KEY` **separately** from your PostgreSQL backups (for example, in your organization's password manager or offline recovery vault).
> - Without `BAOAN_MASTER_KEY`, encrypted secrets in a PostgreSQL backup cannot be decrypted.
> - Storing the master key inside the same backup bucket as PostgreSQL defeats encryption at rest.

---

## 2. Quick Start with Docker Compose

1. Copy the environment template and configure your secrets:

```bash
cp .env.example .env
```

Set at minimum:

```env
POSTGRES_PASSWORD=<strong-random-password>
BAOAN_MASTER_KEY=<64-hex-char-key-from-openssl>
BAOAN_COOKIE_SECURE=true
```

2. Start Baoan and PostgreSQL:

```bash
docker compose up -d
```

3. Open Baoan in your browser (`https://secrets.example.com` or `http://localhost:8080`) and create the first owner account using the setup screen.

---

## 3. Deploying Baoan on Coolify or Kubernetes

Baoan publishes **two minimal multi-arch Docker Hub images** on every release:
- **`devcreations/baoan`**: Distroless production server (~15 MB, non-root UID `65532`, zero shell, zero `git`, read-only rootfs compatible).
- **`devcreations/baoan-scanner`**: Isolated, zero-secret Radar Git scanner sidecar / Kubernetes Job image.

Use our copy-paste deployment recipes to get running in minutes:
- **[Coolify Deployment Recipe](recipes/coolify.md)** — Recommended individual Docker Image resources for **zero-downtime rolling updates** (`devcreations/baoan` + `devcreations/baoan-scanner` + PostgreSQL 19), plus an optional single-resource Compose quickstart (`deploy/coolify/docker-compose.yml`).
- **[Kubernetes Deployment Recipe](recipes/kubernetes.md)** — Complete Kustomize stack (`kubectl apply -k deploy/kubernetes/`) with PostgreSQL 19, `PodSecurity: restricted` ephemeral scanner Jobs, strict `NetworkPolicy` isolation, and optional gVisor/Kata `RuntimeClass`.

> **Note:** Keep Baoan's own bootstrap variables (`BAOAN_DATABASE_URL`, `BAOAN_MASTER_KEY`, and `BAOAN_SANDBOX_SIDECAR_TOKEN`) configured directly in Coolify/Kubernetes rather than synced from Baoan itself to avoid a circular dependency during restarts.

---

## 4. Environment Variable Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BAOAN_PORT` | `8080` | HTTP listen port for the web dashboard and REST API |
| `BAOAN_AGENT_PROXY_PORT` | `8443` | Listen port for the Agent Vault HTTP/HTTPS/MCP proxy |
| `BAOAN_DATABASE_URL` | — | PostgreSQL connection string (`postgres://...`) |
| `BAOAN_MASTER_KEY` | — | 32-byte root key (64 hex chars or base64) |
| `BAOAN_MASTER_KEY_FILE` | — | Alternative path to a file containing the root key |
| `BAOAN_DATA_DIR` | `./data` | Directory for Agent Vault CA files and local data |
| `BAOAN_COOKIE_SECURE` | `false` | Set `true` when served over HTTPS (strongly recommended in production) |
| `BAOAN_DISABLE_LOCAL_REGISTRATION` | `false` | Set `true` to disable local password registration (initial setup & invite acceptance) so new accounts must register via an SSO provider |
| `BAOAN_ALLOWED_ORIGINS` | *(empty)* | Optional comma-separated list of allowed CORS origins (default: same-origin only) |
| `BAOAN_TRUSTED_PROXIES` | *(empty)* | Optional comma-separated reverse proxy IPs/CIDRs trusted to supply `X-Forwarded-For` |
| `BAOAN_PUBLIC_URL` | *(inferred)* | Optional external base URL (e.g. `https://secrets.example.com`) used for SSO callbacks, invite/reset links, and email alert links |
| `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM` | `false` | Keep `false` in production to enforce SSRF protection against private/metadata IPs |
| `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM` | `false` | Set `true` only if Sync targets (e.g. Coolify/K8s) or Radar repos live on a private LAN/Docker network (cloud metadata IPs remain blocked) |
| `BAOAN_ADMIN_EMAIL` | — | Optional: auto-creates the initial owner account on an empty database |
| `BAOAN_ADMIN_PASSWORD` | — | Optional: password for `BAOAN_ADMIN_EMAIL` (min. 8 chars) |
| `BAOAN_GOOGLE_CLIENT_ID` / `BAOAN_GOOGLE_CLIENT_SECRET` | — | Optional Google SSO credentials (alternative to UI configuration) |
| `BAOAN_GITHUB_CLIENT_ID` / `BAOAN_GITHUB_CLIENT_SECRET` | — | Optional GitHub SSO credentials (`BAOAN_GITHUB_BASE_URL` for GitHub Enterprise) |
| `BAOAN_GITLAB_CLIENT_ID` / `BAOAN_GITLAB_CLIENT_SECRET` | — | Optional GitLab SSO credentials (`BAOAN_GITLAB_BASE_URL` for self-hosted GitLab) |
| `BAOAN_OIDC_ISSUER` / `BAOAN_OIDC_CLIENT_ID` / `BAOAN_OIDC_CLIENT_SECRET` | — | Optional custom OpenID Connect provider (`BAOAN_OIDC_REDIRECT_URL`, `BAOAN_OIDC_DISPLAY_NAME`) |
| `BAOAN_SMTP_HOST` / `BAOAN_SMTP_PORT` / `BAOAN_SMTP_FROM_EMAIL` | — | Optional outbound SMTP server (alternative to UI configuration under **Team → Email & Alerts**) |
| `BAOAN_SMTP_USERNAME` / `BAOAN_SMTP_PASSWORD` / `BAOAN_SMTP_TLS_MODE` | `starttls` | Optional SMTP credentials and TLS mode (`starttls`, `tls`, or `none`; `BAOAN_SMTP_SKIP_TLS_VERIFY=false`) |
| `BAOAN_SMTP_ALERT_RADAR` / `BAOAN_SMTP_ALERT_SYNC_FAILURE` | `true` | Enable/disable email alerts to admins & owners for Secret Scanning findings and sync failures (`BAOAN_SMTP_ALERT_EXTRA_RECIPIENTS` for extra addresses) |
| `BAOAN_SANDBOX_DRIVER` | `subprocess` | Switchable Radar remote repo scan runtime: `subprocess` (local dev), `sidecar` (VPS/Coolify), or `kubernetes` (ephemeral K8s Jobs) |
| `BAOAN_SANDBOX_SIDECAR_URL` / `BAOAN_SANDBOX_SIDECAR_TOKEN` | — | Internal URL (e.g. `http://baoan-scanner:8090`) and shared Bearer secret for `BAOAN_SANDBOX_DRIVER=sidecar` |
| `BAOAN_SANDBOX_K8S_NAMESPACE` / `BAOAN_SANDBOX_K8S_IMAGE` | `baoan-sandboxes` / `devcreations/baoan-scanner:latest` | Target namespace and scanner image for `BAOAN_SANDBOX_DRIVER=kubernetes` (`BAOAN_SANDBOX_K8S_RUNTIME_CLASS` for optional `gvisor`/`kata`) |

---

## 5. Reverse Proxy Examples

### Caddy

```caddyfile
secrets.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name secrets.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

> Make sure your reverse proxy forwards `X-Forwarded-For` accurately, as Baoan uses the client IP for login rate limiting and audit logging.

---

## 6. Securing the Agent Vault Proxy (`:8443`)

Baoan listens on two ports:
- **`8080`** — Web UI and REST API (safe to expose behind HTTPS reverse proxy)
- **`8443`** — Agent Vault MITM/MCP Forward Proxy

**Never expose port `8443` directly to the public internet.** Bind it to `127.0.0.1`, a private Docker network, or a private overlay network (Tailscale / WireGuard) reachable only by your agent sandboxes and CI runners.

---

## 7. Backups & Disaster Recovery

To back up Baoan cleanly, you need three things:

1. **PostgreSQL dump** (automated daily):
   ```bash
   pg_dump "$BAOAN_DATABASE_URL" | gzip > baoan-db-$(date +%F).sql.gz
   ```
2. **`BAOAN_MASTER_KEY`** stored in a **separate** secure location.
3. *(Optional)* `/data/baoan-agent-ca.crt` and `/data/baoan-agent-ca.key` if existing agent sandboxes already pin your Agent Vault CA certificate (otherwise a fresh CA is regenerated automatically on restore).

Database schema migrations run automatically on startup when upgrading Baoan to a newer version.

### Rotating `BAOAN_MASTER_KEY`

Because Baoan uses envelope encryption, rotating `BAOAN_MASTER_KEY` re-wraps all project Data Encryption Keys (DEKs), encrypted sync connections, Radar webhook secrets & repository tokens, SSO client secrets, user TOTP secrets, and SMTP credentials inside a single atomic PostgreSQL transaction — without modifying individual secret versions:

```bash
# 1. Stop running Baoan server instances so no writes occur during rotation
docker compose stop baoan

# 2. Generate a new 32-byte root key
NEW_KEY=$(openssl rand -hex 32)

# 3. Run atomic rotation (keeps BAOAN_MASTER_KEY as old key, rotates to BAOAN_NEW_MASTER_KEY)
docker compose run --rm -e BAOAN_NEW_MASTER_KEY="$NEW_KEY" baoan --rotate-master-key

# 4. Update BAOAN_MASTER_KEY in your .env / secret store to $NEW_KEY and restart
docker compose up -d baoan
```

If any record fails decryption with the current key, the transaction rolls back cleanly and no data is modified.

---

## 8. Configuring Single Sign-On (Google, GitHub, GitLab & Custom OIDC)

Baoan includes built-in Single Sign-On for **Google**, **GitHub** (including GitHub Enterprise Server), **GitLab** (including self-hosted GitLab), and **Custom OIDC** (Authentik, Keycloak, Okta, Entra ID).

SSO providers can be configured in two ways:
- **Web UI (no restart required):** Sign in as an organization **Owner** or **Admin**, open **Team → SSO Providers**, copy the displayed callback URL, and save the provider's Client ID and Client Secret (stored encrypted at rest with AES-256-GCM using `BAOAN_MASTER_KEY`).
- **Environment variables:** Set the provider's `BAOAN_*_CLIENT_ID` and `BAOAN_*_CLIENT_SECRET` variables (and optionally `BAOAN_PUBLIC_URL=https://secrets.example.com`) and restart Baoan. Environment variables take precedence over database settings.

### Callback URLs

| Provider | Callback URL | Required Scopes |
| :--- | :--- | :--- |
| Google | `https://secrets.example.com/api/v1/auth/sso/google/callback` | `openid`, `email`, `profile` |
| GitHub | `https://secrets.example.com/api/v1/auth/sso/github/callback` | `read:user`, `user:email` |
| GitLab | `https://secrets.example.com/api/v1/auth/sso/gitlab/callback` | `openid`, `profile`, `email` |
| Custom OIDC | `https://secrets.example.com/api/v1/auth/sso/oidc/callback` | `openid`, `email`, `profile` |

### Account Linking & Provisioning
- Enabled providers automatically appear on the **initial owner setup screen**, the sign-in screen, invite links, and under every user's **Profile** (`/profile`), where users can connect or disconnect SSO providers and manage their local password.
- The first account created on an empty database (including via Google, GitHub, GitLab, or Custom OIDC SSO) receives the organization **Owner** role; subsequent SSO logins are provisioned as **Member** (requiring a verified email from the identity provider) and can be assigned to projects under **Access & Audit → Members**.
- Set `BAOAN_DISABLE_LOCAL_REGISTRATION=true` to require SSO for initial owner setup and invitation acceptance (blocking `POST /api/v1/auth/setup` and password-based `POST /api/v1/auth/invite/{token}/accept` with HTTP `403`).
- Users cannot disconnect their last remaining sign-in method without first setting a local password or connecting another SSO provider.

---

## 9. Outbound Email (SMTP), Password Resets & Security Alerts

Baoan can send transactional emails and security notifications over any standard SMTP server (`STARTTLS` on port `587`, implicit `TLS`/`SMTPS` on port `465`, or an internal unencrypted relay).

Configure SMTP in either of two ways:
- **Web UI (no restart required):** Sign in as an organization **Owner** or **Admin**, open **Team → Email & Alerts**, enter your SMTP credentials (passwords are encrypted at rest with AES-256-GCM), choose which alerts are active, and click **Send test email** to verify delivery.
- **Environment variables:** Set `BAOAN_SMTP_HOST`, `BAOAN_SMTP_FROM_EMAIL` (and optional port, credentials, TLS mode, and alert toggles) plus `BAOAN_PUBLIC_URL=https://secrets.example.com` so links inside background alert emails point to your workspace.

### What Baoan Emails
- **Team invitations & account onboarding:** Optionally sends one-time invite links when inviting members, or a 24-hour password setup link when creating accounts manually (plaintext passwords are never emailed).
- **Self-service password resets:** Users can click **Forgot password?** on the sign-in screen to receive a single-use 1-hour reset link. Completing a reset immediately revokes all active browser sessions.
- **Secret Scanning alerts:** When Secret Scanning detects one or more **new** exposed credentials (via repository scan, webhook, inline scan, or CLI upload), Baoan sends a batched alert email with redacted previews only to organization owners/admins, project owners/admins, and any configured additional recipients.
- **Secret Sync failure alerts:** When a secret sync transitions into a failed state, admins and owners receive a single alert email (suppressed on repeated failures until the sync succeeds again).
