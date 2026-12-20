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

3. Open Baoan in your browser (`https://secrets.example.com` or `http://localhost:8080`) and create the first administrator account using the setup screen.

---

## 3. Deploying Baoan on Coolify

Baoan can be hosted directly on Coolify alongside the applications it manages (either using the pre-built multi-arch Docker Hub image or building directly from the Git repository):

1. **Create a PostgreSQL Database** in your Coolify project (PostgreSQL 19 recommended) and copy its internal connection URL.
2. **Create a New Resource** in Coolify:
   - **Option A (Docker Image — fastest):** Select **Docker Image** and enter your published Docker Hub image (for example `<dockerhub-org>/baoan:latest` or a pinned release tag like `:0.4.0`).
   - **Option B (Build from Git):** Point to the Baoan Git repository with build pack set to **Dockerfile** (default target `production`).
3. **Configure Networking:**
   - Assign your HTTPS domain (e.g., `https://secrets.example.com`) and map Coolify's HTTP port to `8080`.
   - **Do not publicly expose port `8443`** (the Agent Vault proxy). Keep `8443` accessible only on your private Docker network, Tailscale, or internal VPN.
4. **Add Persistent Storage:**
   - Mount a persistent volume to `/data` (stores the Agent Vault Root CA certificate and key).
5. **Set Environment Variables** in Coolify:

| Variable | Value |
| :--- | :--- |
| `BAOAN_DATABASE_URL` | Internal PostgreSQL connection string from Step 1 |
| `BAOAN_MASTER_KEY` | 64-character hex key (`openssl rand -hex 32`) |
| `BAOAN_COOKIE_SECURE` | `true` |
| `BAOAN_DATA_DIR` | `/data` |
| `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM` | `false` (default; prevents SSRF against internal IPs) |

6. **Enable PostgreSQL Backups:** Configure Coolify's scheduled S3 database backups on the Baoan PostgreSQL resource. Keep `BAOAN_MASTER_KEY` backed up separately.
7. **Deploy** and open `https://secrets.example.com` to create your initial administrator account.

> **Note:** Keep Baoan's own bootstrap variables (`BAOAN_DATABASE_URL` and `BAOAN_MASTER_KEY`) configured directly in Coolify rather than synced from Baoan itself to avoid a circular dependency during restarts.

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
| `BAOAN_ALLOWED_ORIGINS` | *(empty)* | Optional comma-separated list of allowed CORS origins (default: same-origin only) |
| `BAOAN_TRUSTED_PROXIES` | *(empty)* | Optional comma-separated reverse proxy IPs/CIDRs trusted to supply `X-Forwarded-For` |
| `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM` | `false` | Keep `false` in production to enforce SSRF protection against private/metadata IPs |
| `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM` | `false` | Set `true` only if Sync targets (e.g. Coolify/K8s) or Radar repos live on a private LAN/Docker network (cloud metadata IPs remain blocked) |
| `BAOAN_ADMIN_EMAIL` | — | Optional: auto-creates the initial admin account on an empty database |
| `BAOAN_ADMIN_PASSWORD` | — | Optional: password for `BAOAN_ADMIN_EMAIL` (min. 8 chars) |
| `BAOAN_OIDC_ISSUER` | — | Optional OIDC issuer URL (e.g. Authentik, Keycloak, Google, Okta) |
| `BAOAN_OIDC_CLIENT_ID` | — | OIDC client ID |
| `BAOAN_OIDC_CLIENT_SECRET` | — | OIDC client secret |
| `BAOAN_OIDC_REDIRECT_URL` | — | OIDC callback URL (`https://secrets.example.com/api/v1/auth/oidc/callback`) |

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

---

## 8. Configuring OIDC Single Sign-On

Baoan supports standard OpenID Connect discovery (`/.well-known/openid-configuration`) with providers such as Authentik, Keycloak, Okta, Google Workspace, and Azure AD / Entra ID.

1. Register an OIDC application in your identity provider with redirect URI:
   ```text
   https://secrets.example.com/api/v1/auth/oidc/callback
   ```
2. Grant the `openid`, `email`, and `profile` scopes.
3. Set `BAOAN_OIDC_ISSUER`, `BAOAN_OIDC_CLIENT_ID`, `BAOAN_OIDC_CLIENT_SECRET`, and `BAOAN_OIDC_REDIRECT_URL`, then restart Baoan.
4. A **Continue with SSO** button appears automatically on the sign-in screen. The first account created receives the organization `admin` role; subsequent users are provisioned as `member` and can be assigned to projects under **Access & Audit → Members**.
