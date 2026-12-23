# Coolify Deployment Recipe

Baoan ships as **two minimal, hardened multi-arch Docker Hub images**:

| Image | Base | Purpose |
| :--- | :--- | :--- |
| `devcreations/baoan` | `distroless/static-debian12:nonroot` (~18 MB) | Control plane API, embedded web UI, sync worker, SMTP/alerts, Agent Vault proxy. **No shell, no `git`, no `curl`/`wget`.** |
| `devcreations/baoan-scanner` | `alpine:3.25` + `git` | Isolated, zero-secret Radar Git repository scanner sidecar (supports public & private repos). **No DB credentials, no `BAOAN_MASTER_KEY`, no `/data`.** |

For production on Coolify, deploy **Option A (Individual Docker Image Resources)** for **zero-downtime rolling updates**. Use **Option B (Docker Compose Stack)** only if you prefer a single-resource quickstart without rolling updates.

---

## Option A: Individual Coolify Resources (Recommended — Zero-Downtime Rolling Updates)

Each service is deployed as its own Coolify resource so Coolify can perform healthcheck-gated rolling updates (start new container → wait until `healthy` → switch proxy traffic → stop old container).

> **Why Baoan is rolling-update safe:**
> - Both images ship with a built-in exec `HEALTHCHECK` (`baoan-server -healthcheck` / `baoan-scanner -healthcheck`).
> - Database migrations are idempotent and the PostgreSQL job queue uses `FOR UPDATE SKIP LOCKED`, so overlapping containers never duplicate background jobs.
> - With `BAOAN_MASTER_KEY` configured as an environment variable, `/data` only stores the Agent Vault Root CA certificate and optional file-sync outputs.

### 1. Generate Bootstrap Secrets Locally

Generate two separate 32-byte hex keys:

```bash
# 1. Root Master Key (store separately from DB backups in your password manager!)
openssl rand -hex 32

# 2. Internal shared secret between baoan and baoan-scanner
openssl rand -hex 32
```

### 2. Deploy PostgreSQL 19

1. Open your Coolify project → **+ New Resource → Database → PostgreSQL**.
2. Configure:
   - **Image:** `postgres:19-alpine`
   - **Database Name:** `baoan`
   - **Username:** `baoan`
   - **Publicly Accessible:** leave **OFF**.
3. Click **Start** and copy the **Postgres URL (internal)** (e.g. `postgres://baoan:<password>@<pg-uuid>:5432/baoan`).
4. Under **Backups**, configure scheduled S3 database backups. Keep `BAOAN_MASTER_KEY` backed up **separately**.

### 3. Deploy the Isolated Scanner App (`devcreations/baoan-scanner`)

Create a dedicated Standalone Docker **Destination** (e.g. `baoan`) on your Coolify server so `baoan`, `baoan-scanner`, and PostgreSQL share an isolated Docker network.

1. **+ New Resource → Docker Image**:
   - **Image Name:** `devcreations/baoan-scanner`
   - **Image Tag:** `latest` *(or a pinned release tag such as `0.16.0`)*
2. **Configuration → General:**
   - **Domains:** leave **EMPTY** (never expose the scanner publicly).
   - **Ports Exposes:** `8090`
   - **Ports Mappings:** leave **EMPTY**
   - **Custom Docker Options:**
     ```text
     --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,size=512m,mode=1777 --pids-limit=64
     ```
   - *Important:*
     - Keep `mode=1777` on `--tmpfs /tmp:...`. The scanner runs as non-root UID `65532` on a read-only rootfs and creates temporary clone directories under `/tmp`. Omitting `mode=1777` can mount `/tmp` owned by `root` without write permissions for UID `65532` (e.g. `2755`), causing scans to fail with `sandbox sidecar scan failed: mkdir /tmp/baoan-radar-...: permission denied`.
     - Do **not** pass `--network-alias`, `--memory`, or `--cpus` in Custom Docker Options — Coolify v4 ignores those flags and configures them under **Resource Limits** and **Advanced → Container naming** instead.
3. **Configuration → Resource Limits:**
   - **Number of CPUs:** `1`
   - **Memory Limit:** `512M`
4. **Configuration → Advanced → Container naming:**
   - Select **Consistent name** and set **Custom container name** to `baoan-scanner` so `http://baoan-scanner:8090` stays stable across redeploys on the shared destination network. *(Individual Docker Image resources on the same Coolify Destination already share its Docker network; **Connect to Predefined Network** is only needed for Docker Compose stacks.)*
5. **Configuration → Healthcheck:**
   - Leave Coolify's dashboard HTTP healthcheck **DISABLED**.
   - *Important:* Coolify's dashboard healthcheck runs `curl`/`wget` inside the container, which are intentionally omitted from both Baoan images. Leaving it disabled lets Coolify automatically use the image's built-in `HEALTHCHECK CMD ["/usr/local/bin/baoan-scanner", "-healthcheck"]`.
6. **Environment Variables:**

| Variable | Value |
| :--- | :--- |
| `BAOAN_SCANNER_ADDR` | `:8090` |
| `BAOAN_SANDBOX_SIDECAR_TOKEN` | Your 2nd generated hex key from Step 1 |
| `BAOAN_SCANNER_ALLOW_PRIVATE` | `false` *(set `true` only to scan private LAN/internal Git servers)* |

7. Click **Deploy** and confirm the status becomes `Running (healthy)`.

### 4. Deploy the Baoan Server App (`devcreations/baoan`)

1. **+ New Resource → Docker Image**:
   - **Destination:** same Coolify Destination as `baoan-scanner` (and PostgreSQL, if hosted in Coolify)
   - **Image Name:** `devcreations/baoan`
   - **Image Tag:** `latest` *(match the same tag as `devcreations/baoan-scanner`)*
2. **Configuration → General:**
   - **Domains:** `https://secrets.example.com` *(or leave empty if routing exclusively through a private Cloudflare Tunnel / WireGuard host port)*
   - **Ports Exposes:** `8080`
   - **Ports Mappings:** leave **EMPTY** *(never expose Agent Vault proxy port `8443` publicly — if agents connect over a private WireGuard/Tailscale interface, bind explicitly to the VPN IP such as `<vpn-ip>:8443:8443`)*.
   - **Custom Docker Options:**
     ```text
     --read-only --cap-drop=ALL --security-opt=no-new-privileges:true
     ```
     *(If connecting to an external PostgreSQL cluster via a host gateway alias, append `--add-host=<db-host>:<gateway-ip>`.)*
3. **Configuration → Storages → + Add → Volume Mount:**
   - **Name:** `baoan-data`
   - **Destination Path:** `/data`
4. **Configuration → Healthcheck:**
   - Leave Coolify's dashboard HTTP healthcheck **DISABLED**.
   - `devcreations/baoan` is **distroless** (no shell, no `curl`, no `wget`). Coolify automatically honors the built-in `HEALTHCHECK CMD ["/usr/local/bin/baoan-server", "-healthcheck"]` (which probes `/api/v1/health` including the PostgreSQL ping) for zero-downtime rolling updates.
5. **Environment Variables:**

| Variable | Value | Notes |
| :--- | :--- | :--- |
| `BAOAN_PORT` | `8080` | Web UI & REST API |
| `BAOAN_AGENT_PROXY_PORT` | `8443` | Internal Agent Vault proxy |
| `BAOAN_DATA_DIR` | `/data` | Persistent volume mount |
| `BAOAN_PUBLIC_URL` | `https://secrets.example.com` | Required for SSO callbacks, team invites, password resets, and alert email links |
| `BAOAN_DATABASE_URL` | Internal Postgres URL from Step 2 | e.g. `postgres://baoan:...@<pg-uuid>:5432/baoan?sslmode=disable` |
| `BAOAN_MASTER_KEY` | Your 1st generated hex key from Step 1 | **Back up separately from PostgreSQL backups!** |
| `BAOAN_COOKIE_SECURE` | `true` | Required over HTTPS |
| `BAOAN_TRUSTED_PROXIES` | `10.0.0.0/8,172.16.0.0/12` | Preserves real client IPs behind Coolify's proxy for auth rate limiting and active browser sessions |
| `BAOAN_SANDBOX_DRIVER` | `sidecar` | Delegates Radar Git scans to `baoan-scanner` |
| `BAOAN_SANDBOX_SIDECAR_URL` | `http://baoan-scanner:8090` | Uses the consistent custom container name from Step 3 |
| `BAOAN_SANDBOX_SIDECAR_TOKEN` | Your 2nd generated hex key from Step 1 | Must match `baoan-scanner` |
| `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM` | `false` | Keeps SSRF protection active |
| `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM` | `false` | Set `true` only if Coolify's API or sync targets live on a private LAN/Docker IP |
| `BAOAN_DISABLE_LOCAL_REGISTRATION` | `false` *(optional)* | Set `true` (alongside e.g. `BAOAN_GOOGLE_CLIENT_ID` / `BAOAN_GOOGLE_CLIENT_SECRET`) to require SSO for initial owner setup and invite acceptance |

6. Click **Deploy** and verify in logs:
   - `PostgreSQL Row-Level Security status rls_enforced=true app_role=baoan_app`
   - `Radar repo scan sandbox configured driver=sidecar`
   - `Baoan Agent Vault MITM/MCP Proxy listening addr=:8443`
   - `Baoan Server (API + Dashboard) listening addr=:8080`

### 5. First-Time Workspace Setup

1. Open `https://secrets.example.com` and create the first account — it automatically receives the organization **`owner`** role.
2. **Enable 2FA (TOTP):** Click your profile in the bottom-left sidebar → enable 2FA and store the recovery codes safely.
3. **Configure SMTP & Security Alerts (optional, no restart required):** Open **Global → Team → Email & Alerts**, enter your SMTP credentials, and click **Send test email**. This enables invite emails, self-service password resets, and automated alerts for new Radar findings and failed syncs.
4. **Configure SSO (optional, no restart required):** Open **Global → Team → SSO Providers** to enable **Google**, **GitHub**, **GitLab**, **Microsoft Entra ID**, or **Custom OIDC**. Redirect / Callback URLs:
   - `https://secrets.example.com/api/v1/auth/sso/google/callback`
   - `https://secrets.example.com/api/v1/auth/sso/github/callback`
   - `https://secrets.example.com/api/v1/auth/sso/gitlab/callback`
   - `https://secrets.example.com/api/v1/auth/sso/entra/callback`
   - `https://secrets.example.com/api/v1/auth/sso/oidc/callback`

---

## Option B: Single Coolify Docker Compose Stack (Quickstart, Non-Rolling)

If you prefer a single-resource quickstart and do not need Coolify's zero-downtime rolling updates:

1. In Coolify: **+ New Resource → Docker Compose** and paste [`deploy/coolify/docker-compose.yml`](../../deploy/coolify/docker-compose.yml) (or point Coolify at `/deploy/coolify/docker-compose.yml`).
2. Set `BAOAN_MASTER_KEY` (`openssl rand -hex 32`) in **Environment Variables** (Coolify auto-generates `SERVICE_PASSWORD_POSTGRES` and `SERVICE_PASSWORD_64_SCANNER`).
3. Assign your HTTPS domain only to the **`baoan`** service (`https://secrets.example.com:8080`) and leave no domains/ports on `postgres` or `scanner`.
4. Verify `BAOAN_PUBLIC_URL` resolves to `https://secrets.example.com` (without `:8080`) and click **Deploy**.

---

## Operations: Coolify Sync & Master-Key Rotation

- **Coolify Sync Self-Management Rule:** When syncing secrets from Baoan to other Coolify apps, keep Baoan's **own** bootstrap variables (`BAOAN_DATABASE_URL`, `BAOAN_MASTER_KEY`, `BAOAN_SANDBOX_SIDECAR_TOKEN`) directly in Coolify rather than synced by Baoan itself so restarts never deadlock.
- **Rotating `BAOAN_MASTER_KEY`:** Stop `baoan`, run a one-shot container on the same Docker network with your current `BAOAN_DATABASE_URL`, current `BAOAN_MASTER_KEY`, and `BAOAN_NEW_MASTER_KEY=<new-64-hex-key>` passing `--rotate-master-key`, then update `BAOAN_MASTER_KEY` in Coolify and start `baoan` again. See [Self-Hosting Guide → Rotating `BAOAN_MASTER_KEY`](../self-hosting.md#rotating-baoan_master_key).
