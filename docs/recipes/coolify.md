# Coolify Deployment Recipe

Baoan ships as **two minimal, hardened multi-arch Docker images**:

| Image | Base | Purpose |
| :--- | :--- | :--- |
| `<dockerhub-namespace>/baoan` | `distroless/static-debian12:nonroot` (~15 MB) | Control plane API, embedded web UI, sync worker, Agent Vault proxy. **No shell, no `git`, no package manager.** |
| `<dockerhub-namespace>/baoan-scanner` | `alpine:3.25` + `git` | Isolated, zero-secret Radar Git repository scanner sidecar. **No DB credentials, no `BAOAN_MASTER_KEY`, no `/data`.** |

You can deploy Baoan on Coolify either as a **single Docker Compose resource (recommended — fastest & cleanest)** or as **two separate Coolify apps** (if you want to run the scanner on a dedicated worker server).

---

## Option A: Single Coolify Docker Compose Stack (Recommended)

This is the easiest way on Coolify: PostgreSQL 19, `baoan`, and `baoan-scanner` run in one stack with an isolated internal Docker network and automatically generated internal secrets.

### 1. Create the Resource in Coolify
1. Open your Coolify project → **+ New Resource** → **Docker Compose** (or select your Git repo with Compose location `/deploy/coolify/docker-compose.yml`).
2. Paste the contents of [`deploy/coolify/docker-compose.yml`](../../deploy/coolify/docker-compose.yml).

### 2. Configure Environment Variables
In Coolify's **Environment Variables** tab, set:

| Variable | Value | Notes |
| :--- | :--- | :--- |
| `BAOAN_IMAGE` | `<dockerhub-namespace>/baoan:latest` | Or pin a release tag such as `:0.5.0` |
| `BAOAN_SCANNER_IMAGE` | `<dockerhub-namespace>/baoan-scanner:latest` | Match the same version tag as `BAOAN_IMAGE` |
| `BAOAN_MASTER_KEY` | Output of `openssl rand -hex 32` | **Back up separately from PostgreSQL backups!** |

Coolify automatically generates and shares:
- `SERVICE_PASSWORD_POSTGRES` (shared between `postgres` and `baoan`)
- `SERVICE_PASSWORD_64_SCANNER` (shared between `baoan` and `scanner` for authenticated internal `POST /scan` calls)

### 3. Assign Domain & Deploy
1. On the **`baoan`** service only, assign your HTTPS domain (for example `https://secrets.example.com:8080`).
2. Leave **no domain / no public ports** on `postgres` or `scanner`.
3. Click **Deploy**.
4. Open `https://secrets.example.com` and create your first administrator account.

### 4. Configure Backups
Enable scheduled S3 backups on the PostgreSQL volume/database and store `BAOAN_MASTER_KEY` in a separate password manager or offline vault.

---

## Option B: Two Separate Coolify Apps (or Dedicated Scanner Server)

Use this layout if you already manage PostgreSQL separately in Coolify or want to isolate `baoan-scanner` onto a separate VPS/server.

### 1. Deploy PostgreSQL
Create a **PostgreSQL 19** database resource in Coolify and copy its internal connection URL.

### 2. Deploy the Isolated Scanner App (`baoan-scanner`)
1. **+ New Resource → Docker Image** → `<dockerhub-namespace>/baoan-scanner:latest`.
2. **Networking:**
   - Do **not** assign a public domain or expose port `8090` publicly.
   - Enable **Connect to Predefined Network** (so `baoan` can reach it by container/service name, e.g. `http://baoan-scanner:8090`) — or put it behind a private Tailscale/WireGuard endpoint if hosted on a separate VPS.
   - Set **Ports Exposes** to `8090`.
3. **Environment Variables:**
   - `BAOAN_SCANNER_ADDR=:8090`
   - `BAOAN_SANDBOX_SIDECAR_TOKEN=<output of openssl rand -hex 32>`
   - `BAOAN_SCANNER_ALLOW_PRIVATE=false`
4. **Hardening (Recommended — Custom Docker Options in Coolify):**
   ```text
   --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,size=512m --pids-limit=64 --memory=512m --cpus=1.0
   ```
5. **Healthcheck:** Built into the image (`baoan-scanner -healthcheck`).

### 3. Deploy the Baoan Server App (`baoan`)
1. **+ New Resource → Docker Image** → `<dockerhub-namespace>/baoan:latest`.
2. **Networking:**
   - Assign your HTTPS domain (e.g. `https://secrets.example.com`) mapped to port **`8080`**.
   - **Never publicly expose port `8443`** (Agent Vault proxy).
   - Enable **Connect to Predefined Network** (same network as PostgreSQL and `baoan-scanner`).
3. **Persistent Storage:**
   - Add a persistent volume mounted at `/data`.
4. **Environment Variables:**

| Variable | Value |
| :--- | :--- |
| `BAOAN_PORT` | `8080` |
| `BAOAN_AGENT_PROXY_PORT` | `8443` |
| `BAOAN_DATA_DIR` | `/data` |
| `BAOAN_DATABASE_URL` | Internal PostgreSQL URL from Step 1 |
| `BAOAN_MASTER_KEY` | 64-hex-char key (`openssl rand -hex 32`) |
| `BAOAN_COOKIE_SECURE` | `true` |
| `BAOAN_SANDBOX_DRIVER` | `sidecar` |
| `BAOAN_SANDBOX_SIDECAR_URL` | `http://<scanner-service-name>:8090` |
| `BAOAN_SANDBOX_SIDECAR_TOKEN` | Exact same token as on `baoan-scanner` |
| `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM` | `false` |
| `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM` | `false` |

5. **Hardening (Custom Docker Options):**
   ```text
   --read-only --cap-drop=ALL --security-opt=no-new-privileges:true
   ```
6. **Deploy** — Baoan will log `Radar repo scan sandbox configured driver=sidecar`.

---

## Using Coolify Sync (Self-Management Warning)

When syncing application secrets from Baoan into other Coolify services:
- Keep Baoan's **own** bootstrap variables (`BAOAN_DATABASE_URL`, `BAOAN_MASTER_KEY`, `BAOAN_SANDBOX_SIDECAR_TOKEN`) directly in Coolify rather than synced by Baoan itself, so restarts never deadlock.
- If Coolify's API is only reachable over your private LAN/Docker network, set `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM=true` on `baoan` (cloud metadata endpoints remain blocked).
