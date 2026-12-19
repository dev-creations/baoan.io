# Baoan (`baoan.io`)

**Self-hosted, 100% MIT open-source Secret Management, Unlimited Secret Syncs, AI Agent Vault (MITM/MCP Proxy), and Radar Secret Scanning — with zero paywalls and zero sync limits.**

Built as a single Go server binary with an embedded React dashboard and PostgreSQL-native job queue (no Redis required).

---

## Features (Phases 1–3 Implemented)

### Phase 1 — Core Secret Vault & Unlimited Sync Engine
- **Envelope Encryption (`AES-256-GCM`)**: Master key wraps a dedicated 256-bit DEK per project; every secret version is encrypted with a unique random nonce and strict AAD binding (`project_id + env_id + key + version`).
- **Projects, Environments & Folders**: Unlimited projects, custom environments, nested folders, full secret version history, and 1-click rollback.
- **Bulk Import & Export**: Import directly from `.env`, flat JSON, or **Infisical JSON exports**; export as `.env`, JSON, or YAML.
- **Unlimited Secret Syncs (`∞`)**: Zero 10-sync limits. Includes encrypted provider connections, dry-run diffs, automatic background sync on secret changes (Postgres `SKIP LOCKED` queue), and run history for:
  - **HTTP Webhooks** (HMAC-SHA256 `X-Baoan-Signature`)
  - **Local / Volume `.env`, JSON, YAML files** (atomic write, `0600`)
  - **GitHub Actions Secrets** (NaCl SealedBox encryption)
  - **Cloudflare Workers Secrets**
  - **Vercel Environment Variables**
  - **Kubernetes Secrets**
- **Free Auth & RBAC**: Local Argon2id login, scoped Service Tokens (`bn_live_...`), **free OIDC SSO** (Authentik, Keycloak, GitHub, Google), and immutable Audit Logs.

### Phase 2 — Agent Vault (Zero-Credential MITM & MCP Proxy)
- **Zero-Credential Footprint**: AI agents (Claude Code, custom harnesses, sandboxes) never see raw API keys. Traffic routes through Baoan's MITM forward proxy on `:8443` with an auto-generated local ECDSA Root CA (`/api/v1/agent/ca.crt`).
- **Strict Host / Path / Method Pinning**: Secrets are injected (`Bearer`, custom header, Basic auth, or query param) **only** onto explicitly allowed hosts and path prefixes. Unmatched targets are blocked (`403`) by default.
- **Socket-Level SSRF Protection**: Blocks loopback, RFC1918 private IPs, and cloud metadata endpoints (`169.254.169.254`) after DNS resolution (prevents DNS rebinding).
- **MCP Tool Firewall**: Inspects JSON-RPC `tools/call` payloads and enforces glob-based `allow_tools` / `deny_tools` rules (returns JSON-RPC error `-32003` when blocked).
- **Response Redaction**: Automatically strips any active session secret (raw, URL-encoded, or Base64) reflected by upstream endpoints (`[REDACTED_BY_BAOAN]`).
- **Built-in Live Test Bench & Audit Stream** in the dashboard.

### Phase 3 — Radar (Secret Scanning)
- **18+ Built-in Detection Rules + Shannon Entropy + Placeholder Filter**: AWS, GitHub, GitLab, OpenAI, Anthropic, Stripe, Google, Slack, PEM Private Keys, DB URIs, JWTs, SendGrid, Twilio, Baoan tokens, plus custom RE2 regex/entropy rules per project.
- **Multiple Scan Modes**: GitHub & GitLab webhooks, full Git repository & commit history scanning, instant inline scanning in the dashboard, and local/CI scanning via `baoan scan`.
- **Findings Triage**: Deduplicated by SHA-256 fingerprint, redacted previews only (never stores raw leaked secrets in findings), `open` / `resolved` / `ignored` workflow.

---

## Quickstart (Local Testing with Docker Compose)

```bash
docker compose up --build
```

- **Dashboard & API:** http://localhost:8080
- **Agent Vault MITM/MCP Proxy:** `http://localhost:8443`
- **Local Test Target (`devtarget`):** http://localhost:9090 (pre-configured for testing Webhook Syncs, Agent Vault Injection/Redaction, and MCP Tool Blocking)
- **Default Dev Admin Credentials** (from `docker-compose.yml`):
  - Email: `admin@baoan.local`
  - Password: `changeme-baoan-admin`

### 60-Second End-to-End Local Test Walkthrough
1. Open http://localhost:8080 and sign in with `admin@baoan.local` / `changeme-baoan-admin`.
2. Create a project (e.g. `Demo`) and add a secret `OPENAI_API_KEY = sk-proj-supersecret-demo-123456`.
3. **Test Unlimited Syncs**:
   - Go to **Syncs → New Connection** → choose **HTTP Webhook**, URL `http://devtarget:9090/webhook`, signing secret `my-hmac-secret`.
   - Create a Sync and click **Run** (or edit a secret and watch Auto-Sync trigger!). Check received payloads at http://localhost:9090/webhooks/history.
4. **Test Agent Vault**:
   - Go to **Agent Vault → New Access Bundle** (default rules already pin `OPENAI_API_KEY` to `devtarget` + `/v1/` and allow `read_*` while denying `delete_*` MCP tools).
   - Click **Mint Agent Session** — the token auto-fills into the **Live Agent Proxy Test Bench**.
   - Test all 4 presets:
     - **Echo + Response Redaction** → upstream receives `Authorization: Bearer ...` and Baoan strips it back into `[REDACTED_BY_BAOAN]`!
     - **MCP Allowed Tool (`read_issues`)** → `200 OK`
     - **MCP Blocked Tool (`delete_production_db`)** → `403 Forbidden` (`-32003`)
     - **Unpinned Host (`example.com`)** → `403 Forbidden`
5. **Test Radar**:
   - Go to **Radar → Interactive Quick-Scan** → click **Load Sample Leak** → **Run Radar Scan** → triage findings under **Findings**.

---

## Production Deployment (`Dockerfile`)

The default target of `Dockerfile` builds a hardened, non-root `alpine:3.21` production image containing only `baoan-server` (with embedded UI) and `baoan` CLI:

```bash
docker build -t baoan:latest .

docker run -d \
  --name baoan \
  -p 8080:8080 \
  -p 8443:8443 \
  -e BAOAN_DATABASE_URL="postgres://user:pass@your-postgres:5432/baoan?sslmode=require" \
  -e BAOAN_MASTER_KEY="$(openssl rand -hex 32)" \
  -e BAOAN_COOKIE_SECURE="true" \
  -e BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM="false" \
  -v baoan_data:/data \
  baoan:latest
```

---

## CLI Usage (`baoan`)

Build locally:
```bash
go build -o bin/baoan ./cmd/cli
```

Examples:
```bash
export BAOAN_URL=http://localhost:8080
export BAOAN_TOKEN=bn_live_...

# Inject secrets into a process without writing .env to disk
baoan run --project demo --env development -- npm run dev

# Pull / Push secrets
baoan pull --project demo --env production --format dotenv -o .env
baoan push --project demo --env development --file .env

# Scan local directory + Git history (ideal for CI & pre-commit hooks)
baoan scan . --git --fail-on-findings --report --project demo

# Run any AI agent or CLI through Agent Vault Proxy (auto-downloads & trusts CA)
baoan agent exec --session bn_ag_... -- curl -s https://api.openai.com/v1/models
```

---

## License

MIT License — see [LICENSE](LICENSE).
