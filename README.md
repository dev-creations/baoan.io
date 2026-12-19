# Baoan

Self-hosted open-source secret management, secret syncing, AI agent credential proxying, and repository secret scanning — packaged as a single Go binary with PostgreSQL.

## Overview

- **Secret Management:** Projects, environments, folders, AES-256-GCM envelope encryption, version history with rollback, and `.env` / JSON / YAML import and export.
- **Secret Syncs:** Automatic and on-demand delivery with diff previews and run history to GitHub Actions, Cloudflare Workers, Vercel, Kubernetes, HTTP webhooks (HMAC-SHA256), and mounted files.
- **Agent Vault:** HTTP/HTTPS and MCP credential proxy (`:8443`) that injects secrets onto pinned hosts and paths on the wire, filters MCP `tools/call` requests, blocks private-network SSRF targets, and redacts reflected secrets from responses.
- **Secret Scanning:** Built-in and custom regex/entropy detection rules across GitHub/GitLab webhooks, repository clones, inline snippets, and CI/local CLI scans.
- **Access Control & Audit:** Local accounts, optional OIDC SSO, scoped service tokens, and an append-only audit log.

## Quick Start (Docker Compose)

```bash
docker compose up -d
```

Open `http://localhost:8080`. On first run, create the initial administrator account in the browser (or pre-configure `BAOAN_ADMIN_EMAIL` / `BAOAN_ADMIN_PASSWORD` in `.env`).

## Production Deployment

Build or pull the production image from [Dockerfile](Dockerfile) (non-root `alpine:3.21` image containing `baoan-server` and the `baoan` CLI):

```bash
docker build -t baoan:latest .

docker run -d \
  --name baoan \
  -p 8080:8080 \
  -p 8443:8443 \
  -e BAOAN_DATABASE_URL="postgres://user:pass@postgres:5432/baoan?sslmode=require" \
  -e BAOAN_MASTER_KEY="$(openssl rand -hex 32)" \
  -e BAOAN_COOKIE_SECURE="true" \
  -v baoan_data:/data \
  baoan:latest
```

### Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BAOAN_PORT` | `8080` | HTTP port for the web UI and REST API |
| `BAOAN_AGENT_PROXY_PORT` | `8443` | Port for the Agent Vault proxy |
| `BAOAN_DATABASE_URL` | — | PostgreSQL connection string |
| `BAOAN_MASTER_KEY` | — | 32-byte encryption key (64 hex chars or base64); falls back to `<data>/master.key` |
| `BAOAN_DATA_DIR` | `./data` | Directory for the Agent Vault CA and local data |
| `BAOAN_COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `BAOAN_OIDC_ISSUER` | — | Optional OIDC issuer URL for SSO |
| `BAOAN_OIDC_CLIENT_ID` | — | OIDC client ID |
| `BAOAN_OIDC_CLIENT_SECRET` | — | OIDC client secret |
| `BAOAN_OIDC_REDIRECT_URL` | — | OIDC callback URL (`https://<host>/api/v1/auth/oidc/callback`) |

See [.env.example](.env.example) for a complete template.

## CLI

```bash
go build -o bin/baoan ./cmd/cli
```

```bash
export BAOAN_URL=https://secrets.example.com
export BAOAN_TOKEN=bn_live_...

# Inject secrets into a command without writing a .env file
baoan run --project api --env production -- ./server

# Export or import secrets
baoan pull --project api --env staging --format dotenv -o .env
baoan push --project api --env staging --file .env

# Scan a repository or CI workspace for leaked credentials
baoan scan . --git --fail-on-findings --report --project api

# Run an AI agent or CLI routed through Agent Vault
baoan agent exec --session bn_ag_... -- <command>
```

## License

MIT — see [LICENSE](LICENSE).
