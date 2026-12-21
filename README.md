# Baoan

Self-hosted open-source secret management, secret syncing, AI agent credential proxying, and repository secret scanning — packaged as a single Go binary with PostgreSQL.

## Features

- **Secret Management:** Projects, environments (create/rename/delete), folders, AES-256-GCM envelope encryption (with atomic master-key rotation), version history with rollback, secret generator, cross-environment compare & copy, and `.env` / JSON / YAML import and export.
- **Secret Syncs:** Automatic and on-demand delivery with diff previews, inline editing, and run history to **Coolify**, GitHub Actions, Cloudflare Workers, Vercel, Kubernetes, HTTP webhooks (HMAC-SHA256), and local/volume files.
- **Agent Vault:** HTTP/HTTPS and MCP credential proxy (`:8443`) that injects secrets onto pinned hosts and paths on the wire, filters MCP `tools/call` invocations, blocks SSRF targets, and redacts reflected secrets from responses.
- **Secret Scanning:** Built-in and custom regex/entropy rules across signed GitHub/GitLab webhooks, public & private repository clones (encrypted access tokens), inline snippets, CI/local CLI scans, and automatic admin/owner email alerts on newly detected leaks.
- **Access Control, Email & Audit:** Local accounts with TOTP 2FA & recovery codes, active session management, self-service password reset and invite emails over SMTP, user profiles, organization & project RBAC (`owner`, `admin`, `editor`, `viewer`), built-in Google / GitHub / GitLab / Custom OIDC SSO with account linking, scoped service tokens, and append-only audit logs.

## Quick Start

```bash
docker compose up -d
```

Open `http://localhost:8080` to create the initial owner account.

## Documentation

- [Self-Hosting Guide (Docker, Backups, SSO, SMTP, Key Rotation)](docs/self-hosting.md)
- [Coolify Deployment Recipe (Rolling Updates & Isolated Scanner)](docs/recipes/coolify.md)
- [Kubernetes Deployment Recipe (Kustomize, NetworkPolicies & gVisor/Kata)](docs/recipes/kubernetes.md)
- [Syncing Secrets to Coolify](docs/coolify-sync.md)
- [Agent Vault Proxy & MCP Filtering](docs/agent-vault.md)
- [Sandboxes (VPS / Docker / gVisor & Kubernetes)](docs/sandboxes.md)
- [Secret Scanning & CI Integration](docs/secret-scanning.md)
- [Security Architecture & RBAC](docs/security.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)

## CLI

Download pre-built binaries for Linux, macOS, and Windows (plus `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/dev-creations/baoan.io/releases), or build from source:

```bash
go build -o bin/baoan ./cmd/cli
```

```bash
export BAOAN_URL=https://secrets.example.com
export BAOAN_TOKEN=bn_live_...

# Inject secrets into a process without writing a .env file
baoan run --project api --env production -- ./server

# Export or import secrets
baoan pull --project api --env staging --format dotenv -o .env
baoan push --project api --env staging --file .env

# Scan a repository or CI workspace for leaked credentials
baoan scan . --git --fail-on-findings --report --project api

# Run an AI agent or CLI routed through Agent Vault (optionally inside a hardened Docker or Kubernetes sandbox)
baoan agent exec --session bn_ag_... -- <command>
baoan agent exec --session bn_ag_... --sandbox docker --image node:26-alpine -- node agent.mjs
```

## License

MIT — see [LICENSE](LICENSE).
