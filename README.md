# Baoan

Self-hosted open-source secret management, unlimited secret syncing, AI agent credential proxying, zero-secret-read MCP access, and repository secret scanning — packaged as a single Go binary with PostgreSQL.

**[Website](https://baoan.io)** · **[Documentation](https://baoan.io/docs)** · **[Docker Hub](https://hub.docker.com/r/devcreations/baoan)** · **[Releases](https://github.com/dev-creations/baoan.io/releases)**

## Features

- **Secret Management:** Projects (with quick switcher & favorites), customizable default and per-project environments, folders, build/runtime secret scopes, AES-256-GCM envelope encryption (with atomic master-key rotation), version history with rollback, secret generator, cross-environment compare & copy, and `.env` / JSON / YAML import and export.
- **Secret Syncs:** Automatic and on-demand delivery with diff previews, build/runtime scope filtering, inline editing, and run history to **Coolify** (including organization-wide team tokens & per-environment targets), **GitLab CI/CD**, GitHub Actions, Cloudflare Workers, Vercel, Kubernetes, HTTP webhooks (HMAC-SHA256), and local/volume files.
- **Agent Vault & Zero-Secret-Read MCP Server:** HTTP/HTTPS and MCP credential proxy (`:8443`) that injects secrets onto pinned hosts and paths on the wire, filters MCP `tools/call` invocations, blocks SSRF targets, and redacts reflected secrets from responses — plus a built-in Streamable HTTP **MCP endpoint (`/mcp`)** with database-enforced zero-secret-read isolation and sliding-window sessions.
- **Secret Scanning:** Built-in and custom regex/entropy rules across signed GitHub/GitLab webhooks, public & private repository clones (encrypted access tokens with isolated sidecar or Kubernetes Job sandboxes), inline snippets, CI/local CLI scans, and automatic admin/owner email alerts on newly detected leaks.
- **Access Control, Enterprise SSO, RLS & Audit:** Local accounts with TOTP 2FA & recovery codes, active session management, self-service password reset and invite emails over SMTP, organization & project RBAC (`owner`, `admin`, `editor`, `viewer`) enforced down to **PostgreSQL Row-Level Security (RLS)**, built-in **Google / Microsoft Entra ID (Azure AD) / GitHub / GitLab / Custom OIDC SSO** with enterprise SSO policies (SSO enforcement, domain allowlists, JIT provisioning, claim role mapping), scoped service & MCP tokens, and append-only audit logs including secret-read auditing.

## Quick Start

```bash
docker compose up -d
```

Open `http://localhost:8080` to create the initial owner account. For production deployments (Coolify, Kubernetes, TLS, backups), see the [Quickstart Guide](https://baoan.io/docs/getting-started/quickstart).

## Documentation

Full online documentation is available at **[baoan.io/docs](https://baoan.io/docs)**:

- [Quickstart & Architecture](https://baoan.io/docs/getting-started/quickstart)
- [Secrets & Environments](https://baoan.io/docs/secrets/secrets-and-environments)
- [Secret Syncs Overview](https://baoan.io/docs/syncs/overview)
- [Agent Vault Proxy](https://baoan.io/docs/agent-security/agent-vault) & [Zero-Secret-Read MCP Server](https://baoan.io/docs/agent-security/mcp-server)
- [Secret Scanning](https://baoan.io/docs/scanning/secret-scanning)
- [Self-Hosting](https://baoan.io/docs/operations/self-hosting) & [Security Architecture](https://baoan.io/docs/operations/security)

In-repository guides and deployment recipes:

- [Self-Hosting Guide (Docker, Backups, SSO, SMTP, Key Rotation)](docs/self-hosting.md)
- [Coolify Deployment Recipe (Rolling Updates & Isolated Scanner)](docs/recipes/coolify.md)
- [Kubernetes Deployment Recipe (Kustomize, NetworkPolicies & gVisor/Kata)](docs/recipes/kubernetes.md)
- [Syncing Secrets to Coolify](docs/coolify-sync.md)
- [Syncing Secrets to GitLab CI/CD](docs/gitlab-sync.md)
- [Agent Vault Proxy & MCP Filtering](docs/agent-vault.md)
- [Sandboxes (VPS / Docker / gVisor & Kubernetes)](docs/sandboxes.md)
- [Secret Scanning & CI Integration](docs/secret-scanning.md)
- [Security Architecture & RBAC](docs/security.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)

## CLI

Install via **Homebrew** (macOS & Linux), **Scoop** (Windows), **npm**, or download pre-built binaries (plus `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/dev-creations/baoan.io/releases):

```bash
# Homebrew (macOS & Linux)
brew install dev-creations/baoan/baoan

# Scoop (Windows)
scoop bucket add baoan https://github.com/dev-creations/scoop-baoan
scoop install baoan/baoan

# npm (macOS, Linux & Windows — prebuilt platform binaries)
npm install -g @dev-creations/baoan

# Or build from source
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

## Security

Please report security vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/dev-creations/baoan.io/security/advisories/new) — see [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
