# GitLab CI/CD Sync

Baoan can synchronize secrets from any Baoan project environment directly into **environment-scoped CI/CD variables** of a GitLab project (both **GitLab.com** and **self-hosted GitLab**).

## How Environment Scoping Works

Every GitLab CI/CD sync targets a **concrete GitLab environment name** (wildcard `*` scopes are intentionally disallowed so secrets remain isolated per environment):

1. Before writing variables, Baoan checks `GET /api/v4/projects/:id/environments?name=<env>`.
2. If the named GitLab environment does not exist yet, Baoan creates it automatically via `POST /api/v4/projects/:id/environments`.
3. All synced variables are created, updated, and optionally removed strictly within that environment scope (`environment_scope` + `filter[environment_scope]`), leaving variables in other environments untouched.

## Prerequisites in GitLab

Create a **Project Access Token** (recommended) or **Personal Access Token** with:

- **Role:** `Maintainer` (required by GitLab to create environments and manage CI/CD variables)
- **Scope:** `api`

## Configuration in Baoan

Open your project → **Syncs** → **Add sync** → **GitLab CI/CD**:

### Connection Settings
| Field | Required | Description |
|---|---|---|
| **GitLab Instance URL** | No | Defaults to `https://gitlab.com`. For self-hosted GitLab, enter your base URL (e.g. `https://gitlab.company.com`). |
| **GitLab Access Token** | Yes | Project or Personal Access Token with `api` scope (stored encrypted at rest with AES-256-GCM). |
| **Skip TLS Verification** | No | Set to `Yes` only for self-hosted GitLab instances using internal self-signed certificates. |

### Target Settings
| Field | Required | Description |
|---|---|---|
| **GitLab Project ID or Path** | Yes | Numeric project ID (e.g. `123456`) or full namespace path (e.g. `acme-group/backend-api`). |
| **GitLab Environment Name** | Yes | Concrete target environment name (e.g. `production`, `staging`). Created automatically in GitLab if missing. |
| **Mask Values in Job Logs** | No | `Auto` (default) masks any value meeting GitLab's masking constraints (≥ 8 chars, single-line safe charset); `Always masked` enforces strict masking; `Not masked` disables masking. |
| **Protected Variables** | No | Restrict variables to protected branches and tags only (`false` by default). |
| **Variable Expansion** | No | `Raw` (default) prevents GitLab CI from expanding `$` characters inside secrets. |

> **Self-hosted GitLab on a private network:** By default Baoan blocks sync requests to private/RFC1918 IP ranges (SSRF protection). If your self-hosted GitLab runs on an internal LAN/VPN address, set `BAOAN_SYNC_ALLOW_PRIVATE_UPSTREAM=true` in your Baoan environment configuration.
