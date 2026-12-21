# Syncing Secrets to Coolify

Baoan includes a native Coolify v4 sync provider supporting both **Applications** and **Docker Compose Services**.

Because Coolify API tokens are scoped per **Coolify Team** (and can optionally be restricted to specific resources inside Coolify), Baoan lets you configure your Coolify API token **once at the organization level** and assign Coolify Application/Service UUIDs **per environment** in each project. A single Coolify sync can then keep every configured environment in a project in sync automatically.

---

## Prerequisites

1. A running Coolify v4 instance with the REST API enabled (**Settings → Advanced → Enable API**).
2. A Coolify API token (**Keys & Tokens → API Tokens → Create New Token**). Recommended permissions (Coolify v4.7+):
   - **`read`** — list applications/services and environment variables
   - **`read:sensitive`** — read actual remote values so Baoan can compute accurate diffs instead of re-pushing unchanged keys
   - **`write`** — create, update, and delete environment variables (`PATCH /envs/bulk`, `POST/PATCH/DELETE /envs`)
   - **`deploy`** *(optional)* — only needed if you enable **Restart After Sync** (`POST /restart`)
   - *(Optional)* You can restrict the token to specific teams or applications directly inside Coolify.
3. The **UUID**(s) of your target Coolify Applications or Docker Compose Services (visible in the Coolify URL when viewing a resource, e.g. `/project/.../application/<UUID>` or `/service/<UUID>`).

---

## Recommended Setup: Shared Team Token + Per-Environment Targets

### Step 1 — Save Your Coolify Team Token Once (Organization Connection)

Organization owners and admins can configure the Coolify connection once for all projects:

1. Navigate to **Team → Connections** (or create it directly inside any project's **Add sync** wizard with **Share across all projects (Organization connection)** checked).
2. Click **Add connection** and select **Coolify**.
3. Enter your Coolify credentials (encrypted at rest with AES-256-GCM):
   - **Connection label:** e.g. `Coolify Production Team`
   - **Coolify Instance URL:** Base URL of your Coolify server, e.g. `https://coolify.example.com`
   - **Team API Token:** Bearer token created in Coolify
   - **Skip TLS Verification:** Keep `No` unless your Coolify instance uses an internal self-signed certificate
4. Click **Save connection**.

Project admins across all projects can now attach this connection to syncs without seeing or modifying the underlying token.

### Step 2 — Link Coolify UUIDs to Each Project Environment

Inside any Baoan project, map each environment (e.g. `Staging`, `Production`, `Preview`) to one or more Coolify Applications or Services:

1. Open your project and either:
   - Click **Env settings** next to the environment tabs in **Secrets**, or
   - Go to **Access & Audit → Settings → Environments** and click **Configure** on an environment, or
   - Click **Configure** on any environment directly inside the **Coolify Sync** drawer.
2. Click **Add target** and configure:
   - **Resource UUID:** Paste the Coolify Application or Service UUID
   - **Resource type:** `Application` or `Service (Docker Compose)`
   - **Label *(optional)*:** Friendly label such as `API`, `Worker`, or `Frontend` (useful when one Baoan environment feeds multiple Coolify resources)
   - **Preview deployments scope:** Check to target Coolify's preview environment variables (`is_preview: true`) instead of production/standard variables (`is_preview: false`)
3. Click **Save environment**.

Environments without Coolify targets (for example, local `Development`) are safely skipped during multi-environment syncs.

### Step 3 — Create One Coolify Sync for the Project

1. Open your project and navigate to **Syncs**.
2. Click **Add sync** and select **Coolify**.
3. Under **Use saved connection**, select your organization **Coolify Team** connection (or create a project-scoped connection if a project uses a separate Coolify server/token).
4. Keep **Source environment** set to **`All environments (from environment settings)`** (`*`), or pick a single environment if you want separate restart/delete policies per environment.
5. Verify the listed **Coolify targets from project environments** and choose whether to enable **Restart After Sync**.
6. Choose sync behavior:
   - **Automatically sync when secrets change:** Enqueues a background sync immediately whenever a secret changes. For **`All environments (*)`** syncs, only the modified environment's Coolify targets are pushed (edits to environments with no Coolify targets are ignored).
   - **Remove keys from destination when deleted here:** Deletes remote Coolify variables that no longer exist in Baoan (matching each target's Production/Preview scope).
7. Click **Create & sync**.

> **Note (Single-UUID Override):** If you select a single environment in a Coolify sync, you can still expand **Advanced: override with a single Resource UUID** to specify a target UUID directly on the sync instead of using project environment settings.

---

## How Baoan Handles Coolify Variables

- **Literal values (`is_literal: true`):** Sent on every synced variable so passwords or tokens containing `$` are never altered by Coolify variable expansion.
- **Multiline values (`is_multiline: true`):** Automatically enabled whenever a secret value contains newline characters (such as PEM private keys or TLS certificates).
- **Multi-target diff preview:** Click the diff icon on any Coolify sync row to preview which keys will be added, updated, or deleted across every linked environment and Coolify resource before pushing.
- **Bulk API with fallback:** Uses Coolify's `PATCH /api/v1/{applications|services}/{uuid}/envs/bulk` endpoint and automatically falls back to individual upserts if a Coolify version does not expose the bulk route for a resource type.
