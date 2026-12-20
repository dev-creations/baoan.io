# Syncing Secrets to Coolify

Baoan includes a native Coolify v4 sync provider supporting both **Applications** and **Docker Compose Services**.

---

## Prerequisites

1. A running Coolify v4 instance with the REST API enabled (**Settings → Advanced → Enable API**).
2. A Coolify API token with write permissions (**Keys & Tokens → API Tokens → Create New Token**).
3. The **UUID** of the target Coolify Application or Service (visible in the Coolify URL when viewing that resource, e.g., `/project/.../application/<UUID>` or `/service/<UUID>`).

---

## Setting Up a Coolify Sync

1. Open your project in Baoan and navigate to **Syncs**.
2. Click **Add sync** and select **Coolify**.
3. Enter your Coolify connection credentials (saved encrypted and reusable for future syncs):
   - **Coolify Instance URL:** Base URL of your Coolify server, e.g. `https://coolify.example.com`
   - **API Token:** Bearer token created in Coolify
   - **Skip TLS Verification:** Keep `No` unless your Coolify instance uses an internal self-signed certificate
4. Configure the sync target:
   - **Source environment:** Which Baoan environment to sync (e.g. `Production` or `Staging`)
   - **Resource Type:** Choose `Application` or `Service (Docker Compose)`
   - **Resource UUID:** Paste the UUID of your Coolify application or service
   - **Deployment Scope:** Choose `Production / Standard` (`is_preview: false`) or `Preview Deployments` (`is_preview: true`)
   - **Restart After Sync:** Choose `Yes` to automatically call Coolify's `/restart` endpoint after secrets are pushed, or `No` to update variables without restarting
5. Choose sync behavior:
   - **Automatically sync when secrets change:** Enqueues a background sync immediately whenever a secret in the selected environment is added, updated, rolled back, or deleted.
   - **Remove keys from destination when deleted here:** Deletes remote Coolify variables that no longer exist in Baoan (matching the selected Preview/Production scope).
6. Click **Create & sync**.

---

## How Baoan Handles Coolify Variables

- **Literal values (`is_literal: true`):** Sent on every synced variable so passwords or tokens containing `$` are never altered by Coolify variable expansion.
- **Multiline values (`is_multiline: true`):** Automatically enabled whenever a secret value contains newline characters (such as PEM private keys or TLS certificates).
- **Diff preview:** Click the diff icon on any Coolify sync row to preview which keys will be added, updated, or deleted before pushing.
- **Bulk API with fallback:** Uses Coolify's `PATCH /api/v1/{applications|services}/{uuid}/envs/bulk` endpoint and automatically falls back to individual upserts if a Coolify version does not expose the bulk route for a resource type.
