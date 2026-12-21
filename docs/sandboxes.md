# Sandboxes (VPS / Docker & Kubernetes)

Baoan ships as **two hardened, purpose-built Docker images** (`devcreations/baoan` distroless server without shell/`git` + `devcreations/baoan-scanner` isolated Alpine+`git` scanner) and supports switchable sandbox runtimes for both **Radar repository scanning** and **Agent Vault AI agent execution** — seamlessly switching between a single VPS/Coolify host and a multi-tenant Kubernetes cluster (with optional gVisor/Kata kernel isolation).

> **Ready-to-deploy recipes:**
> - [Coolify Deployment Recipe (Rolling-Update Docker Images & Compose Quickstart)](recipes/coolify.md)
> - [Kubernetes Deployment Recipe (Kustomize, NetworkPolicies & gVisor/Kata)](recipes/kubernetes.md)

---

## 1. Switchable Radar Repo-Scan Sandbox (`BAOAN_SANDBOX_DRIVER`)

Set `BAOAN_SANDBOX_DRIVER` on `baoan-server` to switch execution modes without code changes:

| Driver | Best for | Trust Boundary |
| :--- | :--- | :--- |
| `subprocess` *(default)* | Local development (`go run` with host `git`) | Hardened local `git` subprocess (stripped `BAOAN_*` env vars, disabled hooks/symlinks/LFS, SSRF check). Not available in the distroless `baoan` image. |
| `sidecar` | VPS / Docker Compose / Coolify | Dedicated `baoan-scanner` image (`read_only`, `cap_drop: ALL`, `tmpfs`, CPU/RAM/PID limits, zero DB / Master Key / `/data` access, **no Docker socket required**) |
| `kubernetes` | Kubernetes / Multi-Tenant | Ephemeral `batch/v1` Job per scan using `baoan-scanner` in `baoan-sandboxes` namespace (`PodSecurity: restricted`, `automountServiceAccountToken: false`, strict `NetworkPolicy`, optional `gvisor`/`kata` `RuntimeClass`) |

### VPS / Docker Compose / Coolify (`sidecar`)

1. Generate a dedicated internal token in `.env`:

```env
BAOAN_SANDBOX_DRIVER=sidecar
BAOAN_SANDBOX_SIDECAR_URL=http://scanner:8090
BAOAN_SANDBOX_SIDECAR_TOKEN=<openssl rand -hex 32>
```

2. Start Baoan with the isolated `scanner` profile:

```bash
docker compose --profile sandbox up -d
```

The `scanner` container has no published host ports, no database credentials, no `BAOAN_MASTER_KEY`, and no `/data` mount. It only accepts authenticated `POST /scan` requests from `baoan-server` over the internal network (for private repositories, the repository's read-only token is passed per-scan in memory via ephemeral `GIT_CONFIG_*` environment variables and never persisted) and returns redacted findings.

> **Writable `/tmp` with `--read-only`:** `devcreations/baoan-scanner` runs as non-root UID `65532` and creates temporary clone directories under `/tmp`. When running the scanner container with `--read-only` (manually or in Coolify), always pass `mode=1777` on the tmpfs mount (`--tmpfs /tmp:rw,noexec,nosuid,size=512m,mode=1777`) — otherwise `/tmp` can be mounted owned by `root` without write permissions for UID `65532`, causing scans to fail with `sandbox sidecar scan failed: mkdir /tmp/baoan-radar-...: permission denied`.

### Kubernetes (`kubernetes` + optional gVisor/Kata)

1. Apply the isolated sandbox namespace, least-privilege RBAC, and `NetworkPolicy` manifests:

```bash
kubectl apply -k deploy/kubernetes/
```

2. Configure `baoan-server`:

```env
BAOAN_SANDBOX_DRIVER=kubernetes
BAOAN_SANDBOX_K8S_NAMESPACE=baoan-sandboxes
BAOAN_SANDBOX_K8S_IMAGE=devcreations/baoan-scanner:latest
# Optional kernel-level isolation when RuntimeClass is installed:
BAOAN_SANDBOX_K8S_RUNTIME_CLASS=gvisor
```

Each scan creates a single-use `batch/v1` Job executing `/usr/local/bin/baoan-scanner --oneshot`, reads the structured redacted result from pod logs, and deletes the Job immediately. The Job pod has no ServiceAccount token and cannot reach Postgres, `baoan-server`, or cloud metadata (`169.254.169.254`).

---

## 2. Switchable Agent Vault Sandboxes (`baoan agent exec --sandbox`)

For true **unbypassable** Zero-Credential AI agent execution, combine Baoan's Agent Vault Proxy (`:8443`) with an isolated sandbox network that blocks all direct internet egress.

### VPS / Docker (+ optional gVisor `runsc`)

`docker-compose.yml` creates a dedicated `baoan-agent-isolated` (`internal: true`) network attached to `baoan`. Containers launched on this network have **no direct internet route and no external DNS** — they can only reach `baoan:8443`.

```bash
# Standard hardened Docker container on the isolated network
baoan agent exec \
  --session bn_ag_... \
  --sandbox docker \
  --image node:26-alpine \
  --network baoan-agent-isolated \
  --proxy baoan:8443 \
  --workspace ./my-repo \
  -- node agent.mjs

# With gVisor kernel isolation on a Linux VPS (requires runsc installed)
baoan agent exec \
  --session bn_ag_... \
  --sandbox docker \
  --runtime runsc \
  --image python:3.13-alpine \
  --network baoan-agent-isolated \
  --proxy baoan:8443 \
  -- python agent.py
```

Every Docker sandbox runs with `--rm`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, CPU/memory/PID limits, and the Baoan Agent Vault CA mounted read-only at `/etc/baoan/ca.crt`.

### Kubernetes (+ optional gVisor/Kata + `NetworkPolicy`)

1. Store the Baoan Agent Vault Root CA in a ConfigMap inside `baoan-sandboxes`:

```bash
curl -fsSL https://secrets.example.com/api/v1/agent/ca.crt -o baoan-agent-ca.crt
kubectl -n baoan-sandboxes create configmap baoan-agent-ca --from-file=ca.crt=baoan-agent-ca.crt
```

2. Run an ephemeral, `PodSecurity: restricted` Agent Pod whose egress is locked exclusively to `baoan-agent-proxy:8443` by `deploy/kubernetes/baoan-sandbox-networkpolicies.yaml`:

```bash
baoan agent exec \
  --session bn_ag_... \
  --sandbox kubernetes \
  --k8s-namespace baoan-sandboxes \
  --runtime gvisor \
  --image python:3.13-alpine \
  --proxy baoan-agent-proxy.baoan.svc.cluster.local:8443 \
  -- python -c "import urllib.request; print(urllib.request.urlopen('https://api.openai.com/v1/models').read()[:120])"
```
