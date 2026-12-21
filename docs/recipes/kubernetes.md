# Kubernetes Deployment Recipe

This recipe deploys Baoan on Kubernetes with:
- **Distroless `baoan` server** (`readOnlyRootFilesystem: true`, non-root UID `65532`, zero shell, zero `git`) in namespace `baoan`
- **PostgreSQL 19** locked down via `NetworkPolicy` so only `baoan-server` can reach port `5432`
- **Dedicated `baoan-scanner` ephemeral Jobs** in a separate `baoan-sandboxes` namespace (`PodSecurity: restricted`, `automountServiceAccountToken: false`, strict egress `NetworkPolicy`, optional gVisor/Kata `RuntimeClass`)
- **Isolated Agent Vault Pods** whose egress is locked exclusively to `baoan-agent-proxy:8443`

---

## Prerequisites

- Kubernetes 1.26+ cluster with a CNI that enforces `NetworkPolicy` (Cilium, Calico, Antrea, etc.)
- `kubectl` configured for your target cluster
- A default `StorageClass` for PersistentVolumeClaims (or an external managed PostgreSQL database)
- *(Optional)* `gvisor` or `kata` `RuntimeClass` installed for kernel-level sandbox isolation

---

## 1. Create the Namespace & Bootstrap Secret

Generate strong credentials locally (store `MASTER_KEY` separately from your cluster backups):

```bash
kubectl create namespace baoan

PG_PASS="$(openssl rand -hex 24)"
MASTER_KEY="$(openssl rand -hex 32)"

kubectl -n baoan create secret generic baoan-bootstrap \
  --from-literal=postgres_password="${PG_PASS}" \
  --from-literal=database_url="postgres://baoan:${PG_PASS}@baoan-postgres.baoan.svc.cluster.local:5432/baoan?sslmode=disable" \
  --from-literal=master_key="${MASTER_KEY}"
```

> **Using Managed PostgreSQL (RDS / CloudNativePG / Neon)?**
> Set `database_url` to your external PostgreSQL URL, remove `baoan-postgres.yaml` from `deploy/kubernetes/kustomization.yaml`, and keep only the `baoan-data` `PersistentVolumeClaim`.

---

## 2. Set Your Published Images

Update the image names and `BAOAN_PUBLIC_URL` in [`deploy/kubernetes/baoan-deployment.yaml`](../../deploy/kubernetes/baoan-deployment.yaml) (or override them in your own Kustomize overlay):

- Server image: `devcreations/baoan:0.7.0` (or `:latest`)
- Scanner Job image (`BAOAN_SANDBOX_K8S_IMAGE`): `devcreations/baoan-scanner:0.7.0` (or `:latest`)
- `BAOAN_PUBLIC_URL`: your external HTTPS URL (e.g. `https://secrets.example.com`) — used for SSO callbacks, team invite/reset links, and email alerts
- `BAOAN_TRUSTED_PROXIES`: your Ingress controller / pod CIDR (default `10.0.0.0/8,172.16.0.0/12`)

*(Optional)* If your cluster has gVisor or Kata Containers installed, set:

```yaml
- name: BAOAN_SANDBOX_K8S_RUNTIME_CLASS
  value: "gvisor" # or "kata"
```

---

## 3. Deploy with Kustomize

Apply all namespaces, RBAC, `NetworkPolicy` rules, PostgreSQL, and `baoan-server` in one command:

```bash
kubectl apply -k deploy/kubernetes/
```

Verify the rollout:

```bash
kubectl -n baoan rollout status deployment/baoan-server
kubectl -n baoan logs deployment/baoan-server --tail=30
```

You should see:

```text
Radar repo scan sandbox configured driver=kubernetes
Baoan Agent Vault MITM/MCP Proxy listening addr=:8443
Baoan Server (API + Dashboard) listening addr=:8080
```

---

## 4. Expose the Web UI via Ingress (Port `8080` Only)

Create an Ingress pointing **only** to `baoan-server:8080`. **Never create an Ingress for `baoan-agent-proxy:8443`.**

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: baoan-server
  namespace: baoan
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - secrets.example.com
      secretName: baoan-tls
  rules:
    - host: secrets.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: baoan-server
                port:
                  number: 8080
```

Open `https://secrets.example.com` and create the first account (automatically granted the organization **`owner`** role). From the UI you can immediately enable **2FA (TOTP)** in **Profile**, configure **SMTP & Security Alerts** under **Team → Email & Alerts**, and enable **Google / GitHub / GitLab / Custom OIDC SSO** under **Team → SSO Providers** without restarting pods.

---

## 5. Enable Agent Vault Sandboxed Pods

1. Publish Baoan's Agent Vault Root CA certificate into the `baoan-sandboxes` namespace:

```bash
curl -fsSL https://secrets.example.com/api/v1/agent/ca.crt -o baoan-agent-ca.crt
kubectl -n baoan-sandboxes create configmap baoan-agent-ca --from-file=ca.crt=baoan-agent-ca.crt
```

2. Launch any AI agent inside an ephemeral, egress-locked Kubernetes Pod (`PodSecurity: restricted`, optional `--runtime gvisor`):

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

Because `deploy/kubernetes/baoan-sandbox-networkpolicies.yaml` blocks all other egress from `baoan.io/sandbox: agent-vault` Pods, the agent cannot bypass the Baoan proxy even if prompt-injected.

---

## 6. Verify Sandbox Isolation

1. **Test Radar Job execution:** Trigger a remote repository scan from the Baoan Dashboard (**Radar → Scan Remote Repo**). While running, inspect the isolated namespace:
   ```bash
   kubectl -n baoan-sandboxes get jobs,pods
   ```
   The Job runs `devcreations/baoan-scanner` with `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, and zero Baoan secrets, and is deleted automatically upon completion.
2. **Verify `NetworkPolicy` enforcement:** Confirm a scanner pod cannot reach PostgreSQL (`baoan-postgres.baoan.svc.cluster.local:5432`) or cloud metadata (`169.254.169.254`).

---

## 7. Rotating `BAOAN_MASTER_KEY`

To atomically re-wrap all project DEKs, sync credentials, Radar tokens, SSO secrets, TOTP secrets, and SMTP credentials to a new master key:

```bash
# 1. Scale down baoan-server during rotation
kubectl -n baoan scale deployment/baoan-server --replicas=0

# 2. Generate a new 32-byte key and run a one-shot rotation pod
NEW_KEY="$(openssl rand -hex 32)"
kubectl -n baoan run baoan-rotate-key --rm -it --restart=Never \
  --image=devcreations/baoan:latest \
  --env="BAOAN_DATABASE_URL=$(kubectl -n baoan get secret baoan-bootstrap -o jsonpath='{.data.database_url}' | base64 -d)" \
  --env="BAOAN_MASTER_KEY=$(kubectl -n baoan get secret baoan-bootstrap -o jsonpath='{.data.master_key}' | base64 -d)" \
  --env="BAOAN_NEW_MASTER_KEY=${NEW_KEY}" \
  -- --rotate-master-key

# 3. Patch baoan-bootstrap with the new master_key and scale back up
kubectl -n baoan patch secret baoan-bootstrap --type=merge \
  -p "{\"stringData\":{\"master_key\":\"${NEW_KEY}\"}}"
kubectl -n baoan scale deployment/baoan-server --replicas=1
```
