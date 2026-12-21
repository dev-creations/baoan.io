# Agent Vault

Agent Vault is a zero-credential HTTP/HTTPS and MCP proxy built into Baoan. It allows AI agents, coding assistants, and automated tools to call external APIs and MCP servers **without ever holding or viewing raw API keys**.

---

## How It Works

1. You create an **Access Policy** in Baoan mapping specific project secrets to explicit hostnames, path prefixes, and injection methods (Bearer token, custom header, or query parameter).
2. You issue a short-lived **Session Token** (`bn_ag_...`) tied to that policy.
3. The agent runs with `HTTPS_PROXY` pointed at Baoan's Agent Vault proxy (port `8443` by default) and trusts Baoan's local Proxy CA (`/api/v1/agent/ca.crt`).
4. When the agent makes an outbound request:
   - Baoan intercepts the request inside the proxy.
   - If the request targets an **MCP JSON-RPC `tools/call`** payload and MCP filtering is enabled, Baoan evaluates your allow/deny glob patterns before forwarding.
   - If the target host and path match a policy rule, Baoan decrypts the secret in memory and injects it on the wire.
   - If the target host is not permitted and the policy's unmatched action is `deny`, Baoan blocks the request with `403 Forbidden`.
   - Before dialing upstream, Baoan's SSRF guard blocks loopback, RFC1918 private networks, and cloud metadata IPs (`169.254.169.254`) after DNS resolution.
   - Before returning the upstream response to the agent, Baoan scans the response body for any active session secret (raw, URL-encoded, and Base64 variants) and replaces leaks with `[REDACTED_BY_BAOAN]`.
   - Every request decision is recorded in **Agent Vault → Activity**.

---

## Running an Agent Through Agent Vault

### Using the Baoan CLI (Recommended)

The `baoan agent exec` command automatically downloads the Proxy CA certificate and configures `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` for the child process:

```bash
export BAOAN_URL=https://secrets.example.com
baoan agent exec \
  --session bn_ag_... \
  --proxy baoan-internal:8443 \
  -- <agent-command>
```

For **unbypassable sandboxed execution** (blocking direct internet egress so even a prompt-injected agent cannot bypass Agent Vault), run with `--sandbox docker` (optionally `--runtime runsc` for gVisor) or `--sandbox kubernetes`:

```bash
# Hardened Docker sandbox on an internal-only network (VPS / local)
baoan agent exec \
  --session bn_ag_... \
  --sandbox docker \
  --runtime runsc \
  --image node:26-alpine \
  --network baoan-agent-isolated \
  --proxy baoan:8443 \
  -- node agent.mjs
```

See [Sandboxes (VPS / Docker / gVisor & Kubernetes)](sandboxes.md) for full Docker and Kubernetes `NetworkPolicy` setup instructions.

### Manual Configuration

1. Download the Proxy CA certificate:
   ```bash
   curl -fsSL https://secrets.example.com/api/v1/agent/ca.crt -o baoan-agent-ca.crt
   ```
2. Export the proxy and CA variables in your agent sandbox:
   ```bash
   export HTTPS_PROXY="http://baoan:bn_ag_...@baoan-internal:8443"
   export HTTP_PROXY="$HTTPS_PROXY"
   export SSL_CERT_FILE="$(pwd)/baoan-agent-ca.crt"
   export NODE_EXTRA_CA_CERTS="$(pwd)/baoan-agent-ca.crt"
   export REQUESTS_CA_BUNDLE="$(pwd)/baoan-agent-ca.crt"
   ```

---

## MCP Tool Filtering

When **Restrict MCP tool calls** is enabled on an Access Policy, Baoan inspects JSON-RPC 2.0 `tools/call` payloads and evaluates `params.name` against glob patterns:

- **Deny patterns** always take precedence over allow patterns (e.g., `delete_*`, `drop_*`, `*_destroy`).
- **Allow patterns** restrict execution to matching tool names only when specified (e.g., `read_*`, `list_*`, `github.get_*`).
- Blocked calls immediately return HTTP `403` with JSON-RPC error code `-32003` without ever reaching the upstream MCP server.

---

## Security Recommendations

- **Never expose port `8443` publicly.** Run the proxy on an internal Docker network or private overlay (Tailscale/WireGuard).
- Keep `BAOAN_AGENT_ALLOW_PRIVATE_UPSTREAM=false` in production so agents cannot probe internal services or cloud instance metadata endpoints.
- Use short session TTLs (e.g., 30–60 minutes) and revoke sessions immediately when an agent run finishes.
