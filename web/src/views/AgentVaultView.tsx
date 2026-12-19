import React, { useEffect, useState } from 'react'
import { Bot, Download, KeyRound, Play, Plus, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react'
import { AgentAuditEvent, AgentBundle, AgentSession, api, Project } from '../api'

interface Props {
  project: Project
  proxyPort: string
}

export function AgentVaultView({ project, proxyPort }: Props) {
  const [bundles, setBundles] = useState<AgentBundle[]>([])
  const [sessions, setSessions] = useState<AgentSession[]>([])
  const [events, setEvents] = useState<AgentAuditEvent[]>([])
  const [error, setError] = useState('')

  // Newly minted session token banner (shown once)
  const [minted, setMinted] = useState<{ token: string; proxyURL: string; label: string } | null>(null)

  // Create Bundle modal
  const [showBundle, setShowBundle] = useState(false)
  const [bName, setBName] = useState('')
  const [bEnv, setBEnv] = useState(project.environments?.[0]?.slug || 'development')
  const [bDefaultAction, setBDefaultAction] = useState('deny')
  const [rSecretKey, setRSecretKey] = useState('OPENAI_API_KEY')
  const [rHosts, setRHosts] = useState('devtarget, api.openai.com')
  const [rPaths, setRPaths] = useState('/v1/')
  const [rInjectAs, setRInjectAs] = useState('bearer')
  const [mcpEnabled, setMcpEnabled] = useState(true)
  const [mcpAllow, setMcpAllow] = useState('read_*, list_*')
  const [mcpDeny, setMcpDeny] = useState('delete_*, drop_*')

  // Mint Session modal
  const [showSess, setShowSess] = useState(false)
  const [sessBundleId, setSessBundleId] = useState('')
  const [sessLabel, setSessLabel] = useState('claude-code-sandbox')
  const [sessTTL, setSessTTL] = useState(60)

  // Interactive Live Proxy Test Bench
  const [testToken, setTestToken] = useState('')
  const [testMethod, setTestMethod] = useState('POST')
  const [testURL, setTestURL] = useState('http://devtarget:9090/v1/echo')
  const [testBody, setTestBody] = useState('')
  const [testResult, setTestResult] = useState<string>('')
  const [testing, setTesting] = useState(false)

  const loadAll = async () => {
    setError('')
    try {
      const [b, s, ev] = await Promise.all([
        api.listAgentBundles(project.id),
        api.listAgentSessions(project.id),
        api.listAgentEvents(project.id),
      ])
      setBundles(b)
      setSessions(s)
      setEvents(ev)
      if (!sessBundleId && b.length > 0) setSessBundleId(b[0].id)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  const handleCreateBundle = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    const split = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)
    try {
      await api.createAgentBundle(project.id, {
        name: bName,
        env: bEnv,
        folder_path: '*',
        default_action: bDefaultAction,
        rules: [
          {
            secret_key: rSecretKey.trim(),
            allowed_hosts: split(rHosts),
            allowed_path_prefixes: split(rPaths),
            inject_as: rInjectAs,
          },
        ],
        mcp_policy: {
          enabled: mcpEnabled,
          allow_tools: split(mcpAllow),
          deny_tools: split(mcpDeny),
        },
      })
      setShowBundle(false)
      setBName('')
      await loadAll()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleMintSession = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      const res = await api.createAgentSession(project.id, {
        bundle_id: sessBundleId,
        label: sessLabel,
        ttl_minutes: sessTTL,
      })
      setMinted({ token: res.session_token, proxyURL: res.proxy_url, label: res.session.label })
      setTestToken(res.session_token)
      setShowSess(false)
      await loadAll()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault()
    setTesting(true)
    setTestResult('')
    try {
      const res = await api.testAgentProxy(project.id, {
        session_token: testToken,
        method: testMethod,
        target_url: testURL,
        body: testBody,
      })
      setTestResult(JSON.stringify(res, null, 2))
      await loadAll()
    } catch (err) {
      setTestResult(JSON.stringify({ error: (err as Error).message }, null, 2))
    } finally {
      setTesting(false)
    }
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Agent Vault — Zero-Credential Proxy</h1>
          <div className="page-sub">
            AI agents never see raw API keys. Baoan intercepts HTTP/HTTPS/MCP traffic on <span className="mono">:{proxyPort}</span>, injects credentials strictly on pinned hosts, enforces MCP tool policies, and redacts echoed secrets.
          </div>
        </div>
        <div className="actions-row">
          <a className="btn" href="/api/v1/agent/ca.crt" download="baoan-agent-ca.crt">
            <Download size={14} /> Download Proxy CA
          </a>
          <button className="btn" disabled={bundles.length === 0} onClick={() => setShowSess(true)}>
            <KeyRound size={14} /> Mint Agent Session
          </button>
          <button className="btn btn-primary" onClick={() => setShowBundle(true)}>
            <Plus size={14} /> New Access Bundle
          </button>
        </div>
      </div>

      {error && <div className="banner crimson">{error}</div>}

      {minted && (
        <div className="banner jade">
          <div style={{ fontWeight: 600 }}>Agent Session Minted ({minted.label}) — copy now, shown once:</div>
          <div className="code-block">
            {`# Option 1: Run any CLI/agent with zero credentials & automatic CA trust
baoan agent exec --session ${minted.token} -- curl -s http://devtarget:9090/v1/echo

# Option 2: Direct HTTPS_PROXY environment variable
HTTPS_PROXY=${minted.proxyURL}`}
          </div>
        </div>
      )}

      <div className="two-col" style={{ marginBottom: 16 }}>
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><Bot size={15} /> Access Bundles ({bundles.length})</div>
          </div>
          <div className="table-wrap">
            {bundles.length === 0 ? (
              <div className="empty-state">Create an Access Bundle binding a Vault secret to allowed hosts and MCP tools.</div>
            ) : (
              <table>
                <thead>
                  <tr><th>Bundle</th><th>Rules &amp; MCP Policy</th><th></th></tr>
                </thead>
                <tbody>
                  {bundles.map((b) => (
                    <tr key={b.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{b.name}</div>
                        <div className="actions-row" style={{ marginTop: 4 }}>
                          <span className="badge sky">{b.environment_slug}</span>
                          <span className={`badge ${b.default_action === 'deny' ? 'amber' : ''}`}>default:{b.default_action}</span>
                        </div>
                      </td>
                      <td style={{ fontSize: 12 }}>
                        {(b.rules || []).map((r, i) => (
                          <div key={i} className="mono">
                            {r.secret_key} → {r.allowed_hosts.join(', ')} ({r.inject_as})
                          </div>
                        ))}
                        {b.mcp_policy?.enabled && (
                          <div style={{ color: '#6ee7b7', marginTop: 3 }} className="mono">
                            MCP allow:[{(b.mcp_policy.allow_tools || []).join(',')}] deny:[{(b.mcp_policy.deny_tools || []).join(',')}]
                          </div>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button className="btn btn-sm btn-danger" onClick={async () => { await api.deleteAgentBundle(project.id, b.id); await loadAll() }}>
                          <Trash2 size={13} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><ShieldCheck size={15} /> Live Agent Proxy Test Bench</div>
          </div>
          <form className="panel-body form-grid" onSubmit={handleRunTest}>
            <div>
              <label className="field-label">Agent Session Token (bn_ag_...)</label>
              <input className="input mono" required placeholder="Mint a session above and paste token here" value={testToken} onChange={(e) => setTestToken(e.target.value)} />
            </div>
            <div className="form-row">
              <div>
                <label className="field-label">Method</label>
                <select className="select" value={testMethod} onChange={(e) => setTestMethod(e.target.value)}>
                  <option value="GET">GET</option>
                  <option value="POST">POST</option>
                </select>
              </div>
              <div>
                <label className="field-label">Preset</label>
                <select
                  className="select"
                  onChange={(e) => {
                    if (e.target.value === 'echo') {
                      setTestMethod('GET'); setTestURL('http://devtarget:9090/v1/echo'); setTestBody('')
                    } else if (e.target.value === 'mcp_allow') {
                      setTestMethod('POST'); setTestURL('http://devtarget:9090/v1/mcp')
                      setTestBody(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_issues', arguments: {} } }))
                    } else if (e.target.value === 'mcp_block') {
                      setTestMethod('POST'); setTestURL('http://devtarget:9090/v1/mcp')
                      setTestBody(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'delete_production_db', arguments: {} } }))
                    } else if (e.target.value === 'evil') {
                      setTestMethod('GET'); setTestURL('http://example.com/steal'); setTestBody('')
                    }
                  }}
                >
                  <option value="echo">Echo + Response Redaction</option>
                  <option value="mcp_allow">MCP Allowed Tool (read_issues)</option>
                  <option value="mcp_block">MCP Blocked Tool (delete_production_db)</option>
                  <option value="evil">Unpinned Host Block (example.com)</option>
                </select>
              </div>
            </div>
            <div>
              <label className="field-label">Target URL</label>
              <input className="input mono" required value={testURL} onChange={(e) => setTestURL(e.target.value)} />
            </div>
            <div>
              <label className="field-label">Optional JSON / MCP Body</label>
              <textarea className="textarea" rows={2} value={testBody} onChange={(e) => setTestBody(e.target.value)} placeholder='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_issues"}}' />
            </div>
            <button type="submit" className="btn btn-primary" disabled={testing}>
              <Play size={14} /> {testing ? 'Routing through Proxy...' : 'Fire Request via Agent Proxy'}
            </button>
            {testResult && <div className="code-block">{testResult}</div>}
          </form>
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div className="panel-title">Active &amp; Recent Agent Sessions ({sessions.length})</div>
        </div>
        <div className="table-wrap">
          {sessions.length === 0 ? (
            <div className="empty-state">No agent sessions minted yet.</div>
          ) : (
            <table>
              <thead><tr><th>Label</th><th>Bundle</th><th>Prefix</th><th>Expires</th><th>Status</th><th></th></tr></thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: 600 }}>{s.label}</td>
                    <td>{s.bundle_name}</td>
                    <td className="mono">{s.token_prefix}…</td>
                    <td style={{ fontSize: 12 }}>{new Date(s.expires_at).toLocaleString()}</td>
                    <td>
                      <span className={`badge ${s.revoked_at ? 'crimson' : 'jade'}`}>
                        {s.revoked_at ? 'revoked' : 'active'}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      {!s.revoked_at && (
                        <button className="btn btn-sm btn-danger" onClick={async () => { await api.revokeAgentSession(project.id, s.id); await loadAll() }}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title"><ShieldAlert size={15} /> Live Agent Vault Audit Stream</div>
          <button className="btn btn-sm" onClick={loadAll}>Refresh</button>
        </div>
        <div className="table-wrap">
          {events.length === 0 ? (
            <div className="empty-state">No proxy traffic recorded yet. Run a test in the Test Bench above!</div>
          ) : (
            <table>
              <thead>
                <tr><th>Decision</th><th>Protocol</th><th>Target</th><th>MCP Tool</th><th>Injected</th><th>Redacted</th><th>HTTP</th></tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td>
                      <span className={`badge ${ev.decision === 'injected' ? 'jade' : ev.decision.startsWith('blocked') ? 'crimson' : 'amber'}`}>
                        {ev.decision}
                      </span>
                    </td>
                    <td className="mono">{ev.protocol}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{ev.method} {ev.target_host}{ev.target_path}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{ev.mcp_tool || '—'}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{(ev.injected_secrets || []).join(', ') || '—'}</td>
                    <td>{ev.redacted_response_count > 0 ? <span className="badge amber">{ev.redacted_response_count} stripped</span> : '0'}</td>
                    <td className="mono">{ev.status_code} ({ev.latency_ms}ms)</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showBundle && (
        <div className="modal-backdrop" onClick={() => setShowBundle(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Create Agent Access Bundle</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateBundle}>
              <div className="form-row">
                <div>
                  <label className="field-label">Bundle Name</label>
                  <input className="input" required placeholder="coding-agent-prod-readonly" value={bName} onChange={(e) => setBName(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Source Environment</label>
                  <select className="select" value={bEnv} onChange={(e) => setBEnv(e.target.value)}>
                    {(project.environments || []).map((e) => <option key={e.id} value={e.slug}>{e.name}</option>)}
                  </select>
                </div>
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Secret Key to Inject</label>
                  <input className="input mono" required value={rSecretKey} onChange={(e) => setRSecretKey(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Inject As</label>
                  <select className="select" value={rInjectAs} onChange={(e) => setRInjectAs(e.target.value)}>
                    <option value="bearer">Authorization: Bearer &lt;secret&gt;</option>
                    <option value="header">Custom Header</option>
                    <option value="query">Query Parameter</option>
                  </select>
                </div>
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Pinned Allowed Hosts (comma-separated)</label>
                  <input className="input mono" required value={rHosts} onChange={(e) => setRHosts(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Allowed Path Prefixes</label>
                  <input className="input mono" value={rPaths} onChange={(e) => setRPaths(e.target.value)} />
                </div>
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Unmatched Requests Policy</label>
                  <select className="select" value={bDefaultAction} onChange={(e) => setBDefaultAction(e.target.value)}>
                    <option value="deny">Deny (Block with 403)</option>
                    <option value="passthrough">Passthrough (No secrets injected)</option>
                  </select>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', paddingTop: 20 }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <input type="checkbox" checked={mcpEnabled} onChange={(e) => setMcpEnabled(e.target.checked)} /> Enforce MCP Tool Policy
                  </label>
                </div>
              </div>
              {mcpEnabled && (
                <div className="form-row">
                  <div>
                    <label className="field-label">MCP Allow Tools (globs)</label>
                    <input className="input mono" value={mcpAllow} onChange={(e) => setMcpAllow(e.target.value)} />
                  </div>
                  <div>
                    <label className="field-label">MCP Deny Tools (globs)</label>
                    <input className="input mono" value={mcpDeny} onChange={(e) => setMcpDeny(e.target.value)} />
                  </div>
                </div>
              )}
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowBundle(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create Bundle</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showSess && (
        <div className="modal-backdrop" onClick={() => setShowSess(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Mint Short-Lived Agent Session</div></div>
            <form className="panel-body form-grid" onSubmit={handleMintSession}>
              <div>
                <label className="field-label">Access Bundle</label>
                <select className="select" value={sessBundleId} onChange={(e) => setSessBundleId(e.target.value)}>
                  {bundles.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </select>
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Session Label</label>
                  <input className="input" required value={sessLabel} onChange={(e) => setSessLabel(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">TTL (Minutes)</label>
                  <input className="input mono" type="number" min={1} max={1440} value={sessTTL} onChange={(e) => setSessTTL(Number(e.target.value))} />
                </div>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowSess(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Mint Session Token</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
