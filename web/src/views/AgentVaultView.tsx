import React, { useEffect, useState } from 'react'
import { Bot, Check, Copy, Download, KeyRound, Pencil, Play, Plus, RefreshCw, Shield, Trash2, X } from 'lucide-react'
import { AgentAuditEvent, AgentBundle, AgentSession, api, Project, SecretItem } from '../api'
import { hasProjectRole } from '../utils/format'
import { ActionMenu } from '../components/ActionMenu'

interface Props {
  project: Project
  proxyPort: string
}

interface DraftRule {
  secret_key: string
  allowed_hosts: string
  allowed_path_prefixes: string
  inject_as: string
  header_name: string
}

export function AgentVaultView({ project, proxyPort }: Props) {
  const canEdit = hasProjectRole(project.project_role, 'editor')
  const canAdmin = hasProjectRole(project.project_role, 'admin')

  const [tab, setTab] = useState<'policies' | 'sessions' | 'activity'>('policies')
  const [bundles, setBundles] = useState<AgentBundle[]>([])
  const [sessions, setSessions] = useState<AgentSession[]>([])
  const [events, setEvents] = useState<AgentAuditEvent[]>([])
  const [envSecrets, setEnvSecrets] = useState<SecretItem[]>([])
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  // Newly created session banner
  const [minted, setMinted] = useState<{ token: string; proxyURL: string; label: string } | null>(null)

  // Create / Edit Policy Drawer
  const [showPolicy, setShowPolicy] = useState(false)
  const [editingBundle, setEditingBundle] = useState<AgentBundle | null>(null)
  const [bName, setBName] = useState('')
  const [bEnv, setBEnv] = useState(project.environments?.[0]?.slug || 'development')
  const [bDefaultAction, setBDefaultAction] = useState('deny')
  const [rules, setRules] = useState<DraftRule[]>([
    { secret_key: '', allowed_hosts: '', allowed_path_prefixes: '/', inject_as: 'bearer', header_name: '' },
  ])
  const [mcpEnabled, setMcpEnabled] = useState(false)
  const [mcpAllow, setMcpAllow] = useState('')
  const [mcpDeny, setMcpDeny] = useState('')
  const [policyErr, setPolicyErr] = useState('')

  // Create Session Dialog
  const [sessionForBundle, setSessionForBundle] = useState<AgentBundle | null>(null)
  const [sessLabel, setSessLabel] = useState('')
  const [sessTTL, setSessTTL] = useState(60)
  const [sessSliding, setSessSliding] = useState(true)
  const [sessErr, setSessErr] = useState('')

  // Optional Proxy Test Drawer
  const [showTest, setShowTest] = useState(false)
  const [testToken, setTestToken] = useState('')
  const [testMethod, setTestMethod] = useState('GET')
  const [testURL, setTestURL] = useState('')
  const [testBody, setTestBody] = useState('')
  const [testResult, setTestResult] = useState('')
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
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  useEffect(() => {
    if (!showPolicy) return
    api.listSecrets(project.id, bEnv).then(setEnvSecrets).catch(() => setEnvSecrets([]))
  }, [showPolicy, project.id, bEnv])

  const openPolicyDrawer = () => {
    setEditingBundle(null)
    setBName('')
    setBEnv(project.environments?.[0]?.slug || 'development')
    setBDefaultAction('deny')
    setRules([{ secret_key: '', allowed_hosts: '', allowed_path_prefixes: '/', inject_as: 'bearer', header_name: '' }])
    setMcpEnabled(false)
    setMcpAllow('')
    setMcpDeny('')
    setPolicyErr('')
    setShowPolicy(true)
  }

  const openEditPolicy = (b: AgentBundle) => {
    setEditingBundle(b)
    setBName(b.name)
    setBEnv(b.environment_slug || project.environments?.[0]?.slug || 'development')
    setBDefaultAction(b.default_action || 'deny')
    setRules(
      (b.rules || []).length > 0
        ? b.rules.map((r) => ({
            secret_key: r.secret_key,
            allowed_hosts: (r.allowed_hosts || []).join(', '),
            allowed_path_prefixes: (r.allowed_path_prefixes || ['/']).join(', '),
            inject_as: r.inject_as || 'bearer',
            header_name: r.header_name || '',
          }))
        : [{ secret_key: '', allowed_hosts: '', allowed_path_prefixes: '/', inject_as: 'bearer', header_name: '' }],
    )
    setMcpEnabled(!!b.mcp_policy?.enabled)
    setMcpAllow((b.mcp_policy?.allow_tools || []).join(', '))
    setMcpDeny((b.mcp_policy?.deny_tools || []).join(', '))
    setPolicyErr('')
    setShowPolicy(true)
  }

  const updateRule = (idx: number, patch: Partial<DraftRule>) => {
    setRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)))
  }

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault()
    setPolicyErr('')
    const split = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)
    const payload = {
      name: bName,
      env: bEnv,
      folder_path: '*',
      default_action: bDefaultAction,
      rules: rules
        .filter((r) => r.secret_key.trim() && r.allowed_hosts.trim())
        .map((r) => ({
          secret_key: r.secret_key.trim(),
          allowed_hosts: split(r.allowed_hosts),
          allowed_path_prefixes: split(r.allowed_path_prefixes),
          inject_as: r.inject_as,
          ...(r.inject_as === 'header' && r.header_name ? { header_name: r.header_name.trim() } : {}),
        })),
      mcp_policy: {
        enabled: mcpEnabled,
        allow_tools: split(mcpAllow),
        deny_tools: split(mcpDeny),
      },
    }
    try {
      if (editingBundle) {
        await api.updateAgentBundle(project.id, editingBundle.id, payload)
      } else {
        await api.createAgentBundle(project.id, payload)
      }
      setShowPolicy(false)
      setEditingBundle(null)
      await loadAll()
    } catch (err) {
      setPolicyErr((err as Error).message)
    }
  }

  const handleCreateSession = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!sessionForBundle) return
    setSessErr('')
    try {
      const res = await api.createAgentSession(project.id, {
        bundle_id: sessionForBundle.id,
        label: sessLabel.trim() || `${sessionForBundle.name}-session`,
        ttl_minutes: sessTTL,
        sliding_window: sessSliding,
      })
      setMinted({ token: res.session_token, proxyURL: res.proxy_url, label: res.session.label })
      setTestToken(res.session_token)
      setSessionForBundle(null)
      setSessLabel('')
      await loadAll()
    } catch (err) {
      setSessErr((err as Error).message)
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
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="agent-heading">Agent Vault</h1>
          <p className="page-desc">
            Inject credentials on the wire for AI agents and automated workloads without exposing raw secrets.
          </p>
        </div>
        <div className={`page-actions ${!canAdmin ? 'page-actions-secondary-only' : ''}`}>
          <a
            className={`btn ${canAdmin ? 'desktop-only-action' : ''}`}
            href="/api/v1/agent/ca.crt"
            download="baoan-agent-ca.crt"
          >
            <Download size={14} /> Proxy CA
          </a>
          {canEdit && (
            <button
              data-testid="agent-test-proxy-btn"
              className={`btn ${canAdmin ? 'desktop-only-action' : ''}`}
              onClick={() => setShowTest(true)}
            >
              <Play size={14} /> Test proxy
            </button>
          )}
          {canAdmin && (
            <>
              <button data-testid="agent-new-policy-btn" className="btn btn-primary page-action-primary" onClick={openPolicyDrawer}>
                <Plus size={14} /> New policy
              </button>
              <ActionMenu
                className="mobile-only-action"
                ariaLabel="More Agent Vault actions"
                groups={[
                  {
                    label: 'Proxy tools',
                    items: [
                      ...(canEdit
                        ? [
                            {
                              id: 'test-proxy',
                              label: 'Test proxy',
                              icon: <Play size={14} />,
                              onClick: () => setShowTest(true),
                            },
                          ]
                        : []),
                      {
                        id: 'proxy-ca',
                        label: 'Download Proxy CA',
                        icon: <Download size={14} />,
                        href: '/api/v1/agent/ca.crt',
                        download: 'baoan-agent-ca.crt',
                      },
                    ],
                  },
                ]}
              />
            </>
          )}
        </div>
      </div>

      {error && <div className="alert err">{error}</div>}

      {minted && (
        <div className="alert ok">
          <div className="row-between">
            <span style={{ fontWeight: 500 }}>Session created ({minted.label}) — copy this token now, it won’t be shown again.</span>
            <div className="row">
              <button
                className="btn btn-sm"
                onClick={() => {
                  navigator.clipboard.writeText(minted.token)
                  setCopied(true)
                  setTimeout(() => setCopied(false), 1500)
                }}
              >
                {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy token'}
              </button>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setMinted(null)}><X size={14} /></button>
            </div>
          </div>
          <div className="code-box">
            {`baoan agent exec --session ${minted.token} -- <command>\n# or\nHTTPS_PROXY=${minted.proxyURL}`}
          </div>
        </div>
      )}

      <div className="seg-tabs">
        <button data-testid="agent-tab-policies" className={`seg-tab ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}>
          Access policies <span className="tab-count">{bundles.length}</span>
        </button>
        <button data-testid="agent-tab-sessions" className={`seg-tab ${tab === 'sessions' ? 'active' : ''}`} onClick={() => setTab('sessions')}>
          Sessions <span className="tab-count">{sessions.length}</span>
        </button>
        <button data-testid="agent-tab-activity" className={`seg-tab ${tab === 'activity' ? 'active' : ''}`} onClick={() => setTab('activity')}>
          Activity <span className="tab-count">{events.length}</span>
        </button>
      </div>

      {tab === 'policies' && (
        <div className="card">
          <div className="table-scroll">
            {bundles.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Bot size={18} /></div>
                <div className="empty-title">No access policies yet</div>
                <p className="empty-desc">
                  Define which secrets can be injected into specific hostnames and paths, and optionally restrict MCP tool calls.
                </p>
                {canAdmin && (
                  <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openPolicyDrawer}>
                    <Plus size={14} /> New policy
                  </button>
                )}
              </div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Policy</th>
                    <th>Credential rules</th>
                    <th>MCP filter</th>
                    {(canEdit || canAdmin) && <th style={{ textAlign: 'right' }}>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {bundles.map((b) => (
                    <tr key={b.id}>
                      <td>
                        <div style={{ fontWeight: 500 }}>{b.name}</div>
                        <div className="hint">{b.environment_slug} · unmatched: {b.default_action}</div>
                      </td>
                      <td>
                        <div className="form-stack" style={{ gap: 4 }}>
                          {(b.rules || []).map((r, i) => (
                            <div key={i} className="mono" style={{ fontSize: 12 }}>
                              <span>{r.secret_key}</span>
                              <span style={{ color: 'var(--text-muted)' }}> → {r.allowed_hosts.join(', ')}</span>
                            </div>
                          ))}
                        </div>
                      </td>
                      <td>
                        {b.mcp_policy?.enabled ? (
                          <span className="tag ok">Active</span>
                        ) : (
                          <span className="hint">Disabled</span>
                        )}
                      </td>
                      {(canEdit || canAdmin) && (
                        <td>
                          <div className="row" style={{ justifyContent: 'flex-end', gap: 6 }}>
                            {canEdit && (
                              <button
                                className="btn btn-sm"
                                onClick={() => {
                                  setSessErr('')
                                  setSessionForBundle(b)
                                  setSessLabel('')
                                  setSessTTL(60)
                                  setSessSliding(true)
                                }}
                              >
                                <KeyRound size={12} /> Create session
                              </button>
                            )}
                            {canAdmin && (
                              <>
                                <button className="btn btn-ghost btn-icon-sm" title="Edit policy" onClick={() => openEditPolicy(b)}>
                                  <Pencil size={14} />
                                </button>
                                <button
                                  className="btn btn-ghost btn-icon-sm"
                                  title="Delete policy"
                                  onClick={async () => {
                                    if (!confirm(`Delete policy "${b.name}"?`)) return
                                    await api.deleteAgentBundle(project.id, b.id)
                                    await loadAll()
                                  }}
                                >
                                  <Trash2 size={14} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'sessions' && (
        <div className="card">
          <div className="table-scroll">
            {sessions.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><KeyRound size={18} /></div>
                <div className="empty-title">No agent sessions</div>
                <p className="empty-desc">
                  {bundles.length === 0
                    ? 'Create an access policy first to start issuing short-lived proxy sessions.'
                    : 'Issue a short-lived session token from any policy to authenticate an agent with the proxy.'}
                </p>
                {bundles.length === 0 ? (
                  canAdmin && (
                    <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openPolicyDrawer}>
                      <Plus size={14} /> New policy
                    </button>
                  )
                ) : (
                  canEdit && (
                    <button
                      className="btn btn-primary"
                      style={{ marginTop: 6 }}
                      onClick={() => { setSessErr(''); setSessionForBundle(bundles[0]); setSessLabel(''); setSessTTL(60); setSessSliding(true) }}
                    >
                      <KeyRound size={14} /> Create session
                    </button>
                  )
                )}
              </div>
            ) : (
              <table>
                <thead>
                  <tr><th>Session</th><th>Policy</th><th>Token prefix</th><th>Expires</th><th>Status</th>{canEdit && <th style={{ textAlign: 'right' }}>Actions</th>}</tr>
                </thead>
                <tbody>
                  {sessions.map((s) => {
                    const expired =
                      new Date(s.expires_at).getTime() < Date.now() ||
                      (!!s.max_expires_at && new Date(s.max_expires_at).getTime() < Date.now())
                    return (
                      <tr key={s.id}>
                        <td style={{ fontWeight: 500 }}>{s.label}</td>
                        <td>{s.bundle_name}</td>
                        <td className="mono hint">{s.token_prefix}…</td>
                        <td className="hint">
                          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                            <span>{new Date(s.expires_at).toLocaleString()}</span>
                            {s.sliding_window && (
                              <span
                                className="tag ok"
                                style={{ fontSize: 10 }}
                                title={
                                  s.max_expires_at
                                    ? `Auto-extends on activity until ${new Date(s.max_expires_at).toLocaleString()}`
                                    : 'Auto-extends on activity'
                                }
                              >
                                Sliding
                              </span>
                            )}
                          </div>
                          {s.sliding_window && s.max_expires_at && (
                            <div style={{ fontSize: 11, marginTop: 2 }}>
                              Hard cap {new Date(s.max_expires_at).toLocaleString()}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className={`status-dot ${s.revoked_at ? 'err' : expired ? '' : 'ok'}`}>
                            {s.revoked_at ? 'Revoked' : expired ? 'Expired' : 'Active'}
                          </span>
                        </td>
                        {canEdit && (
                          <td style={{ textAlign: 'right' }}>
                            {!s.revoked_at && !expired && (
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={async () => {
                                  await api.revokeAgentSession(project.id, s.id)
                                  await loadAll()
                                }}
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'activity' && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">Proxy traffic log</span>
            <button className="btn btn-sm" onClick={loadAll}><RefreshCw size={12} /> Refresh</button>
          </div>
          <div className="table-scroll">
            {events.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Shield size={18} /></div>
                <div className="empty-title">No proxy activity recorded</div>
                <p className="empty-desc">Requests routed through the Agent Vault proxy on port {proxyPort} will appear here.</p>
              </div>
            ) : (
              <table>
                <thead>
                  <tr><th>Result</th><th>Target</th><th>Injected</th><th>MCP tool</th><th>Status</th><th>Time</th></tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id}>
                      <td>
                        <span className={`status-dot ${ev.decision === 'injected' ? 'ok' : ev.decision.startsWith('blocked') ? 'err' : 'warn'}`}>
                          {ev.decision.replace('_', ' ')}
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>{ev.method} {ev.target_host}{ev.target_path}</td>
                      <td className="mono hint">{(ev.injected_secrets || []).join(', ') || '—'}</td>
                      <td className="mono hint">{ev.mcp_tool || '—'}</td>
                      <td className="mono hint">
                        {ev.status_code} · {ev.latency_ms}ms
                        {ev.redacted_response_count > 0 && <span className="tag warn" style={{ marginLeft: 6 }}>{ev.redacted_response_count} redacted</span>}
                      </td>
                      <td className="hint">{new Date(ev.created_at).toLocaleTimeString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Create / Edit Policy Drawer */}
      {showPolicy && (
        <div className="overlay" onClick={() => setShowPolicy(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">{editingBundle ? `Edit ${editingBundle.name}` : 'New access policy'}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowPolicy(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSavePolicy}>
              <div className="drawer-body form-stack">
                {policyErr && <div className="alert err" style={{ marginBottom: 0 }}>{policyErr}</div>}
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Policy name</label>
                    <input className="input" required autoFocus placeholder="e.g. Coding agent" value={bName} onChange={(e) => setBName(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Environment</label>
                    <select className="select-clean" value={bEnv} onChange={(e) => setBEnv(e.target.value)}>
                      {(project.environments || []).map((e) => <option key={e.id} value={e.slug}>{e.name}</option>)}
                    </select>
                  </div>
                </div>

                <div className="field">
                  <label className="label">Unmatched requests</label>
                  <select className="select-clean" value={bDefaultAction} onChange={(e) => setBDefaultAction(e.target.value)}>
                    <option value="deny">Block requests not matching a rule (recommended)</option>
                    <option value="passthrough">Allow without injecting credentials</option>
                  </select>
                </div>

                <div className="row-between" style={{ marginTop: 4 }}>
                  <span className="label">Credential injection rules</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setRules((r) => [...r, { secret_key: '', allowed_hosts: '', allowed_path_prefixes: '/', inject_as: 'bearer', header_name: '' }])}
                  >
                    <Plus size={12} /> Add rule
                  </button>
                </div>

                <datalist id="baoan-env-secret-keys">
                  {envSecrets.map((s) => <option key={s.id} value={s.key} />)}
                </datalist>

                {rules.map((rule, idx) => (
                  <div className="rule-box" key={idx}>
                    <div className="row-between">
                      <span className="hint">Rule {idx + 1}</span>
                      {rules.length > 1 && (
                        <button type="button" className="btn btn-ghost btn-icon-sm" onClick={() => setRules((r) => r.filter((_, i) => i !== idx))}>
                          <Trash2 size={13} />
                        </button>
                      )}
                    </div>
                    <div className="form-grid-2">
                      <div className="field">
                        <label className="label">Secret key</label>
                        <input
                          className="input mono"
                          list="baoan-env-secret-keys"
                          required
                          placeholder="OPENAI_API_KEY"
                          value={rule.secret_key}
                          onChange={(e) => updateRule(idx, { secret_key: e.target.value })}
                        />
                      </div>
                      <div className="field">
                        <label className="label">Injection method</label>
                        <select className="select-clean" value={rule.inject_as} onChange={(e) => updateRule(idx, { inject_as: e.target.value })}>
                          <option value="bearer">Bearer token</option>
                          <option value="header">Custom header</option>
                          <option value="query">Query parameter</option>
                        </select>
                      </div>
                    </div>
                    {rule.inject_as === 'header' && (
                      <div className="field">
                        <label className="label">Header name</label>
                        <input className="input mono" placeholder="X-API-Key" value={rule.header_name} onChange={(e) => updateRule(idx, { header_name: e.target.value })} />
                      </div>
                    )}
                    <div className="form-grid-2">
                      <div className="field">
                        <label className="label">Allowed hosts</label>
                        <input
                          className="input mono"
                          required
                          placeholder="api.openai.com"
                          value={rule.allowed_hosts}
                          onChange={(e) => updateRule(idx, { allowed_hosts: e.target.value })}
                        />
                      </div>
                      <div className="field">
                        <label className="label">Path prefix</label>
                        <input
                          className="input mono"
                          placeholder="/v1/"
                          value={rule.allowed_path_prefixes}
                          onChange={(e) => updateRule(idx, { allowed_path_prefixes: e.target.value })}
                        />
                      </div>
                    </div>
                  </div>
                ))}

                <div className="divider" />

                <label className="checkbox-row">
                  <input type="checkbox" checked={mcpEnabled} onChange={(e) => setMcpEnabled(e.target.checked)} />
                  Restrict MCP tool calls
                </label>

                {mcpEnabled && (
                  <div className="form-grid-2">
                    <div className="field">
                      <label className="label">Allow patterns</label>
                      <input className="input mono" placeholder="read_*, list_*" value={mcpAllow} onChange={(e) => setMcpAllow(e.target.value)} />
                    </div>
                    <div className="field">
                      <label className="label">Deny patterns</label>
                      <input className="input mono" placeholder="delete_*, drop_*" value={mcpDeny} onChange={(e) => setMcpDeny(e.target.value)} />
                    </div>
                  </div>
                )}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowPolicy(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">{editingBundle ? 'Save changes' : 'Create policy'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create Session Dialog */}
      {sessionForBundle && (
        <div className="dialog-overlay" onClick={() => setSessionForBundle(null)}>
          <div className="dialog" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Create session</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setSessionForBundle(null)}><X size={15} /></button>
            </div>
            <form onSubmit={handleCreateSession}>
              <div className="card-body form-stack">
                {sessErr && <div className="alert err" style={{ marginBottom: 0 }}>{sessErr}</div>}
                <div className="field">
                  <label className="label">Policy</label>
                  <select
                    className="select-clean"
                    value={sessionForBundle.id}
                    onChange={(e) => {
                      const next = bundles.find((b) => b.id === e.target.value)
                      if (next) setSessionForBundle(next)
                    }}
                  >
                    {bundles.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                  </select>
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Session label</label>
                    <input className="input" autoFocus placeholder="e.g. ci-agent-run" value={sessLabel} onChange={(e) => setSessLabel(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Expires in (minutes)</label>
                    <input className="input mono" type="number" min={1} max={1440} value={sessTTL} onChange={(e) => setSessTTL(Number(e.target.value))} />
                  </div>
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    data-testid="agent-session-sliding-checkbox"
                    checked={sessSliding}
                    onChange={(e) => setSessSliding(e.target.checked)}
                  />
                  <span>
                    Auto-extend on activity{' '}
                    <span className="hint">
                      (sliding window, hard cap {Math.round(Math.min(Math.max(Math.max(1, sessTTL || 60) * 4, 1440), 43200) / 60)}h)
                    </span>
                  </span>
                </label>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setSessionForBundle(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Issue token</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Proxy Test Drawer */}
      {showTest && (
        <div className="overlay" onClick={() => setShowTest(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Test proxy request</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowTest(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleRunTest}>
              <div className="drawer-body form-stack">
                <div className="field">
                  <label className="label">Session token</label>
                  <input className="input mono" required placeholder="bn_ag_..." value={testToken} onChange={(e) => setTestToken(e.target.value)} />
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Method</label>
                    <select className="select-clean" value={testMethod} onChange={(e) => setTestMethod(e.target.value)}>
                      <option value="GET">GET</option>
                      <option value="POST">POST</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Target URL</label>
                    <input className="input mono" required placeholder="https://api.example.com/v1/..." value={testURL} onChange={(e) => setTestURL(e.target.value)} />
                  </div>
                </div>
                <div className="field">
                  <label className="label">Request body <span className="hint">(optional)</span></label>
                  <textarea className="textarea" rows={4} placeholder='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"..."}}' value={testBody} onChange={(e) => setTestBody(e.target.value)} />
                </div>
                {testResult && (
                  <div className="field">
                    <label className="label">Response</label>
                    <div className="code-box">{testResult}</div>
                  </div>
                )}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowTest(false)}>Close</button>
                <button type="submit" className="btn btn-primary" disabled={testing}>
                  {testing ? 'Sending…' : 'Send request'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
