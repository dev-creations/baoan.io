import React, { useEffect, useState } from 'react'
import { Check, Copy, Cpu, Plus, ShieldAlert, Trash2 } from 'lucide-react'
import { api, MCPToken, Project } from '../api'
import { hasUnsavedChanges, snapshotFormState } from '../utils/dirty'
import { Drawer } from './Drawer'

interface Props {
  projects: Project[]
}

const MCP_SCOPE_OPTIONS = [
  {
    id: 'read',
    label: 'Read metadata, audits & alerts',
    desc: 'Inspect projects, secret keys (never values), drift checks, sync status, Radar alerts, and audit logs.',
  },
  {
    id: 'projects:write',
    label: 'Manage projects & environments',
    desc: 'Create/update projects, environments, Coolify targets, and global defaults (bounded by your role).',
  },
  {
    id: 'secrets:write',
    label: 'Write-only secret ingestion',
    desc: 'Import .env/JSON, set, copy, or delete secrets without ever reading plaintext values back.',
  },
  {
    id: 'syncs:manage',
    label: 'Manage & run syncs',
    desc: 'Create, update, delete, and trigger syncs and sync connections (subject to host allowlist).',
  },
  {
    id: 'agent:manage',
    label: 'Configure Agent Vault & issue sessions',
    desc: 'Create/update Agent Vault policies and issue short-lived bn_ag_… proxy tokens (subject to host allowlist).',
  },
  {
    id: 'radar:manage',
    label: 'Manage Secret Scanning & alerts',
    desc: 'Resolve/ignore findings, connect repositories, and trigger scans.',
  },
] as const

export function MCPTokensSection({ projects }: Props) {
  const [tokens, setTokens] = useState<MCPToken[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [createdToken, setCreatedToken] = useState<{ name: string; plain: string } | null>(null)
  const [configTab, setConfigTab] = useState<'http' | 'stdio'>('http')
  const [copiedId, setCopiedId] = useState('')

  // Create token drawer state
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['read'])
  const [limitProjects, setLimitProjects] = useState(false)
  const [projectIds, setProjectIds] = useState<string[]>([])
  const [hostsText, setHostsText] = useState('')
  const [ttlDays, setTtlDays] = useState(90)
  const [slidingWindow, setSlidingWindow] = useState(true)
  const [saving, setSaving] = useState(false)
  const [formErr, setFormErr] = useState('')
  const [initialSnap, setInitialSnap] = useState('')

  const loadTokens = async () => {
    setErr('')
    try {
      const list = await api.listMCPTokens()
      setTokens(list)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadTokens()
  }, [])

  const openCreate = () => {
    setName('')
    setScopes(['read'])
    setLimitProjects(false)
    setProjectIds([])
    setHostsText('')
    setTtlDays(90)
    setSlidingWindow(true)
    setFormErr('')
    setInitialSnap(
      snapshotFormState({
        name: '',
        scopes: ['read'],
        limitProjects: false,
        projectIds: [],
        hostsText: '',
        ttlDays: 90,
        slidingWindow: true,
      }),
    )
    setShowCreate(true)
  }

  const toggleScope = (scopeId: string) => {
    setScopes((prev) =>
      prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId],
    )
  }

  const toggleProjectId = (pid: string) => {
    setProjectIds((prev) =>
      prev.includes(pid) ? prev.filter((id) => id !== pid) : [...prev, pid],
    )
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (scopes.length === 0) {
      setFormErr('Select at least one MCP scope.')
      return
    }
    setFormErr('')
    setSaving(true)
    try {
      const allowedHosts = hostsText
        .split(/[\n,]+/)
        .map((h) => h.trim())
        .filter(Boolean)
      const res = await api.createMCPToken({
        name: name.trim(),
        scopes,
        project_ids: limitProjects ? projectIds : [],
        allowed_hosts: allowedHosts,
        ttl_days: ttlDays,
        sliding_window: ttlDays > 0 ? slidingWindow : false,
      })
      setShowCreate(false)
      setCreatedToken({ name: res.token_meta.name, plain: res.plaintext_token })
      await loadTokens()
    } catch (e2) {
      setFormErr((e2 as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleRevoke = async (tok: MCPToken) => {
    if (!confirm(`Revoke MCP token "${tok.name}"? Connected AI clients using it will stop working immediately.`)) return
    setErr('')
    try {
      await api.revokeMCPToken(tok.id)
      await loadTokens()
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const copyText = (key: string, value: string) => {
    navigator.clipboard.writeText(value)
    setCopiedId(key)
    setTimeout(() => setCopiedId(''), 1500)
  }

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://baoan.example.com'
  const tokenPlaceholder = createdToken?.plain || 'bn_mcp_your_token_here'

  const httpConfigSnippet = JSON.stringify(
    {
      mcpServers: {
        baoan: {
          url: `${origin}/mcp`,
          headers: {
            Authorization: `Bearer ${tokenPlaceholder}`,
          },
        },
      },
    },
    null,
    2,
  )

  const stdioConfigSnippet = JSON.stringify(
    {
      mcpServers: {
        baoan: {
          command: 'baoan',
          args: ['mcp', '--url', origin],
          env: {
            BAOAN_MCP_TOKEN: tokenPlaceholder,
          },
        },
      },
    },
    null,
    2,
  )

  const dirty =
    showCreate &&
    initialSnap !== '' &&
    hasUnsavedChanges(initialSnap, { name, scopes, limitProjects, projectIds, hostsText, ttlDays, slidingWindow })

  const activeTokens = tokens.filter((t) => !t.revoked_at)
  const revokedTokens = tokens.filter((t) => !!t.revoked_at)

  const projectNameById = new Map(projects.map((p) => [p.id, p.name]))

  return (
    <div className="card">
      <div className="card-header">
        <div className="row" style={{ gap: 8 }}>
          <Cpu size={15} style={{ color: 'var(--accent-text)' }} />
          <span className="card-title" data-testid="mcp-section-title">MCP Access (Zero-Secret-Read)</span>
          <span className="tag ok">No secret reads</span>
        </div>
        <button
          type="button"
          data-testid="mcp-new-token-btn"
          className="btn btn-sm btn-primary"
          onClick={openCreate}
        >
          <Plus size={13} /> New MCP token
        </button>
      </div>

      <div className="card-body form-stack" style={{ gap: 14 }}>
        <p className="hint" style={{ lineHeight: 1.5 }}>
          Connect AI clients (Antigravity, Cursor, Claude Desktop) to Baoan via Streamable HTTP (<span className="mono">{origin}/mcp</span>) or <span className="mono">baoan mcp</span> stdio bridge. MCP tokens can inspect audits, alerts, and settings, import secrets write-only, manage syncs, and configure Agent Vault sessions — but can <strong>never</strong> read plaintext secrets.
        </p>

        {err && <div className="alert err" style={{ marginBottom: 0 }}>{err}</div>}

        {createdToken && (
          <div className="alert ok" data-testid="mcp-token-created-banner" style={{ marginBottom: 0 }}>
            <div className="row-between">
              <strong style={{ fontSize: 13 }}>MCP token “{createdToken.name}” created — copy it now (shown once)</strong>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => copyText('plain', createdToken.plain)}
              >
                {copiedId === 'plain' ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy token</>}
              </button>
            </div>
            <div className="code-box" style={{ padding: '8px 10px' }}>{createdToken.plain}</div>
          </div>
        )}

        {/* Quick client config snippet */}
        <div className="rule-box" style={{ gap: 10 }}>
          <div className="row-between">
            <div className="seg-tabs" style={{ marginBottom: 0 }}>
              <button
                type="button"
                className={`seg-tab ${configTab === 'http' ? 'active' : ''}`}
                onClick={() => setConfigTab('http')}
              >
                Streamable HTTP (/mcp)
              </button>
              <button
                type="button"
                className={`seg-tab ${configTab === 'stdio' ? 'active' : ''}`}
                onClick={() => setConfigTab('stdio')}
              >
                CLI stdio (baoan mcp)
              </button>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => copyText('snippet', configTab === 'http' ? httpConfigSnippet : stdioConfigSnippet)}
            >
              {copiedId === 'snippet' ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy config</>}
            </button>
          </div>
          <pre className="code-box" style={{ margin: 0, fontSize: 11.5 }}>
            {configTab === 'http' ? httpConfigSnippet : stdioConfigSnippet}
          </pre>
        </div>

        {/* Token list */}
        {loading ? (
          <div className="hint">Loading MCP tokens…</div>
        ) : tokens.length === 0 ? (
          <div className="hint">No MCP tokens created yet.</div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Scopes</th>
                  <th>Restrictions</th>
                  <th>Last used</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {[...activeTokens, ...revokedTokens].map((t) => {
                  const isRevoked = !!t.revoked_at
                  return (
                    <tr key={t.id} style={isRevoked ? { opacity: 0.55 } : undefined}>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span style={{ fontWeight: 500 }}>{t.name}</span>
                          {isRevoked && <span className="tag err">Revoked</span>}
                        </div>
                        <div className="hint mono" style={{ fontSize: 11.5 }}>{t.token_prefix}…</div>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
                          {t.scopes.map((sc) => (
                            <span key={sc} className={`tag mono ${sc === 'agent:manage' || sc === 'syncs:manage' ? 'warn' : ''}`} style={{ fontSize: 11 }}>
                              {sc}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <div className="hint" style={{ fontSize: 12 }}>
                          {t.project_ids.length === 0
                            ? 'All my projects'
                            : t.project_ids.map((id) => projectNameById.get(id) || id.slice(0, 8)).join(', ')}
                        </div>
                        {t.allowed_hosts.length > 0 && (
                          <div className="hint mono" style={{ fontSize: 11, marginTop: 2 }}>
                            Hosts: {t.allowed_hosts.join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="hint" style={{ fontSize: 12 }}>
                        {t.last_used_at ? new Date(t.last_used_at).toLocaleString() : 'Never'}
                        {t.expires_at && (
                          <div className="row" style={{ gap: 6, marginTop: 2, flexWrap: 'wrap' }}>
                            <span style={{ fontSize: 11 }}>Expires {new Date(t.expires_at).toLocaleDateString()}</span>
                            {t.sliding_window && (
                              <span
                                className="tag ok"
                                style={{ fontSize: 10 }}
                                title={
                                  t.max_expires_at
                                    ? `Auto-extends on use until ${new Date(t.max_expires_at).toLocaleDateString()}`
                                    : 'Auto-extends on use'
                                }
                              >
                                Sliding
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {!isRevoked && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon-sm"
                            title="Revoke MCP token"
                            onClick={() => handleRevoke(t)}
                          >
                            <Trash2 size={14} />
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showCreate && (
        <Drawer
          title="New MCP token"
          dirty={dirty}
          saving={saving}
          onClose={() => setShowCreate(false)}
        >
          {({ requestClose }) => (
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreate}>
              <div className="drawer-body form-stack">
                {formErr && <div className="alert err" style={{ marginBottom: 0 }}>{formErr}</div>}

                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Token name</label>
                    <input
                      data-testid="mcp-token-name-input"
                      className="input"
                      required
                      autoFocus
                      placeholder="e.g. Antigravity Local"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="label">Expiration</label>
                    <select className="select-clean" value={ttlDays} onChange={(e) => setTtlDays(Number(e.target.value))}>
                      <option value={30}>30 days</option>
                      <option value={90}>90 days</option>
                      <option value={365}>1 year</option>
                      <option value={0}>Never expires</option>
                    </select>
                  </div>
                </div>

                {ttlDays > 0 && (
                  <label className="checkbox-row" style={{ marginTop: -4 }}>
                    <input
                      type="checkbox"
                      data-testid="mcp-sliding-window-checkbox"
                      checked={slidingWindow}
                      onChange={(e) => setSlidingWindow(e.target.checked)}
                    />
                    <span>
                      Auto-extend on use{' '}
                      <span className="hint">
                        (sliding window, hard cap {Math.min(Math.max(ttlDays * 4, 365), 3650)} days)
                      </span>
                    </span>
                  </label>
                )}

                <div className="field">
                  <label className="label">Opt-in scopes</label>
                  <div className="form-stack" style={{ gap: 8 }}>
                    {MCP_SCOPE_OPTIONS.map((opt) => (
                      <label key={opt.id} className="rule-box" style={{ padding: '10px 12px', gap: 4, cursor: 'pointer' }}>
                        <div className="row" style={{ gap: 8 }}>
                          <input
                            type="checkbox"
                            data-testid={`mcp-scope-${opt.id}`}
                            checked={scopes.includes(opt.id)}
                            onChange={() => toggleScope(opt.id)}
                          />
                          <span style={{ fontWeight: 500, fontSize: 13 }}>{opt.label}</span>
                          <span className="tag mono" style={{ fontSize: 10.5 }}>{opt.id}</span>
                        </div>
                        <span className="hint" style={{ paddingLeft: 22, fontSize: 12 }}>{opt.desc}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="field">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={limitProjects}
                      onChange={(e) => setLimitProjects(e.target.checked)}
                    />
                    Restrict to specific projects
                  </label>
                  {limitProjects && (
                    <div className="rule-box" style={{ maxHeight: 160, overflowY: 'auto', gap: 6, marginTop: 6 }}>
                      {projects.length === 0 ? (
                        <span className="hint">No projects available.</span>
                      ) : (
                        projects.map((p) => (
                          <label key={p.id} className="checkbox-row" style={{ fontSize: 12.5 }}>
                            <input
                              type="checkbox"
                              checked={projectIds.includes(p.id)}
                              onChange={() => toggleProjectId(p.id)}
                            />
                            <span>{p.name}</span>
                            <span className="hint mono" style={{ fontSize: 11 }}>{p.slug}</span>
                          </label>
                        ))
                      )}
                    </div>
                  )}
                </div>

                <div className="field">
                  <label className="label">
                    Allowed target hosts <span className="hint">(optional security allowlist)</span>
                  </label>
                  <input
                    data-testid="mcp-allowed-hosts-input"
                    className="input mono"
                    placeholder="api.github.com, *.coolify.example.com"
                    value={hostsText}
                    onChange={(e) => setHostsText(e.target.value)}
                  />
                  <div className="hint" style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 2 }}>
                    <ShieldAlert size={12} style={{ flexShrink: 0, color: 'var(--status-warn)' }} />
                    <span>
                      When set, Agent Vault policies and Sync connections created via this token can only target these hostnames (comma-separated).
                    </span>
                  </div>
                </div>
              </div>

              <div className="drawer-foot">
                <button type="button" className="btn" onClick={requestClose}>Cancel</button>
                <button type="submit" data-testid="mcp-token-create-submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Creating…' : 'Create MCP token'}
                </button>
              </div>
            </form>
          )}
        </Drawer>
      )}
    </div>
  )
}
