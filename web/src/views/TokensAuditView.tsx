import React, { useEffect, useState } from 'react'
import { Check, Copy, Key, Plus, RefreshCw, Trash2, X } from 'lucide-react'
import { api, AuditLog, Project, ServiceToken } from '../api'

interface Props {
  project: Project
  onProjectDeleted: () => void
}

const SCOPE_OPTIONS = [
  { id: 'secrets:read', label: 'Read secrets' },
  { id: 'secrets:write', label: 'Write secrets' },
  { id: 'syncs:manage', label: 'Manage syncs' },
  { id: 'agent:manage', label: 'Manage Agent Vault' },
  { id: 'radar:manage', label: 'Manage secret scanning' },
]

export function TokensAuditView({ project, onProjectDeleted }: Props) {
  const [tab, setTab] = useState<'tokens' | 'audit' | 'settings'>('tokens')
  const [tokens, setTokens] = useState<ServiceToken[]>([])
  const [logs, setLogs] = useState<AuditLog[]>([])
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['secrets:read'])
  const [ttlDays, setTtlDays] = useState(90)
  const [createdToken, setCreatedToken] = useState('')
  const [copied, setCopied] = useState(false)

  const loadAll = async () => {
    const [t, l] = await Promise.all([api.listServiceTokens(project.id), api.listAuditLogs(project.id)])
    setTokens(t)
    setLogs(l)
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  const toggleScope = (scopeId: string) => {
    setSelectedScopes((prev) => (prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId]))
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    const res = await api.createServiceToken(project.id, {
      name,
      scopes: selectedScopes.length > 0 ? selectedScopes : ['secrets:read'],
      environment_slugs: ['*'],
      ttl_days: ttlDays,
    })
    setCreatedToken(res.plaintext_token)
    setShowCreate(false)
    setName('')
    setSelectedScopes(['secrets:read'])
    await loadAll()
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Access &amp; Audit</h1>
          <p className="page-desc">Manage machine tokens, review activity, and configure project settings.</p>
        </div>
        {tab === 'tokens' && (
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
            <Plus size={14} /> New service token
          </button>
        )}
      </div>

      {createdToken && (
        <div className="alert ok">
          <div className="row-between">
            <span style={{ fontWeight: 500 }}>Service token created — copy now, it cannot be viewed again.</span>
            <div className="row">
              <button
                className="btn btn-sm"
                onClick={() => {
                  navigator.clipboard.writeText(createdToken)
                  setCopied(true)
                  setTimeout(() => setCopied(false), 1500)
                }}
              >
                {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy token'}
              </button>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setCreatedToken('')}><X size={14} /></button>
            </div>
          </div>
          <div className="code-box">{createdToken}</div>
        </div>
      )}

      <div className="seg-tabs">
        <button className={`seg-tab ${tab === 'tokens' ? 'active' : ''}`} onClick={() => setTab('tokens')}>
          Service tokens <span className="tab-count">{tokens.length}</span>
        </button>
        <button className={`seg-tab ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
          Audit log
        </button>
        <button className={`seg-tab ${tab === 'settings' ? 'active' : ''}`} onClick={() => setTab('settings')}>
          Project settings
        </button>
      </div>

      {tab === 'tokens' && (
        <div className="card">
          <div className="table-scroll">
            {tokens.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Key size={18} /></div>
                <div className="empty-title">No service tokens</div>
                <p className="empty-desc">Create a scoped token to authenticate the CLI, CI/CD pipelines, or workloads.</p>
                <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={() => setShowCreate(true)}>
                  <Plus size={14} /> New service token
                </button>
              </div>
            ) : (
              <table>
                <thead><tr><th>Name</th><th>Prefix</th><th>Permissions</th><th>Status</th><th style={{ textAlign: 'right' }}>Actions</th></tr></thead>
                <tbody>
                  {tokens.map((t) => (
                    <tr key={t.id}>
                      <td style={{ fontWeight: 500 }}>{t.name}</td>
                      <td className="mono hint">{t.token_prefix}…</td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          {(t.scopes || []).map((sc) => <span key={sc} className="tag mono">{sc}</span>)}
                        </div>
                      </td>
                      <td>
                        <span className={`status-dot ${t.revoked_at ? 'err' : 'ok'}`}>
                          {t.revoked_at ? 'Revoked' : 'Active'}
                        </span>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {!t.revoked_at && (
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={async () => {
                              await api.revokeServiceToken(project.id, t.id)
                              await loadAll()
                            }}
                          >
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
      )}

      {tab === 'audit' && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">Recent events</span>
            <button className="btn btn-sm" onClick={loadAll}><RefreshCw size={12} /> Refresh</button>
          </div>
          <div className="table-scroll">
            {logs.length === 0 ? (
              <div className="empty"><span className="hint">No activity recorded for this project yet.</span></div>
            ) : (
              <table>
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th></tr></thead>
                <tbody>
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="hint" style={{ whiteSpace: 'nowrap' }}>{new Date(l.created_at).toLocaleString()}</td>
                      <td className="mono" style={{ fontSize: 12.5 }}>{l.actor_label}</td>
                      <td><span className="tag mono">{l.action}</span></td>
                      <td className="mono hint">{l.resource_type}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'settings' && (
        <div className="form-stack">
          <div className="card">
            <div className="card-header"><span className="card-title">Project details</span></div>
            <div className="card-body form-grid-2">
              <div>
                <div className="label">Name</div>
                <div style={{ marginTop: 4 }}>{project.name}</div>
              </div>
              <div>
                <div className="label">Slug</div>
                <div className="mono" style={{ marginTop: 4 }}>{project.slug}</div>
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-header"><span className="card-title" style={{ color: 'var(--status-err)' }}>Danger zone</span></div>
            <div className="card-body row-between">
              <div>
                <div style={{ fontWeight: 500 }}>Delete project</div>
                <div className="hint">Permanently delete {project.name}, all environments, secrets, syncs, and policies.</div>
              </div>
              <button
                className="btn btn-danger"
                onClick={async () => {
                  if (!confirm(`Permanently delete project "${project.name}" and all its secrets?`)) return
                  await api.deleteProject(project.id)
                  onProjectDeleted()
                }}
              >
                <Trash2 size={14} /> Delete project
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create Service Token Drawer */}
      {showCreate && (
        <div className="overlay" onClick={() => setShowCreate(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">New service token</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowCreate(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreate}>
              <div className="drawer-body form-stack">
                <div className="field">
                  <label className="label">Token name</label>
                  <input className="input" required autoFocus placeholder="e.g. GitHub Actions CI" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Permissions</label>
                  <div className="rule-box" style={{ gap: 10 }}>
                    {SCOPE_OPTIONS.map((opt) => (
                      <label className="checkbox-row" key={opt.id}>
                        <input
                          type="checkbox"
                          checked={selectedScopes.includes(opt.id)}
                          onChange={() => toggleScope(opt.id)}
                        />
                        <span>{opt.label}</span>
                        <span className="mono hint" style={{ marginLeft: 'auto', fontSize: 11.5 }}>{opt.id}</span>
                      </label>
                    ))}
                  </div>
                </div>
                <div className="field">
                  <label className="label">Expiration (days, 0 for no expiry)</label>
                  <input className="input mono" type="number" min={0} value={ttlDays} onChange={(e) => setTtlDays(Number(e.target.value))} />
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create token</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
