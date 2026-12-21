import React, { useEffect, useState } from 'react'
import { Check, Copy, Key, Plus, RefreshCw, Settings, Trash2, UserPlus, Users, X } from 'lucide-react'
import { api, AuditLog, Environment, Project, ProjectMember, ServiceToken, UserAccount } from '../api'
import { formatRole } from '../utils/format'
import { EnvironmentSettingsDrawer } from '../components/EnvironmentSettingsDrawer'

interface Props {
  project: Project
  isOrgAdmin: boolean
  isOrgOwner: boolean
  onRefreshProjects: () => void
  onProjectDeleted: () => void
}

const SCOPE_OPTIONS = [
  { id: 'secrets:read', label: 'Read secrets' },
  { id: 'secrets:write', label: 'Write secrets' },
  { id: 'syncs:manage', label: 'Manage syncs' },
  { id: 'agent:manage', label: 'Manage Agent Vault' },
  { id: 'radar:manage', label: 'Manage secret scanning' },
  { id: 'audit:read', label: 'Read project audit logs' },
]

export function TokensAuditView({ project, isOrgAdmin, isOrgOwner, onRefreshProjects, onProjectDeleted }: Props) {
  const isOwner = isOrgOwner || project.project_role === 'owner'
  const isAdmin = isOwner || isOrgAdmin || project.project_role === 'admin'
  const [tab, setTab] = useState<'members' | 'tokens' | 'audit' | 'settings'>('members')
  const [members, setMembers] = useState<ProjectMember[]>([])
  const [orgUsers, setOrgUsers] = useState<UserAccount[]>([])
  const [tokens, setTokens] = useState<ServiceToken[]>([])
  const [logs, setLogs] = useState<AuditLog[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Settings edit state
  const [editProjName, setEditProjName] = useState(project.name)
  const [editProjDesc, setEditProjDesc] = useState(project.description || '')
  const [savingProj, setSavingProj] = useState(false)
  const [editingEnv, setEditingEnv] = useState<Environment | null>(null)

  useEffect(() => {
    setEditProjName(project.name)
    setEditProjDesc(project.description || '')
  }, [project.id, project.name, project.description])

  // Add member drawer
  const [showAddMember, setShowAddMember] = useState(false)
  const [memberEmail, setMemberEmail] = useState('')
  const [memberRole, setMemberRole] = useState('editor')
  const [memberErr, setMemberErr] = useState('')

  // Create service token drawer
  const [showCreateToken, setShowCreateToken] = useState(false)
  const [name, setName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['secrets:read'])
  const [ttlDays, setTtlDays] = useState(90)
  const [tokenErr, setTokenErr] = useState('')
  const [createdToken, setCreatedToken] = useState('')
  const [copied, setCopied] = useState(false)

  const loadAll = async () => {
    setError('')
    try {
      const [m, l] = await Promise.all([api.listProjectMembers(project.id), api.listAuditLogs(project.id)])
      setMembers(m)
      setLogs(l)
      if (isAdmin) {
        setTokens(await api.listServiceTokens(project.id))
      }
      if (isOrgAdmin) {
        setOrgUsers(await api.listUsers())
      } else {
        setOrgUsers([])
      }
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id, isAdmin, isOrgAdmin])

  const toggleScope = (scopeId: string) => {
    setSelectedScopes((prev) => (prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId]))
  }

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault()
    setTokenErr('')
    try {
      const res = await api.createServiceToken(project.id, {
        name,
        scopes: selectedScopes.length > 0 ? selectedScopes : ['secrets:read'],
        environment_slugs: ['*'],
        ttl_days: ttlDays,
      })
      setCreatedToken(res.plaintext_token)
      setShowCreateToken(false)
      setName('')
      setSelectedScopes(['secrets:read'])
      await loadAll()
    } catch (err) {
      setTokenErr((err as Error).message)
    }
  }

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault()
    setMemberErr('')
    try {
      await api.upsertProjectMember(project.id, { email: memberEmail, role: memberRole })
      setShowAddMember(false)
      setMemberEmail('')
      setMemberRole('editor')
      await loadAll()
    } catch (err) {
      setMemberErr((err as Error).message)
    }
  }

  const availableUsers = orgUsers.filter((u) => !members.some((m) => m.user_id === u.id))

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="access-heading">Access &amp; Audit</h1>
          <p className="page-desc">Manage project members, service tokens, audit logs, and project settings.</p>
        </div>
        {isAdmin && tab === 'members' && (
          <button className="btn btn-primary" onClick={() => { setMemberErr(''); setShowAddMember(true) }}>
            <UserPlus size={14} /> Add member
          </button>
        )}
        {isAdmin && tab === 'tokens' && (
          <button data-testid="access-new-token-btn" className="btn btn-primary" onClick={() => { setTokenErr(''); setShowCreateToken(true) }}>
            <Plus size={14} /> New service token
          </button>
        )}
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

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
        <button data-testid="access-tab-members" className={`seg-tab ${tab === 'members' ? 'active' : ''}`} onClick={() => setTab('members')}>
          Members <span className="tab-count">{members.length}</span>
        </button>
        {isAdmin && (
          <button data-testid="access-tab-tokens" className={`seg-tab ${tab === 'tokens' ? 'active' : ''}`} onClick={() => setTab('tokens')}>
            Service tokens <span className="tab-count">{tokens.length}</span>
          </button>
        )}
        <button data-testid="access-tab-audit" className={`seg-tab ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
          Audit log
        </button>
        <button data-testid="access-tab-settings" className={`seg-tab ${tab === 'settings' ? 'active' : ''}`} onClick={() => setTab('settings')}>
          Settings
        </button>
      </div>

      {tab === 'members' && (
        <div className="card">
          <div className="table-scroll">
            {members.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Users size={18} /></div>
                <div className="empty-title">No explicit project members</div>
                <p className="empty-desc">
                  Organization owners and admins always have access. Assign organization members here with Owner, Admin, Editor, or Viewer roles.
                </p>
                {isAdmin && (
                  <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={() => { setMemberErr(''); setShowAddMember(true) }}>
                    <UserPlus size={14} /> Add member
                  </button>
                )}
              </div>
            ) : (
              <table>
                <thead>
                  <tr><th>User</th><th>Project role</th><th>Added</th>{isAdmin && <th style={{ textAlign: 'right' }}>Actions</th>}</tr>
                </thead>
                <tbody>
                  {members.map((m) => {
                    const canManageRow = isOwner || (isAdmin && m.role !== 'owner')
                    return (
                      <tr key={m.user_id}>
                        <td>
                          <div style={{ fontWeight: 500 }}>{m.name}</div>
                          <div className="hint mono">{m.email}</div>
                        </td>
                        <td style={{ width: 170 }}>
                          {canManageRow ? (
                            <select
                              className="select-clean"
                              value={m.role}
                              onChange={async (e) => {
                                setError('')
                                try {
                                  await api.upsertProjectMember(project.id, { user_id: m.user_id, role: e.target.value })
                                  await loadAll()
                                } catch (err) {
                                  setError((err as Error).message)
                                }
                              }}
                            >
                              {isOwner && <option value="owner">Owner</option>}
                              <option value="admin">Admin</option>
                              <option value="editor">Editor</option>
                              <option value="viewer">Viewer</option>
                            </select>
                          ) : (
                            <span className="tag">{formatRole(m.role)}</span>
                          )}
                        </td>
                        <td className="hint">{new Date(m.created_at).toLocaleDateString()}</td>
                        {isAdmin && (
                          <td style={{ textAlign: 'right' }}>
                            {canManageRow && (
                              <button
                                className="btn btn-ghost btn-icon-sm"
                                title="Remove member"
                                onClick={async () => {
                                  setError('')
                                  try {
                                    await api.removeProjectMember(project.id, m.user_id)
                                    await loadAll()
                                  } catch (err) {
                                    setError((err as Error).message)
                                  }
                                }}
                              >
                                <Trash2 size={14} />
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

      {tab === 'tokens' && isAdmin && (
        <div className="card">
          <div className="table-scroll">
            {tokens.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Key size={18} /></div>
                <div className="empty-title">No service tokens</div>
                <p className="empty-desc">Create a scoped token to authenticate the CLI, CI/CD pipelines, or workloads.</p>
                <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={() => { setTokenErr(''); setShowCreateToken(true) }}>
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
            <div className="card-header">
              <span className="card-title">Project details</span>
              <span className="tag">{formatRole(project.project_role)}</span>
            </div>
            {isAdmin ? (
              <form
                className="card-body form-stack"
                onSubmit={async (e) => {
                  e.preventDefault()
                  setError('')
                  setNotice('')
                  setSavingProj(true)
                  try {
                    await api.updateProject(project.id, { name: editProjName, description: editProjDesc })
                    setNotice('Project details updated.')
                    onRefreshProjects()
                  } catch (err) {
                    setError((err as Error).message)
                  } finally {
                    setSavingProj(false)
                  }
                }}
              >
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Name</label>
                    <input className="input" required value={editProjName} onChange={(e) => setEditProjName(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Slug</label>
                    <input className="input mono" value={project.slug} disabled style={{ opacity: 0.7 }} />
                  </div>
                </div>
                <div className="field">
                  <label className="label">Description <span className="hint">(optional)</span></label>
                  <input className="input" value={editProjDesc} onChange={(e) => setEditProjDesc(e.target.value)} placeholder="Service or team description" />
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={savingProj || (editProjName.trim() === project.name && editProjDesc.trim() === (project.description || ''))}
                  >
                    {savingProj ? 'Saving…' : 'Save changes'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="card-body form-grid-2">
                <div>
                  <div className="label">Name</div>
                  <div style={{ marginTop: 4 }}>{project.name}</div>
                </div>
                <div>
                  <div className="label">Slug</div>
                  <div className="mono" style={{ marginTop: 4 }}>{project.slug}</div>
                </div>
                {project.description && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <div className="label">Description</div>
                    <div className="hint" style={{ marginTop: 4 }}>{project.description}</div>
                  </div>
                )}
              </div>
            )}
          </div>

          {isAdmin && (
            <div className="card">
              <div className="card-header">
                <div>
                  <span className="card-title">Environments</span>
                  <div className="hint" style={{ marginTop: 2 }}>
                    Configure environment names and per-environment Coolify Application / Service UUIDs.
                  </div>
                </div>
                <span className="tab-count">{(project.environments || []).length}</span>
              </div>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr><th>Name</th><th>Slug</th><th>Coolify targets</th><th style={{ textAlign: 'right' }}>Actions</th></tr>
                  </thead>
                  <tbody>
                    {(project.environments || []).map((env) => {
                      const targets = env.coolify_targets || []
                      return (
                        <tr key={env.id}>
                          <td style={{ fontWeight: 500 }}>{env.name}</td>
                          <td className="mono hint">{env.slug}</td>
                          <td>
                            {targets.length === 0 ? (
                              <span className="hint">Not configured</span>
                            ) : (
                              <div className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
                                {targets.map((t, i) => (
                                  <span key={i} className="tag mono" title={`${t.resource_type}: ${t.resource_uuid}${t.is_preview ? ' (preview)' : ''}`}>
                                    {t.label ? `${t.label}: ` : ''}{t.resource_uuid}
                                    {t.resource_type === 'service' ? ' · svc' : ''}
                                    {t.is_preview ? ' · preview' : ''}
                                  </span>
                                ))}
                              </div>
                            )}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                              <button
                                className="btn btn-sm"
                                data-testid={`env-configure-btn-${env.slug}`}
                                title="Configure environment & Coolify targets"
                                onClick={() => setEditingEnv(env)}
                              >
                                <Settings size={12} /> Configure
                              </button>
                              {(project.environments || []).length > 1 && (
                                <button
                                  className="btn btn-ghost btn-icon-sm"
                                  title="Delete environment"
                                  onClick={async () => {
                                    if (!confirm(`Delete environment "${env.name}" and all secrets inside it?`)) return
                                    setError('')
                                    setNotice('')
                                    try {
                                      await api.deleteEnvironment(project.id, env.id)
                                      setNotice(`Environment "${env.name}" deleted.`)
                                      onRefreshProjects()
                                    } catch (err) {
                                      setError((err as Error).message)
                                    }
                                  }}
                                >
                                  <Trash2 size={14} />
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {isOwner ? (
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
                    setError('')
                    try {
                      await api.deleteProject(project.id)
                      onProjectDeleted()
                    } catch (err) {
                      setError((err as Error).message)
                    }
                  }}
                >
                  <Trash2 size={14} /> Delete project
                </button>
              </div>
            </div>
          ) : isAdmin && (
            <div className="card">
              <div className="card-header"><span className="card-title">Danger zone</span></div>
              <div className="card-body">
                <div style={{ fontWeight: 500 }}>Delete project</div>
                <div className="hint" style={{ marginTop: 2 }}>
                  Only a project owner can permanently delete this project.
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {editingEnv && (
        <EnvironmentSettingsDrawer
          projectId={project.id}
          environment={editingEnv}
          canEdit={isAdmin}
          onClose={() => setEditingEnv(null)}
          onSaved={(updated) => {
            setEditingEnv(null)
            setNotice(`Environment "${updated.name}" updated.`)
            onRefreshProjects()
          }}
        />
      )}

      {/* Add Project Member Drawer */}
      {showAddMember && (
        <div className="overlay" onClick={() => setShowAddMember(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Add project member</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowAddMember(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleAddMember}>
              <div className="drawer-body form-stack">
                {memberErr && <div className="alert err" style={{ marginBottom: 0 }}>{memberErr}</div>}
                <div className="field">
                  <label className="label">User email</label>
                  <input
                    className="input"
                    list="baoan-org-users"
                    required
                    autoFocus
                    placeholder="member@company.com"
                    value={memberEmail}
                    onChange={(e) => setMemberEmail(e.target.value)}
                  />
                  <datalist id="baoan-org-users">
                    {availableUsers.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}
                  </datalist>
                  <span className="hint">Select an existing account from your organization’s Team directory.</span>
                </div>
                <div className="field">
                  <label className="label">Role</label>
                  <select className="select-clean" value={memberRole} onChange={(e) => setMemberRole(e.target.value)}>
                    <option value="viewer">Viewer — Read secrets and view activity</option>
                    <option value="editor">Editor — Manage secrets, run syncs, triage findings</option>
                    <option value="admin">Admin — Manage syncs, policies, tokens, and members</option>
                    {isOwner && <option value="owner">Owner — Full control, ownership management, and project deletion</option>}
                  </select>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowAddMember(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Add member</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create Service Token Drawer */}
      {showCreateToken && (
        <div className="overlay" onClick={() => setShowCreateToken(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">New service token</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowCreateToken(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreateToken}>
              <div className="drawer-body form-stack">
                {tokenErr && <div className="alert err" style={{ marginBottom: 0 }}>{tokenErr}</div>}
                <div className="field">
                  <label className="label">Token name</label>
                  <input data-testid="token-name-input" className="input" required autoFocus placeholder="e.g. GitHub Actions CI" value={name} onChange={(e) => setName(e.target.value)} />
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
                <button type="button" className="btn" onClick={() => setShowCreateToken(false)}>Cancel</button>
                <button type="submit" data-testid="token-create-submit" className="btn btn-primary">Create token</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
