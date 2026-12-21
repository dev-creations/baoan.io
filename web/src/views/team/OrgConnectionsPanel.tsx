import React, { useState } from 'react'
import { ArrowLeft, ArrowRight, Globe, Pencil, Plus, Trash2, X } from 'lucide-react'
import { api, SyncConnection, SyncProviderMeta } from '../../api'

interface Props {
  connections: SyncConnection[]
  providers: SyncProviderMeta[]
  onReload: () => Promise<void>
  onNotice: (msg: string) => void
}

export function OrgConnectionsPanel({ connections, providers, onReload, onNotice }: Props) {
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  // Add org connection drawer
  const [showAdd, setShowAdd] = useState(false)
  const [step, setStep] = useState<1 | 2>(1)
  const [selectedProviderId, setSelectedProviderId] = useState('')
  const [connName, setConnName] = useState('')
  const [connCfg, setConnCfg] = useState<Record<string, string>>({})
  const [addErr, setAddErr] = useState('')

  // Edit org connection drawer
  const [editing, setEditing] = useState<SyncConnection | null>(null)
  const [editName, setEditName] = useState('')
  const [editCfg, setEditCfg] = useState<Record<string, string>>({})
  const [editErr, setEditErr] = useState('')

  const providerLabel = (id: string) => providers.find((p) => p.id === id)?.name || id
  const activeProvider = providers.find((p) => p.id === selectedProviderId)
  const editProvider = editing ? providers.find((p) => p.id === editing.provider) : undefined

  const sortedProviders = [...providers].sort((a, b) => {
    if (a.id === 'coolify') return -1
    if (b.id === 'coolify') return 1
    return a.name.localeCompare(b.name)
  })

  const openAdd = () => {
    setStep(1)
    setSelectedProviderId('')
    setConnName('')
    setConnCfg({})
    setAddErr('')
    setShowAdd(true)
  }

  const pickProvider = (prov: SyncProviderMeta) => {
    setSelectedProviderId(prov.id)
    setConnName(prov.id === 'coolify' ? 'Coolify Team' : prov.name)
    const defaults: Record<string, string> = {}
    for (const f of prov.connection_fields || []) {
      if (f.default) defaults[f.name] = f.default
    }
    setConnCfg(defaults)
    setAddErr('')
    setStep(2)
  }

  const openEdit = (c: SyncConnection) => {
    setEditing(c)
    setEditName(c.name)
    const prov = providers.find((p) => p.id === c.provider)
    const init: Record<string, string> = {}
    for (const f of prov?.connection_fields || []) {
      if (!f.secret && c.config_preview?.[f.name] != null) {
        init[f.name] = String(c.config_preview[f.name])
      } else {
        init[f.name] = ''
      }
    }
    setEditCfg(init)
    setEditErr('')
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeProvider) return
    setAddErr('')
    setSaving(true)
    try {
      await api.createOrgSyncConnection({
        name: connName.trim() || activeProvider.name,
        provider: activeProvider.id,
        config: connCfg,
      })
      setShowAdd(false)
      onNotice(`Organization connection "${connName.trim() || activeProvider.name}" created.`)
      await onReload()
    } catch (err) {
      setAddErr((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editing) return
    setEditErr('')
    setSaving(true)
    try {
      await api.updateOrgSyncConnection(editing.id, {
        name: editName.trim(),
        config: editCfg,
      })
      setEditing(null)
      onNotice(`Organization connection "${editName.trim()}" updated.`)
      await onReload()
    } catch (err) {
      setEditErr((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (c: SyncConnection) => {
    if (!confirm(`Delete organization connection "${c.name}"? Any project syncs using this connection will also be deleted.`)) {
      return
    }
    setError('')
    try {
      await api.deleteOrgSyncConnection(c.id)
      onNotice(`Organization connection "${c.name}" deleted.`)
      await onReload()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const previewSummary = (c: SyncConnection) => {
    const p = c.config_preview || {}
    const hintVal = p.base_url || p.url || p.account_id || p.region || p.base_dir
    return hintVal ? String(hintVal) : ''
  }

  return (
    <div className="form-stack" style={{ gap: 16 }}>
      {error && <div className="alert err" style={{ marginBottom: 0 }}>{error}</div>}

      <div className="card">
        <div className="card-header">
          <div>
            <span className="card-title">Organization sync connections</span>
            <div className="hint" style={{ marginTop: 2 }}>
              Encrypted credentials shared across all projects — ideal for team-scoped Coolify API tokens. Project admins can attach them to syncs without viewing or editing the token.
            </div>
          </div>
          <button data-testid="org-conn-add-btn" className="btn btn-primary btn-sm" onClick={openAdd}>
            <Plus size={13} /> Add connection
          </button>
        </div>

        <div className="table-scroll">
          {connections.length === 0 ? (
            <div className="empty">
              <div className="empty-icon"><Globe size={18} /></div>
              <div className="empty-title">No organization connections yet</div>
              <p className="empty-desc">
                Add a Coolify Team API token or cloud account once here, then link Coolify application/service UUIDs per environment inside each project.
              </p>
              <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openAdd}>
                <Plus size={14} /> Add organization connection
              </button>
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Provider</th>
                  <th>Endpoint / Account</th>
                  <th>Created</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {connections.map((c) => (
                  <tr key={c.id}>
                    <td style={{ fontWeight: 500 }}>{c.name}</td>
                    <td><span className="tag">{providerLabel(c.provider)}</span></td>
                    <td className="mono hint" style={{ fontSize: 12 }}>{previewSummary(c) || '—'}</td>
                    <td className="hint">{new Date(c.created_at).toLocaleDateString()}</td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                        <button className="btn btn-ghost btn-icon-sm" title="Edit connection" onClick={() => openEdit(c)}>
                          <Pencil size={14} />
                        </button>
                        <button className="btn btn-ghost btn-icon-sm" title="Delete connection" onClick={() => handleDelete(c)}>
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Add Organization Connection Drawer */}
      {showAdd && (
        <div className="overlay" onClick={() => setShowAdd(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="row" style={{ gap: 8 }}>
                {step === 2 && (
                  <button className="btn btn-ghost btn-icon-sm" aria-label="Back" onClick={() => setStep(1)}>
                    <ArrowLeft size={15} />
                  </button>
                )}
                <div className="drawer-title">
                  {step === 1 ? 'Add organization connection' : `Connect ${activeProvider?.name}`}
                </div>
              </div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowAdd(false)}>
                <X size={16} />
              </button>
            </div>

            {step === 1 ? (
              <div className="drawer-body">
                <p className="hint" style={{ marginBottom: 14 }}>
                  Choose a sync destination to configure once for your entire organization.
                </p>
                <div className="provider-grid">
                  {sortedProviders.map((p) => (
                    <button key={p.id} type="button" className="provider-card" onClick={() => pickProvider(p)}>
                      <div className="row-between" style={{ width: '100%' }}>
                        <span className="provider-card-title">{p.name}</span>
                        <ArrowRight size={14} style={{ color: 'var(--text-muted)' }} />
                      </div>
                      <span className="provider-card-desc">{p.description}</span>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreate}>
                <div className="drawer-body form-stack">
                  {addErr && <div className="alert err" style={{ marginBottom: 0 }}>{addErr}</div>}
                  <div className="field">
                    <label className="label">Connection label</label>
                    <input
                      data-testid="org-conn-name"
                      className="input"
                      required
                      autoFocus
                      placeholder={`${activeProvider?.name} Team`}
                      value={connName}
                      onChange={(e) => setConnName(e.target.value)}
                    />
                  </div>
                  {(activeProvider?.connection_fields || []).map((f) => (
                    <div className="field" key={f.name}>
                      <label className="label">
                        {f.label}
                        {!f.required && <span className="hint"> (optional)</span>}
                      </label>
                      {f.type === 'select' && f.options?.length ? (
                        <select
                          className="select-clean"
                          value={connCfg[f.name] ?? f.default ?? f.options[0].value}
                          onChange={(e) => setConnCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                        >
                          {f.options.map((opt) => (
                            <option key={opt.value} value={opt.value}>{opt.label}</option>
                          ))}
                        </select>
                      ) : (
                        <input
                          className="input mono"
                          type={f.type === 'password' ? 'password' : 'text'}
                          required={f.required}
                          placeholder={f.placeholder || ''}
                          value={connCfg[f.name] || ''}
                          onChange={(e) => setConnCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                        />
                      )}
                    </div>
                  ))}
                </div>
                <div className="drawer-foot">
                  <button type="button" className="btn" onClick={() => setShowAdd(false)}>Cancel</button>
                  <button type="submit" data-testid="org-conn-save-btn" className="btn btn-primary" disabled={saving}>
                    {saving ? 'Saving…' : 'Save connection'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Edit Organization Connection Drawer */}
      {editing && (
        <div className="overlay" onClick={() => setEditing(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Edit connection — {editing.name}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setEditing(null)}>
                <X size={16} />
              </button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSaveEdit}>
              <div className="drawer-body form-stack">
                {editErr && <div className="alert err" style={{ marginBottom: 0 }}>{editErr}</div>}
                <div className="field">
                  <label className="label">Connection label</label>
                  <input className="input" required value={editName} onChange={(e) => setEditName(e.target.value)} />
                </div>
                {(editProvider?.connection_fields || []).map((f) => (
                  <div className="field" key={f.name}>
                    <label className="label">
                      {f.label}
                      {f.secret && <span className="hint"> (leave blank to keep existing)</span>}
                    </label>
                    {f.type === 'select' && f.options?.length ? (
                      <select
                        className="select-clean"
                        value={editCfg[f.name] ?? f.default ?? f.options[0].value}
                        onChange={(e) => setEditCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                      >
                        {f.options.map((opt) => (
                          <option key={opt.value} value={opt.value}>{opt.label}</option>
                        ))}
                      </select>
                    ) : (
                      <input
                        className="input mono"
                        type={f.type === 'password' || f.secret ? 'password' : 'text'}
                        required={f.required && !f.secret}
                        placeholder={f.secret ? 'Leave blank to keep existing secret' : f.placeholder || ''}
                        value={editCfg[f.name] || ''}
                        onChange={(e) => setEditCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                      />
                    )}
                  </div>
                ))}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Saving…' : 'Save changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
