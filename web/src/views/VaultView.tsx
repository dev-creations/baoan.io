import React, { useEffect, useState } from 'react'
import { Check, Copy, Download, Eye, EyeOff, History, KeyRound, Pencil, Plus, RotateCcw, Search, Trash2, Upload, X } from 'lucide-react'
import { api, Project, SecretItem, SecretVersion } from '../api'

interface Props {
  project: Project
  onRefreshProjects: () => void
}

export function VaultView({ project, onRefreshProjects }: Props) {
  const [envSlug, setEnvSlug] = useState(project.environments?.[0]?.slug || 'development')
  const [secrets, setSecrets] = useState<SecretItem[]>([])
  const [search, setSearch] = useState('')
  const [revealed, setRevealed] = useState<Record<string, boolean>>({})
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [copiedId, setCopiedId] = useState('')

  // Add / Edit drawer
  const [showEditor, setShowEditor] = useState(false)
  const [editingKey, setEditingKey] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [val, setVal] = useState('')
  const [folder, setFolder] = useState('/')
  const [desc, setDesc] = useState('')
  const [comment, setComment] = useState('')
  const [editorErr, setEditorErr] = useState('')

  // Import drawer
  const [showImport, setShowImport] = useState(false)
  const [importFormat, setImportFormat] = useState('auto')
  const [importContent, setImportContent] = useState('')
  const [importErr, setImportErr] = useState('')

  // Add env dialog
  const [showAddEnv, setShowAddEnv] = useState(false)
  const [newEnvName, setNewEnvName] = useState('')
  const [envErr, setEnvErr] = useState('')

  // Versions drawer
  const [versionSecret, setVersionSecret] = useState<SecretItem | null>(null)
  const [versions, setVersions] = useState<SecretVersion[]>([])

  useEffect(() => {
    if (project.environments?.length && !project.environments.some((e) => e.slug === envSlug)) {
      setEnvSlug(project.environments[0].slug)
    }
  }, [project, envSlug])

  const loadSecrets = async () => {
    setLoading(true)
    setError('')
    try {
      const data = await api.listSecrets(project.id, envSlug)
      setSecrets(data)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadSecrets()
  }, [project.id, envSlug])

  const openNew = () => {
    setEditingKey(false)
    setKeyName('')
    setVal('')
    setFolder('/')
    setDesc('')
    setComment('')
    setEditorErr('')
    setShowEditor(true)
  }

  const openEdit = (s: SecretItem) => {
    setEditingKey(true)
    setKeyName(s.key)
    setVal(s.value)
    setFolder(s.folder_path)
    setDesc(s.description)
    setComment('')
    setEditorErr('')
    setShowEditor(true)
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setEditorErr('')
    try {
      await api.upsertSecret(project.id, {
        env: envSlug,
        folder_path: folder || '/',
        key: keyName,
        value: val,
        description: desc,
        comment,
      })
      setShowEditor(false)
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setEditorErr((err as Error).message)
    }
  }

  const handleDelete = async (s: SecretItem) => {
    if (!confirm(`Delete "${s.key}" from ${envSlug}?`)) return
    await api.deleteSecret(project.id, s.id)
    await loadSecrets()
    onRefreshProjects()
  }

  const openVersions = async (s: SecretItem) => {
    setVersionSecret(s)
    const list = await api.listSecretVersions(project.id, s.id)
    setVersions(list)
  }

  const handleRollback = async (v: number) => {
    if (!versionSecret) return
    await api.rollbackSecret(project.id, versionSecret.id, v)
    setVersionSecret(null)
    await loadSecrets()
  }

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault()
    setImportErr('')
    try {
      await api.importSecrets(project.id, {
        env: envSlug,
        folder_path: '/',
        format: importFormat,
        content: importContent,
      })
      setShowImport(false)
      setImportContent('')
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setImportErr((err as Error).message)
    }
  }

  const handleCreateEnv = async (e: React.FormEvent) => {
    e.preventDefault()
    setEnvErr('')
    try {
      const created = await api.createEnvironment(project.id, { name: newEnvName })
      setNewEnvName('')
      setShowAddEnv(false)
      onRefreshProjects()
      setEnvSlug(created.slug)
    } catch (err) {
      setEnvErr((err as Error).message)
    }
  }

  const activeEnv = project.environments?.find((e) => e.slug === envSlug)
  const filtered = secrets.filter(
    (s) =>
      s.key.toLowerCase().includes(search.toLowerCase()) ||
      s.folder_path.toLowerCase().includes(search.toLowerCase()) ||
      s.description.toLowerCase().includes(search.toLowerCase()),
  )

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Secrets</h1>
          <p className="page-desc">Manage environment variables and credentials for {project.name}.</p>
        </div>
        <div className="row">
          <button className="btn" onClick={() => { setImportErr(''); setShowImport(true) }}>
            <Upload size={14} /> Import
          </button>
          <a
            className="btn"
            href={`/api/v1/projects/${project.id}/secrets/export?env=${encodeURIComponent(envSlug)}&format=dotenv`}
            download={`${project.slug}-${envSlug}.env`}
          >
            <Download size={14} /> Export
          </a>
          <button className="btn btn-primary" onClick={openNew}>
            <Plus size={14} /> Add secret
          </button>
        </div>
      </div>

      {error && <div className="alert err">{error}</div>}

      <div className="toolbar">
        <div className="seg-tabs" style={{ marginBottom: 0 }}>
          {(project.environments || []).map((e) => (
            <button key={e.id} className={`seg-tab ${envSlug === e.slug ? 'active' : ''}`} onClick={() => setEnvSlug(e.slug)}>
              {e.name}
            </button>
          ))}
          <button className="seg-tab" title="Add environment" onClick={() => { setEnvErr(''); setShowAddEnv(true) }}>
            <Plus size={13} />
          </button>
        </div>

        <div className="search-wrap">
          <Search size={14} className="search-icon" />
          <input
            className="input"
            style={{ paddingLeft: 32, height: 34 }}
            placeholder="Search secrets…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <div className="card">
        <div className="table-scroll">
          {loading ? (
            <div className="empty"><span className="hint">Loading secrets…</span></div>
          ) : filtered.length === 0 ? (
            <div className="empty">
              <div className="empty-icon"><KeyRound size={18} /></div>
              <div className="empty-title">
                {search ? 'No matching secrets' : `No secrets in ${activeEnv?.name || envSlug}`}
              </div>
              <p className="empty-desc">
                {search
                  ? 'Try adjusting your search query.'
                  : 'Add your first secret or import an existing .env or JSON file.'}
              </p>
              {!search && (
                <div className="row" style={{ marginTop: 6 }}>
                  <button className="btn" onClick={() => { setImportErr(''); setShowImport(true) }}>Import file</button>
                  <button className="btn btn-primary" onClick={openNew}><Plus size={14} /> Add secret</button>
                </div>
              )}
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Value</th>
                  <th>Version</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((s) => {
                  const isShown = !!revealed[s.id]
                  const isCopied = copiedId === s.id
                  return (
                    <tr key={s.id}>
                      <td>
                        <div className="row" style={{ gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 500, fontSize: 13 }}>{s.key}</span>
                          {s.folder_path && s.folder_path !== '/' && (
                            <span className="tag mono">{s.folder_path}</span>
                          )}
                        </div>
                        {s.description && <div className="hint" style={{ marginTop: 2 }}>{s.description}</div>}
                      </td>
                      <td>
                        <div className="secret-cell">
                          <span className={`secret-value ${isShown ? 'revealed' : ''}`}>
                            {isShown ? s.value : '••••••••••••••••'}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span className="tag mono">v{s.current_version}</span>
                      </td>
                      <td>
                        <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                          <button
                            className="btn btn-ghost btn-icon-sm"
                            title={isShown ? 'Hide value' : 'Reveal value'}
                            onClick={() => setRevealed((r) => ({ ...r, [s.id]: !r[s.id] }))}
                          >
                            {isShown ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                          <button
                            className="btn btn-ghost btn-icon-sm"
                            title="Copy value"
                            onClick={() => {
                              navigator.clipboard.writeText(s.value)
                              setCopiedId(s.id)
                              setTimeout(() => setCopiedId(''), 1400)
                            }}
                          >
                            {isCopied ? <Check size={14} style={{ color: 'var(--status-ok)' }} /> : <Copy size={14} />}
                          </button>
                          <button className="btn btn-ghost btn-icon-sm" title="Version history" onClick={() => openVersions(s)}>
                            <History size={14} />
                          </button>
                          <button className="btn btn-ghost btn-icon-sm" title="Edit" onClick={() => openEdit(s)}>
                            <Pencil size={14} />
                          </button>
                          <button className="btn btn-ghost btn-icon-sm" title="Delete" onClick={() => handleDelete(s)}>
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Add / Edit Secret Drawer */}
      {showEditor && (
        <div className="overlay" onClick={() => setShowEditor(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">{editingKey ? `Edit ${keyName}` : `Add secret to ${activeEnv?.name || envSlug}`}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowEditor(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSave}>
              <div className="drawer-body form-stack">
                {editorErr && <div className="alert err" style={{ marginBottom: 0 }}>{editorErr}</div>}
                <div className="field">
                  <label className="label">Key</label>
                  <input
                    className="input mono"
                    required
                    autoFocus={!editingKey}
                    disabled={editingKey}
                    placeholder="DATABASE_URL"
                    value={keyName}
                    onChange={(e) => setKeyName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="label">Value</label>
                  <textarea
                    className="textarea"
                    rows={4}
                    required
                    autoFocus={editingKey}
                    placeholder="Enter secret value"
                    value={val}
                    onChange={(e) => setVal(e.target.value)}
                  />
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Folder <span className="hint">(optional)</span></label>
                    <input className="input mono" placeholder="/" value={folder} onChange={(e) => setFolder(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Change note <span className="hint">(optional)</span></label>
                    <input className="input" placeholder="e.g. Rotated key" value={comment} onChange={(e) => setComment(e.target.value)} />
                  </div>
                </div>
                <div className="field">
                  <label className="label">Description <span className="hint">(optional)</span></label>
                  <input className="input" placeholder="What service uses this secret?" value={desc} onChange={(e) => setDesc(e.target.value)} />
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowEditor(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Save secret</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Bulk Import Drawer */}
      {showImport && (
        <div className="overlay" onClick={() => setShowImport(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Import into {activeEnv?.name || envSlug}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowImport(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleImport}>
              <div className="drawer-body form-stack">
                {importErr && <div className="alert err" style={{ marginBottom: 0 }}>{importErr}</div>}
                <div className="field">
                  <label className="label">Format</label>
                  <select className="select-clean" value={importFormat} onChange={(e) => setImportFormat(e.target.value)}>
                    <option value="auto">Auto-detect (.env or JSON)</option>
                    <option value="dotenv">.env (KEY=VALUE)</option>
                    <option value="json">JSON object or export</option>
                  </select>
                </div>
                <div className="field">
                  <label className="label">Paste contents</label>
                  <textarea
                    className="textarea"
                    rows={12}
                    required
                    placeholder={'API_KEY=...\nDATABASE_URL=...'}
                    value={importContent}
                    onChange={(e) => setImportContent(e.target.value)}
                  />
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowImport(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Import secrets</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Version History Drawer */}
      {versionSecret && (
        <div className="overlay" onClick={() => setVersionSecret(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title mono">{versionSecret.key}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setVersionSecret(null)}><X size={16} /></button>
            </div>
            <div className="drawer-body form-stack">
              {versions.map((v) => (
                <div key={v.id} className="rule-box">
                  <div className="row-between">
                    <div className="row">
                      <span className={`tag mono ${v.version === versionSecret.current_version ? 'ok' : ''}`}>v{v.version}</span>
                      <span className="hint">{new Date(v.created_at).toLocaleString()}</span>
                    </div>
                    {v.version !== versionSecret.current_version && (
                      <button className="btn btn-sm" onClick={() => handleRollback(v.version)}>
                        <RotateCcw size={12} /> Restore
                      </button>
                    )}
                  </div>
                  <div className="code-box" style={{ padding: '8px 10px' }}>{v.value}</div>
                  {(v.created_by || v.comment) && (
                    <div className="hint">
                      {v.created_by}{v.comment ? ` — ${v.comment}` : ''}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Add Environment Dialog */}
      {showAddEnv && (
        <div className="dialog-overlay" onClick={() => setShowAddEnv(false)}>
          <div className="dialog" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Add environment</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowAddEnv(false)}><X size={15} /></button>
            </div>
            <form onSubmit={handleCreateEnv}>
              <div className="card-body form-stack">
                {envErr && <div className="alert err" style={{ marginBottom: 0 }}>{envErr}</div>}
                <div className="field">
                  <label className="label">Name</label>
                  <input className="input" required autoFocus placeholder="e.g. Preview" value={newEnvName} onChange={(e) => setNewEnvName(e.target.value)} />
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowAddEnv(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Add environment</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
