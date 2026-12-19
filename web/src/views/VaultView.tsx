import React, { useEffect, useState } from 'react'
import { Copy, Download, Eye, EyeOff, History, Plus, RotateCcw, Search, Trash2, Upload } from 'lucide-react'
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

  // Add / Edit modal
  const [showAdd, setShowAdd] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [val, setVal] = useState('')
  const [folder, setFolder] = useState('/')
  const [desc, setDesc] = useState('')
  const [comment, setComment] = useState('')

  // Import modal
  const [showImport, setShowImport] = useState(false)
  const [importFormat, setImportFormat] = useState('auto')
  const [importContent, setImportContent] = useState('')

  // New env modal
  const [showAddEnv, setShowAddEnv] = useState(false)
  const [newEnvName, setNewEnvName] = useState('')

  // Versions modal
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

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.upsertSecret(project.id, {
        env: envSlug,
        folder_path: folder || '/',
        key: keyName,
        value: val,
        description: desc,
        comment,
      })
      setShowAdd(false)
      setKeyName('')
      setVal('')
      setDesc('')
      setComment('')
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const openEdit = (s: SecretItem) => {
    setKeyName(s.key)
    setVal(s.value)
    setFolder(s.folder_path)
    setDesc(s.description)
    setComment('')
    setShowAdd(true)
  }

  const handleDelete = async (s: SecretItem) => {
    if (!confirm(`Delete secret "${s.key}" from ${envSlug}?`)) return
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
  }

  const handleCreateEnv = async (e: React.FormEvent) => {
    e.preventDefault()
    const created = await api.createEnvironment(project.id, { name: newEnvName })
    setNewEnvName('')
    setShowAddEnv(false)
    onRefreshProjects()
    setEnvSlug(created.slug)
  }

  const filtered = secrets.filter(
    (s) =>
      s.key.toLowerCase().includes(search.toLowerCase()) ||
      s.folder_path.toLowerCase().includes(search.toLowerCase()) ||
      s.description.toLowerCase().includes(search.toLowerCase()),
  )

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Encrypted Vault</h1>
          <div className="page-sub">
            AES-256-GCM envelope-encrypted secrets for <span className="mono">{project.slug}</span> — automatic version history &amp; instant auto-sync triggers.
          </div>
        </div>
        <div className="actions-row">
          <button className="btn" onClick={() => setShowImport(true)}>
            <Upload size={14} /> Import .env / Infisical
          </button>
          <a
            className="btn"
            href={`/api/v1/projects/${project.id}/secrets/export?env=${encodeURIComponent(envSlug)}&format=dotenv`}
            download={`${project.slug}-${envSlug}.env`}
          >
            <Download size={14} /> Export .env
          </a>
          <button
            className="btn btn-primary"
            onClick={() => {
              setKeyName('')
              setVal('')
              setFolder('/')
              setDesc('')
              setComment('')
              setShowAdd(true)
            }}
          >
            <Plus size={14} /> Add Secret
          </button>
        </div>
      </div>

      {error && <div className="banner crimson">{error}</div>}

      <div className="tabs">
        {(project.environments || []).map((e) => (
          <button key={e.id} className={`tab-btn ${envSlug === e.slug ? 'active' : ''}`} onClick={() => setEnvSlug(e.slug)}>
            {e.name} <span style={{ opacity: 0.6 }}>({e.slug})</span>
          </button>
        ))}
        <button className="tab-btn" onClick={() => setShowAddEnv(true)}>
          + Environment
        </button>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            Secrets in <span className="badge jade">{envSlug}</span>
            <span className="badge">{filtered.length} keys</span>
          </div>
          <div style={{ width: 260, position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
            <input
              className="input"
              style={{ paddingLeft: 30 }}
              placeholder="Filter keys or folders..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <div className="table-wrap">
          {loading ? (
            <div className="empty-state mono">Decrypting vault payload...</div>
          ) : filtered.length === 0 ? (
            <div className="empty-state">
              No secrets in <code>{envSlug}</code> yet. Add one or import a <code>.env</code> / Infisical JSON file.
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Value</th>
                  <th>Folder</th>
                  <th>Ver</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((s) => {
                  const isShown = !!revealed[s.id]
                  return (
                    <tr key={s.id}>
                      <td>
                        <div className="mono" style={{ fontWeight: 600 }}>{s.key}</div>
                        {s.description && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{s.description}</div>}
                      </td>
                      <td style={{ maxWidth: 340 }}>
                        <code style={{ wordBreak: 'break-all', color: isShown ? '#6ee7b7' : 'var(--text-muted)' }}>
                          {isShown ? s.value : '••••••••••••••••••••'}
                        </code>
                      </td>
                      <td><span className="badge">{s.folder_path}</span></td>
                      <td><span className="badge sky">v{s.current_version}</span></td>
                      <td>
                        <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                          <button
                            className="btn btn-sm"
                            title={isShown ? 'Hide' : 'Reveal'}
                            onClick={() => setRevealed((r) => ({ ...r, [s.id]: !r[s.id] }))}
                          >
                            {isShown ? <EyeOff size={13} /> : <Eye size={13} />}
                          </button>
                          <button
                            className="btn btn-sm"
                            title="Copy value"
                            onClick={() => {
                              navigator.clipboard.writeText(s.value)
                              setCopiedId(s.id)
                              setTimeout(() => setCopiedId(''), 1200)
                            }}
                          >
                            <Copy size={13} /> {copiedId === s.id ? 'Copied' : ''}
                          </button>
                          <button className="btn btn-sm" onClick={() => openEdit(s)}>Edit</button>
                          <button className="btn btn-sm" title="Version history" onClick={() => openVersions(s)}>
                            <History size={13} />
                          </button>
                          <button className="btn btn-sm btn-danger" title="Delete" onClick={() => handleDelete(s)}>
                            <Trash2 size={13} />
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

      {showAdd && (
        <div className="modal-backdrop" onClick={() => setShowAdd(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div className="panel-title">Save Secret in {envSlug}</div>
            </div>
            <form className="panel-body form-grid" onSubmit={handleSave}>
              <div className="form-row">
                <div>
                  <label className="field-label">Secret Key</label>
                  <input className="input mono" required placeholder="OPENAI_API_KEY" value={keyName} onChange={(e) => setKeyName(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Folder Path</label>
                  <input className="input mono" placeholder="/" value={folder} onChange={(e) => setFolder(e.target.value)} />
                </div>
              </div>
              <div>
                <label className="field-label">Secret Value (AES-256-GCM Encrypted)</label>
                <textarea className="textarea" rows={3} required placeholder="sk-..." value={val} onChange={(e) => setVal(e.target.value)} />
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Description</label>
                  <input className="input" placeholder="Optional description" value={desc} onChange={(e) => setDesc(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Version Comment</label>
                  <input className="input" placeholder="e.g. Q4 key rotation" value={comment} onChange={(e) => setComment(e.target.value)} />
                </div>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowAdd(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Encrypt &amp; Save</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showImport && (
        <div className="modal-backdrop" onClick={() => setShowImport(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div className="panel-title">Bulk Import into {envSlug}</div>
            </div>
            <form className="panel-body form-grid" onSubmit={handleImport}>
              <div>
                <label className="field-label">Format</label>
                <select className="select" value={importFormat} onChange={(e) => setImportFormat(e.target.value)}>
                  <option value="auto">Auto-detect (.env / JSON / Infisical Export)</option>
                  <option value="dotenv">.env (KEY=VALUE)</option>
                  <option value="infisical">Infisical JSON Export</option>
                  <option value="json">Flat JSON Object</option>
                </select>
              </div>
              <div>
                <label className="field-label">Paste Content</label>
                <textarea
                  className="textarea"
                  rows={8}
                  required
                  placeholder={'DATABASE_URL=postgres://...\nOPENAI_API_KEY=sk-...'}
                  value={importContent}
                  onChange={(e) => setImportContent(e.target.value)}
                />
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowImport(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Import &amp; Encrypt</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showAddEnv && (
        <div className="modal-backdrop" onClick={() => setShowAddEnv(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Create Environment</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateEnv}>
              <div>
                <label className="field-label">Environment Name</label>
                <input className="input" required placeholder="e.g. QA / Preview / EU-Prod" value={newEnvName} onChange={(e) => setNewEnvName(e.target.value)} />
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowAddEnv(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {versionSecret && (
        <div className="modal-backdrop" onClick={() => setVersionSecret(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div className="panel-title">Version History — <span className="mono">{versionSecret.key}</span></div>
              <button className="btn btn-sm" onClick={() => setVersionSecret(null)}>Close</button>
            </div>
            <div className="panel-body">
              <table>
                <thead>
                  <tr><th>Version</th><th>Value</th><th>Actor / Comment</th><th></th></tr>
                </thead>
                <tbody>
                  {versions.map((v) => (
                    <tr key={v.id}>
                      <td><span className="badge sky">v{v.version}</span></td>
                      <td><code style={{ wordBreak: 'break-all' }}>{v.value}</code></td>
                      <td>
                        <div style={{ fontSize: 12 }}>{v.created_by || 'system'}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{v.comment || new Date(v.created_at).toLocaleString()}</div>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {v.version !== versionSecret.current_version && (
                          <button className="btn btn-sm" onClick={() => handleRollback(v.version)}>
                            <RotateCcw size={12} /> Rollback
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
