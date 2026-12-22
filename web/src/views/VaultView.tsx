import React, { useEffect, useState } from 'react'
import { Check, Copy, Download, Eye, EyeOff, GitCompare, History, KeyRound, Pencil, Plus, RotateCcw, Search, Settings, Sparkles, Trash2, Upload, X } from 'lucide-react'
import { api, Environment, Project, SecretItem, SecretUsageScope, SecretVersion } from '../api'
import { formatSecretUsageScope, hasProjectRole } from '../utils/format'
import { projectHasSyncProvider } from '../utils/projects'
import { hasUnsavedChanges, snapshotFormState } from '../utils/dirty'
import { Drawer } from '../components/Drawer'
import { EnvironmentSettingsDrawer } from '../components/EnvironmentSettingsDrawer'
import { ActionMenu, ActionMenuGroup } from '../components/ActionMenu'

interface Props {
  project: Project
  onRefreshProjects: () => void
}

function generateSecretValue(mode: 'hex' | 'base64url' | 'password' | 'token'): string {
  const bytes = new Uint8Array(32)
  window.crypto.getRandomValues(bytes)
  if (mode === 'hex') {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  }
  if (mode === 'base64url') {
    let bin = ''
    bytes.forEach((b) => { bin += String.fromCharCode(b) })
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
  }
  const alphabet =
    mode === 'token'
      ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
      : 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_'
  const len = mode === 'token' ? 48 : 24
  const rand = new Uint8Array(len)
  window.crypto.getRandomValues(rand)
  return Array.from(rand, (b) => alphabet[b % alphabet.length]).join('')
}

export function VaultView({ project, onRefreshProjects }: Props) {
  const canEdit = hasProjectRole(project.project_role, 'editor')
  const canAdmin = hasProjectRole(project.project_role, 'admin')
  const hasCoolifySync = projectHasSyncProvider(project, 'coolify')

  const [envSlug, setEnvSlug] = useState(project.environments?.[0]?.slug || 'development')
  const [secrets, setSecrets] = useState<SecretItem[]>([])
  const [search, setSearch] = useState('')
  const [scopeFilter, setScopeFilter] = useState<'all' | SecretUsageScope>('all')
  const [revealedValues, setRevealedValues] = useState<Record<string, string>>({})
  const [busySecretId, setBusySecretId] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [copiedId, setCopiedId] = useState('')

  // Add / Edit drawer
  const [showEditor, setShowEditor] = useState(false)
  const [editingKey, setEditingKey] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [val, setVal] = useState('')
  const [folder, setFolder] = useState('/')
  const [usageScope, setUsageScope] = useState<SecretUsageScope>('runtime')
  const [desc, setDesc] = useState('')
  const [comment, setComment] = useState('')
  const [editorErr, setEditorErr] = useState('')
  const [savingSecret, setSavingSecret] = useState(false)
  const [editorInitialSnap, setEditorInitialSnap] = useState('')

  // Import drawer
  const [showImport, setShowImport] = useState(false)
  const [importFormat, setImportFormat] = useState('auto')
  const [importUsageScope, setImportUsageScope] = useState<SecretUsageScope>('runtime')
  const [importContent, setImportContent] = useState('')
  const [importErr, setImportErr] = useState('')
  const [importing, setImporting] = useState(false)
  const [importInitialSnap, setImportInitialSnap] = useState('')

  // Compare & copy drawer
  const [showCompare, setShowCompare] = useState(false)
  const [cmpSource, setCmpSource] = useState('')
  const [cmpTarget, setCmpTarget] = useState('')
  const [cmpSrcSecrets, setCmpSrcSecrets] = useState<SecretItem[]>([])
  const [cmpDstSecrets, setCmpDstSecrets] = useState<SecretItem[]>([])
  const [cmpLoading, setCmpLoading] = useState(false)
  const [cmpSelected, setCmpSelected] = useState<string[]>([])
  const [cmpOverwrite, setCmpOverwrite] = useState(false)
  const [cmpErr, setCmpErr] = useState('')
  const [cmpBusy, setCmpBusy] = useState(false)

  // Add env dialog & env settings drawer
  const [showAddEnv, setShowAddEnv] = useState(false)
  const [newEnvName, setNewEnvName] = useState('')
  const [envErr, setEnvErr] = useState('')
  const [settingsEnv, setSettingsEnv] = useState<Environment | null>(null)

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
    setRevealedValues({})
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

  useEffect(() => {
    if (!showCompare || !cmpSource || !cmpTarget || cmpSource === cmpTarget) return
    setCmpLoading(true)
    setCmpErr('')
    Promise.all([api.listSecrets(project.id, cmpSource), api.listSecrets(project.id, cmpTarget)])
      .then(([srcList, dstList]) => {
        setCmpSrcSecrets(srcList)
        setCmpDstSecrets(dstList)
        const dstKeys = new Set(dstList.map((d) => d.key))
        setCmpSelected(srcList.filter((s) => !dstKeys.has(s.key)).map((s) => s.key))
      })
      .catch((err) => setCmpErr((err as Error).message))
      .finally(() => setCmpLoading(false))
  }, [showCompare, project.id, cmpSource, cmpTarget])

  const openCompare = () => {
    const envs = project.environments || []
    if (envs.length < 2) return
    const src = envSlug
    const dst = envs.find((e) => e.slug !== src)?.slug || envs[0].slug
    setCmpSource(src)
    setCmpTarget(dst)
    setCmpOverwrite(false)
    setCmpErr('')
    setShowCompare(true)
  }

  const handleCopySelected = async () => {
    if (cmpSelected.length === 0) return
    setCmpErr('')
    setCmpBusy(true)
    try {
      const res = await api.copySecrets(project.id, {
        source_env: cmpSource,
        target_env: cmpTarget,
        keys: cmpSelected,
        overwrite: cmpOverwrite,
      })
      setShowCompare(false)
      setNotice(`Copied ${res.copied} secret(s) from ${cmpSource} to ${cmpTarget}${res.skipped > 0 ? ` (${res.skipped} skipped)` : ''}.`)
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setCmpErr((err as Error).message)
    } finally {
      setCmpBusy(false)
    }
  }

  const openNew = () => {
    setEditingKey(false)
    setKeyName('')
    setVal('')
    setFolder('/')
    setUsageScope('runtime')
    setDesc('')
    setComment('')
    setEditorErr('')
    setEditorInitialSnap(
      snapshotFormState({ keyName: '', val: '', folder: '/', usageScope: 'runtime', desc: '', comment: '' }),
    )
    setShowEditor(true)
  }

  const openImportDrawer = () => {
    setImportErr('')
    setImportFormat('auto')
    setImportUsageScope('runtime')
    setImportContent('')
    setImportInitialSnap(snapshotFormState({ format: 'auto', usageScope: 'runtime', content: '' }))
    setShowImport(true)
  }

  const toggleReveal = async (s: SecretItem) => {
    if (Object.prototype.hasOwnProperty.call(revealedValues, s.id)) {
      setRevealedValues((prev) => {
        const next = { ...prev }
        delete next[s.id]
        return next
      })
      return
    }
    setError('')
    setBusySecretId(s.id)
    try {
      const full = await api.getSecret(project.id, s.id, 'reveal')
      setRevealedValues((prev) => ({ ...prev, [s.id]: full.value ?? '' }))
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusySecretId('')
    }
  }

  const handleCopySecret = async (s: SecretItem) => {
    setError('')
    setBusySecretId(s.id)
    try {
      const full = await api.getSecret(project.id, s.id, 'copy')
      await navigator.clipboard.writeText(full.value ?? '')
      setCopiedId(s.id)
      setTimeout(() => setCopiedId(''), 1400)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusySecretId('')
    }
  }

  const openEdit = async (s: SecretItem) => {
    setError('')
    setBusySecretId(s.id)
    try {
      const full = await api.getSecret(project.id, s.id, 'edit')
      const nextVal = full.value ?? ''
      const nextScope: SecretUsageScope = full.usage_scope || s.usage_scope || 'runtime'
      setEditingKey(true)
      setKeyName(s.key)
      setVal(nextVal)
      setFolder(s.folder_path)
      setUsageScope(nextScope)
      setDesc(s.description)
      setComment('')
      setEditorErr('')
      setEditorInitialSnap(
        snapshotFormState({
          keyName: s.key,
          val: nextVal,
          folder: s.folder_path,
          usageScope: nextScope,
          desc: s.description,
          comment: '',
        }),
      )
      setShowEditor(true)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusySecretId('')
    }
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setEditorErr('')
    setSavingSecret(true)
    try {
      await api.upsertSecret(project.id, {
        env: envSlug,
        folder_path: folder || '/',
        key: keyName,
        value: val,
        description: desc,
        usage_scope: usageScope,
        comment,
      })
      setShowEditor(false)
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setEditorErr((err as Error).message)
    } finally {
      setSavingSecret(false)
    }
  }

  const handleDelete = async (s: SecretItem) => {
    if (!confirm(`Delete "${s.key}" from ${envSlug}?`)) return
    setError('')
    try {
      await api.deleteSecret(project.id, s.id)
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setError((err as Error).message)
    }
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
    setImporting(true)
    try {
      await api.importSecrets(project.id, {
        env: envSlug,
        folder_path: '/',
        format: importFormat,
        usage_scope: importUsageScope,
        content: importContent,
      })
      setShowImport(false)
      setImportContent('')
      await loadSecrets()
      onRefreshProjects()
    } catch (err) {
      setImportErr((err as Error).message)
    } finally {
      setImporting(false)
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
  const editorDirty =
    showEditor &&
    editorInitialSnap !== '' &&
    hasUnsavedChanges(editorInitialSnap, { keyName, val, folder, usageScope, desc, comment })
  const importDirty =
    showImport &&
    importInitialSnap !== '' &&
    hasUnsavedChanges(importInitialSnap, { format: importFormat, usageScope: importUsageScope, content: importContent })
  const filtered = secrets.filter((s) => {
    const scope = s.usage_scope || 'runtime'
    if (scopeFilter !== 'all' && scope !== scopeFilter) {
      return false
    }
    const q = search.toLowerCase()
    if (!q) return true
    return (
      s.key.toLowerCase().includes(q) ||
      s.folder_path.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      formatSecretUsageScope(scope).toLowerCase().includes(q)
    )
  })

  const cmpRows = (() => {
    const dstByKey = new Map(cmpDstSecrets.map((d) => [d.key, d]))
    return cmpSrcSecrets.map((s) => {
      const match = dstByKey.get(s.key)
      const isDiff = match
        ? s.value_hash && match.value_hash
          ? match.value_hash !== s.value_hash
          : match.value !== s.value
        : false
      const status: 'missing' | 'different' | 'same' = !match ? 'missing' : isDiff ? 'different' : 'same'
      return { key: s.key, status }
    })
  })()

  const exportHref = `/api/v1/projects/${project.id}/secrets/export?env=${encodeURIComponent(envSlug)}&format=dotenv`
  const exportFilename = `${project.slug}-${envSlug}.env`
  const hasMultipleEnvs = (project.environments?.length || 0) >= 2

  const mobileActionGroups: ActionMenuGroup[] = [
    {
      label: 'Secrets',
      items: [
        ...(canEdit
          ? [
              {
                id: 'import',
                label: 'Import secrets',
                icon: <Upload size={14} />,
                onClick: openImportDrawer,
              },
            ]
          : []),
        {
          id: 'export',
          label: 'Export .env',
          icon: <Download size={14} />,
          href: exportHref,
          download: exportFilename,
        },
        ...(hasMultipleEnvs
          ? [
              {
                id: 'compare',
                label: 'Compare environments',
                icon: <GitCompare size={14} />,
                onClick: openCompare,
              },
            ]
          : []),
      ],
    },
    ...(canEdit
      ? [
          {
            label: 'Environments',
            items: [
              {
                id: 'add-env',
                label: 'New environment',
                icon: <Plus size={14} />,
                onClick: () => {
                  setEnvErr('')
                  setShowAddEnv(true)
                },
              },
            ],
          },
        ]
      : []),
  ]

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="vault-heading">Secrets</h1>
          <p className="page-desc">Manage environment variables and credentials for {project.name}.</p>
        </div>
        <div className={`page-actions ${!canEdit ? 'page-actions-secondary-only' : ''}`}>
          {hasMultipleEnvs && (
            <button
              data-testid="vault-compare-btn"
              className={`btn ${canEdit ? 'desktop-only-action' : ''}`}
              onClick={openCompare}
            >
              <GitCompare size={14} /> Compare envs
            </button>
          )}
          {canEdit && (
            <button
              data-testid="vault-import-btn"
              className="btn desktop-only-action"
              onClick={openImportDrawer}
            >
              <Upload size={14} /> Import
            </button>
          )}
          <a
            className={`btn ${canEdit ? 'desktop-only-action' : ''}`}
            href={exportHref}
            download={exportFilename}
          >
            <Download size={14} /> Export
          </a>
          {canEdit && (
            <>
              <button data-testid="vault-add-secret-btn" className="btn btn-primary page-action-primary" onClick={openNew}>
                <Plus size={14} /> Add secret
              </button>
              <ActionMenu
                className="mobile-only-action"
                ariaLabel="More secret actions"
                triggerTestId="vault-more-actions-btn"
                groups={mobileActionGroups}
              />
            </>
          )}
        </div>
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="toolbar vault-toolbar">
        <div className="toolbar-env-row">
          <div className="seg-tabs env-tabs" style={{ marginBottom: 0 }}>
            {(project.environments || []).map((e) => (
              <button key={e.id} className={`seg-tab ${envSlug === e.slug ? 'active' : ''}`} onClick={() => setEnvSlug(e.slug)}>
                {e.name}
              </button>
            ))}
            {canEdit && (
              <button
                className="seg-tab desktop-only-action"
                title="Add environment"
                aria-label="Add environment"
                onClick={() => { setEnvErr(''); setShowAddEnv(true) }}
              >
                <Plus size={13} />
              </button>
            )}
          </div>
          {canAdmin && activeEnv && (
            <button
              data-testid="vault-env-settings-btn"
              className="btn btn-sm env-settings-btn"
              title={hasCoolifySync ? `Configure ${activeEnv.name} (Coolify targets & name)` : `Configure ${activeEnv.name}`}
              aria-label={`Environment settings for ${activeEnv.name}`}
              onClick={() => setSettingsEnv(activeEnv)}
            >
              <Settings size={14} />
              <span className="env-settings-label">Env settings</span>
              {hasCoolifySync && (activeEnv.coolify_targets?.length || 0) > 0 && (
                <span className="tab-count">{activeEnv.coolify_targets!.length}</span>
              )}
            </button>
          )}
        </div>

        <div className="toolbar-filter-row">
          <div className="search-wrap">
            <Search size={14} className="search-icon" />
            <input
              className="input search-input"
              placeholder="Search secrets…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            data-testid="vault-scope-filter"
            aria-label="Filter by secret scope"
            className="select-clean toolbar-select"
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value as 'all' | SecretUsageScope)}
          >
            <option value="all">All scopes</option>
            <option value="runtime">Runtime</option>
            <option value="build">Build</option>
            <option value="both">Build &amp; Runtime</option>
          </select>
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
                {search || scopeFilter !== 'all' ? 'No matching secrets' : `No secrets in ${activeEnv?.name || envSlug}`}
              </div>
              <p className="empty-desc">
                {search || scopeFilter !== 'all'
                  ? 'Try adjusting your search query or scope filter.'
                  : canEdit
                    ? 'Add your first secret or import an existing .env or JSON file.'
                    : 'No secrets have been added to this environment yet.'}
              </p>
              {!search && scopeFilter === 'all' && canEdit && (
                <div className="row" style={{ marginTop: 6, justifyContent: 'center' }}>
                  <button className="btn" onClick={openImportDrawer}>Import file</button>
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
                  <th>Scope</th>
                  <th>Version</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((s) => {
                  const isShown = Object.prototype.hasOwnProperty.call(revealedValues, s.id)
                  const isCopied = copiedId === s.id
                  const isBusy = busySecretId === s.id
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
                            {isShown ? revealedValues[s.id] : '••••••••••••••••'}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span
                          className={`tag ${s.usage_scope === 'build' ? 'warn' : s.usage_scope === 'both' ? 'ok' : ''}`}
                        >
                          {formatSecretUsageScope(s.usage_scope)}
                        </span>
                      </td>
                      <td>
                        <span className="tag mono">v{s.current_version}</span>
                      </td>
                      <td>
                        <div className="table-actions">
                          <button
                            data-testid="secret-reveal-btn"
                            className="btn btn-ghost btn-icon-sm"
                            title={isShown ? 'Hide value' : 'Reveal value'}
                            disabled={isBusy}
                            onClick={() => toggleReveal(s)}
                          >
                            {isShown ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                          <button
                            data-testid="secret-copy-btn"
                            className="btn btn-ghost btn-icon-sm"
                            title="Copy value"
                            disabled={isBusy}
                            onClick={() => handleCopySecret(s)}
                          >
                            {isCopied ? <Check size={14} style={{ color: 'var(--status-ok)' }} /> : <Copy size={14} />}
                          </button>
                          <button className="btn btn-ghost btn-icon-sm" title="Version history" onClick={() => openVersions(s)}>
                            <History size={14} />
                          </button>
                          {canEdit && (
                            <>
                              <button className="btn btn-ghost btn-icon-sm" title="Edit" disabled={isBusy} onClick={() => openEdit(s)}>
                                <Pencil size={14} />
                              </button>
                              <button className="btn btn-ghost btn-icon-sm" title="Delete" onClick={() => handleDelete(s)}>
                                <Trash2 size={14} />
                              </button>
                            </>
                          )}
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
        <Drawer
          title={editingKey ? `Edit ${keyName}` : `Add secret to ${activeEnv?.name || envSlug}`}
          dirty={editorDirty}
          saving={savingSecret}
          onClose={() => setShowEditor(false)}
        >
          {({ requestClose }) => (
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSave}>
              <div className="drawer-body form-stack">
                {editorErr && <div className="alert err" style={{ marginBottom: 0 }}>{editorErr}</div>}
                <div className="field">
                  <label className="label">Key</label>
                  <input
                    data-testid="secret-key-input"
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
                  <div className="row-between">
                    <label className="label">Value</label>
                    <div className="gen-bar">
                      <span className="hint" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Sparkles size={11} /> Generate:
                      </span>
                      <button type="button" data-testid="secret-gen-hex-btn" className="btn btn-sm btn-ghost" onClick={() => setVal(generateSecretValue('hex'))}>Hex 32B</button>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => setVal(generateSecretValue('base64url'))}>Base64</button>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => setVal(generateSecretValue('token'))}>Token</button>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => setVal(generateSecretValue('password'))}>Password</button>
                    </div>
                  </div>
                  <textarea
                    data-testid="secret-value-input"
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
                    <label className="label">Scope</label>
                    <select
                      data-testid="secret-usage-scope-select"
                      className="select-clean"
                      value={usageScope}
                      onChange={(e) => setUsageScope(e.target.value as SecretUsageScope)}
                    >
                      <option value="runtime">Runtime</option>
                      <option value="build">Build</option>
                      <option value="both">Build &amp; Runtime</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Folder <span className="hint">(optional)</span></label>
                    <input className="input mono" placeholder="/" value={folder} onChange={(e) => setFolder(e.target.value)} />
                  </div>
                </div>
                <div className="hint" style={{ marginTop: -6 }}>
                  Determines whether build-only or runtime-only syncs include this secret.
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Description <span className="hint">(optional)</span></label>
                    <input className="input" placeholder="What service uses this secret?" value={desc} onChange={(e) => setDesc(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Change note <span className="hint">(optional)</span></label>
                    <input className="input" placeholder="e.g. Rotated key" value={comment} onChange={(e) => setComment(e.target.value)} />
                  </div>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={requestClose}>Cancel</button>
                <button type="submit" data-testid="secret-save-btn" className="btn btn-primary" disabled={savingSecret}>
                  {savingSecret ? 'Saving…' : 'Save secret'}
                </button>
              </div>
            </form>
          )}
        </Drawer>
      )}

      {/* Compare & Copy Environments Drawer */}
      {showCompare && (
        <Drawer title="Compare environments" onClose={() => setShowCompare(false)}>
          <div className="drawer-body form-stack">
            {cmpErr && <div className="alert err" style={{ marginBottom: 0 }}>{cmpErr}</div>}
            <div className="form-grid-2">
              <div className="field">
                <label className="label">Source environment</label>
                <select className="select-clean" value={cmpSource} onChange={(e) => setCmpSource(e.target.value)}>
                  {(project.environments || []).map((e) => <option key={e.id} value={e.slug}>{e.name}</option>)}
                </select>
              </div>
              <div className="field">
                <label className="label">Target environment</label>
                <select className="select-clean" value={cmpTarget} onChange={(e) => setCmpTarget(e.target.value)}>
                  {(project.environments || []).map((e) => <option key={e.id} value={e.slug}>{e.name}</option>)}
                </select>
              </div>
            </div>

            {cmpSource === cmpTarget ? (
              <div className="hint">Select two different environments to compare.</div>
            ) : cmpLoading ? (
              <div className="hint">Comparing secrets…</div>
            ) : cmpRows.length === 0 ? (
              <div className="hint">No secrets found in {cmpSource}.</div>
            ) : (
              <>
                {canEdit && (
                  <label className="checkbox-row">
                    <input type="checkbox" checked={cmpOverwrite} onChange={(e) => setCmpOverwrite(e.target.checked)} />
                    Overwrite existing keys in {cmpTarget}
                  </label>
                )}
                <div className="card">
                  <table>
                    <thead>
                      <tr>
                        {canEdit && <th style={{ width: 32 }}></th>}
                        <th>Key</th>
                        <th style={{ textAlign: 'right' }}>Status in {cmpTarget}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cmpRows.map((row) => {
                        const checked = cmpSelected.includes(row.key)
                        return (
                          <tr key={row.key}>
                            {canEdit && (
                              <td>
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() =>
                                    setCmpSelected((prev) =>
                                      prev.includes(row.key) ? prev.filter((k) => k !== row.key) : [...prev, row.key],
                                    )
                                  }
                                />
                              </td>
                            )}
                            <td className="mono" style={{ fontSize: 12.5 }}>{row.key}</td>
                            <td style={{ textAlign: 'right' }}>
                              <span className={`tag ${row.status === 'missing' ? 'err' : row.status === 'different' ? 'warn' : 'ok'}`}>
                                {row.status === 'missing' ? 'Missing' : row.status === 'different' ? 'Different value' : 'Matching'}
                              </span>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
          <div className="drawer-foot">
            <button type="button" data-testid="vault-compare-close-btn" className="btn" onClick={() => setShowCompare(false)}>Close</button>
            {canEdit && cmpSource !== cmpTarget && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={cmpBusy || cmpSelected.length === 0}
                onClick={handleCopySelected}
              >
                {cmpBusy ? 'Copying…' : `Copy ${cmpSelected.length} selected to ${cmpTarget}`}
              </button>
            )}
          </div>
        </Drawer>
      )}

      {/* Bulk Import Drawer */}
      {showImport && (
        <Drawer
          title={`Import into ${activeEnv?.name || envSlug}`}
          dirty={importDirty}
          saving={importing}
          onClose={() => setShowImport(false)}
        >
          {({ requestClose }) => (
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleImport}>
              <div className="drawer-body form-stack">
                {importErr && <div className="alert err" style={{ marginBottom: 0 }}>{importErr}</div>}
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Format</label>
                    <select className="select-clean" value={importFormat} onChange={(e) => setImportFormat(e.target.value)}>
                      <option value="auto">Auto-detect (.env or JSON)</option>
                      <option value="dotenv">.env (KEY=VALUE)</option>
                      <option value="json">JSON object or export</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Scope</label>
                    <select
                      data-testid="vault-import-scope-select"
                      className="select-clean"
                      value={importUsageScope}
                      onChange={(e) => setImportUsageScope(e.target.value as SecretUsageScope)}
                    >
                      <option value="runtime">Runtime (default)</option>
                      <option value="build">Build</option>
                      <option value="both">Build &amp; Runtime</option>
                    </select>
                  </div>
                </div>
                <div className="field">
                  <label className="label">Paste contents</label>
                  <textarea
                    data-testid="vault-import-content"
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
                <button type="button" className="btn" onClick={requestClose}>Cancel</button>
                <button type="submit" data-testid="vault-import-submit" className="btn btn-primary" disabled={importing}>
                  {importing ? 'Importing…' : 'Import secrets'}
                </button>
              </div>
            </form>
          )}
        </Drawer>
      )}

      {/* Version History Drawer */}
      {versionSecret && (
        <Drawer title={<span className="mono">{versionSecret.key}</span>} onClose={() => setVersionSecret(null)}>
          <div className="drawer-body form-stack">
            {versions.map((v) => (
              <div key={v.id} className="rule-box">
                <div className="row-between">
                  <div className="row">
                    <span className={`tag mono ${v.version === versionSecret.current_version ? 'ok' : ''}`}>v{v.version}</span>
                    <span className="hint">{new Date(v.created_at).toLocaleString()}</span>
                  </div>
                  {canEdit && v.version !== versionSecret.current_version && (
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
        </Drawer>
      )}

      {settingsEnv && (
        <EnvironmentSettingsDrawer
          projectId={project.id}
          environment={settingsEnv}
          canEdit={canAdmin}
          showCoolifyTargets={hasCoolifySync}
          onClose={() => setSettingsEnv(null)}
          onSaved={(updated) => {
            setSettingsEnv(null)
            setNotice(`Environment "${updated.name}" updated.`)
            onRefreshProjects()
          }}
        />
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
