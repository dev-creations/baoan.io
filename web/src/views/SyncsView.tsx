import React, { useEffect, useState } from 'react'
import { ArrowLeft, ArrowRight, GitCompare, History, Pencil, Play, Plus, RefreshCw, Settings, Trash2, X } from 'lucide-react'
import { api, Environment, Project, SecretSync, SyncConnection, SyncProviderMeta, SyncRun } from '../api'
import { hasProjectRole } from '../utils/format'
import { EnvironmentSettingsDrawer } from '../components/EnvironmentSettingsDrawer'

interface Props {
  project: Project
  isOrgAdmin?: boolean
  onRefreshOverview: () => void
}

function sanitizeCoolifyTarget(envSlug: string, raw: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  if (raw.restart_after_sync) {
    out.restart_after_sync = raw.restart_after_sync
  }
  const manualUUID = (raw.resource_uuid || '').trim()
  if (envSlug !== '*' && manualUUID) {
    out.resource_uuid = manualUUID
    out.resource_type = raw.resource_type || 'application'
    out.is_preview = raw.is_preview || 'false'
  }
  return out
}

export function SyncsView({ project, isOrgAdmin = false, onRefreshOverview }: Props) {
  const canEdit = hasProjectRole(project.project_role, 'editor')
  const canAdmin = hasProjectRole(project.project_role, 'admin')

  const [tab, setTab] = useState<'syncs' | 'connections'>('syncs')
  const [providers, setProviders] = useState<SyncProviderMeta[]>([])
  const [connections, setConnections] = useState<SyncConnection[]>([])
  const [syncs, setSyncs] = useState<SecretSync[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Inline environment settings drawer (for configuring Coolify UUIDs right from Syncs)
  const [configEnv, setConfigEnv] = useState<Environment | null>(null)

  // Unified 2-step Sync Wizard Drawer (Create)
  const [showWizard, setShowWizard] = useState(false)
  const [step, setStep] = useState<1 | 2>(1)
  const [selectedProviderId, setSelectedProviderId] = useState('')
  const [connMode, setConnMode] = useState<'new' | 'existing'>('new')
  const [existingConnId, setExistingConnId] = useState('')
  const [newConnName, setNewConnName] = useState('')
  const [newConnScope, setNewConnScope] = useState<'project' | 'organization'>('project')
  const [connCfg, setConnCfg] = useState<Record<string, string>>({})
  const [syncName, setSyncName] = useState('')
  const [syncEnv, setSyncEnv] = useState(project.environments?.[0]?.slug || 'development')
  const [targetCfg, setTargetCfg] = useState<Record<string, string>>({})
  const [autoSync, setAutoSync] = useState(true)
  const [deleteRemoved, setDeleteRemoved] = useState(false)
  const [runImmediately, setRunImmediately] = useState(true)
  const [saving, setSaving] = useState(false)
  const [wizardErr, setWizardErr] = useState('')

  // Edit Sync Drawer
  const [editingSync, setEditingSync] = useState<SecretSync | null>(null)
  const [editSyncName, setEditSyncName] = useState('')
  const [editSyncEnv, setEditSyncEnv] = useState('')
  const [editSyncConnId, setEditSyncConnId] = useState('')
  const [editSyncTarget, setEditSyncTarget] = useState<Record<string, string>>({})
  const [editSyncAuto, setEditSyncAuto] = useState(true)
  const [editSyncDel, setEditSyncDel] = useState(false)
  const [editSyncEnabled, setEditSyncEnabled] = useState(true)
  const [editSyncErr, setEditSyncErr] = useState('')

  // Edit Connection Drawer
  const [editingConn, setEditingConn] = useState<SyncConnection | null>(null)
  const [editConnName, setEditConnName] = useState('')
  const [editConnCfg, setEditConnCfg] = useState<Record<string, string>>({})
  const [editConnErr, setEditConnErr] = useState('')

  // Diff & Runs Drawers
  const [diffResult, setDiffResult] = useState<{ name: string; diff: { added: string[]; updated: string[]; deleted: string[]; unchanged: string[] } } | null>(null)
  const [runsDrawer, setRunsDrawer] = useState<{ name: string; runs: SyncRun[] } | null>(null)

  const loadAll = async () => {
    setError('')
    try {
      const [provs, conns, sys] = await Promise.all([
        api.listSyncProviders(),
        api.listSyncConnections(project.id),
        api.listSyncs(project.id),
      ])
      setProviders(provs)
      setConnections(conns)
      setSyncs(sys)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  const openWizard = () => {
    setStep(1)
    setSelectedProviderId('')
    setWizardErr('')
    setConnCfg({})
    setTargetCfg({})
    setSyncName('')
    setNewConnName('')
    setNewConnScope('project')
    setSyncEnv(project.environments?.[0]?.slug || 'development')
    setAutoSync(true)
    setDeleteRemoved(false)
    setRunImmediately(true)
    setShowWizard(true)
  }

  const pickProvider = (prov: SyncProviderMeta) => {
    setSelectedProviderId(prov.id)
    const connDefaults: Record<string, string> = {}
    for (const f of prov.connection_fields || []) {
      if (f.default) connDefaults[f.name] = f.default
    }
    const targetDefaults: Record<string, string> = {}
    for (const f of prov.target_fields || []) {
      if (f.default) targetDefaults[f.name] = f.default
    }
    setConnCfg(connDefaults)
    setTargetCfg(targetDefaults)
    setWizardErr('')
    const matchingConns = connections.filter((c) => c.provider === prov.id)
    if (matchingConns.length > 0) {
      setConnMode('existing')
      setExistingConnId(matchingConns[0].id)
    } else {
      setConnMode('new')
      setExistingConnId('')
      setNewConnName(prov.id === 'coolify' && isOrgAdmin ? 'Coolify Team' : prov.name)
    }

    if (prov.id === 'coolify') {
      setNewConnScope(isOrgAdmin ? 'organization' : 'project')
      setSyncEnv('*')
      setSyncName('Coolify')
      // Only run immediately by default if at least one env already has Coolify targets
      const hasAnyTargets = (project.environments || []).some((e) => (e.coolify_targets?.length || 0) > 0)
      setRunImmediately(hasAnyTargets)
    } else {
      setNewConnScope('project')
      const defaultEnv = project.environments?.[0]?.slug || 'development'
      setSyncEnv(defaultEnv)
      const envName = project.environments?.find((e) => e.slug === defaultEnv)?.name || defaultEnv
      setSyncName(`${envName} → ${prov.name}`)
      setRunImmediately(true)
    }
    setStep(2)
  }

  const openEditSync = (sy: SecretSync) => {
    setEditingSync(sy)
    setEditSyncName(sy.name)
    setEditSyncEnv(sy.environment_slug || '*')
    setEditSyncConnId(sy.connection_id)
    const strTarget: Record<string, string> = {}
    for (const [k, v] of Object.entries(sy.target_config || {})) {
      strTarget[k] = v == null ? '' : String(v)
    }
    setEditSyncTarget(strTarget)
    setEditSyncAuto(sy.auto_sync)
    setEditSyncDel(sy.delete_removed)
    setEditSyncEnabled(sy.enabled)
    setEditSyncErr('')
  }

  const openEditConn = (c: SyncConnection) => {
    setEditingConn(c)
    setEditConnName(c.name)
    const prov = providers.find((p) => p.id === c.provider)
    const init: Record<string, string> = {}
    for (const f of prov?.connection_fields || []) {
      if (!f.secret && c.config_preview?.[f.name] != null) {
        init[f.name] = String(c.config_preview[f.name])
      } else {
        init[f.name] = ''
      }
    }
    setEditConnCfg(init)
    setEditConnErr('')
  }

  const activeProvider = providers.find((p) => p.id === selectedProviderId)
  const matchingConns = connections.filter((c) => c.provider === selectedProviderId)

  const handleWizardSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeProvider) return
    setWizardErr('')
    setSaving(true)
    try {
      let connectionId = existingConnId
      if (connMode === 'new' || !connectionId) {
        const createdConn = await api.createSyncConnection(project.id, {
          name: newConnName.trim() || activeProvider.name,
          provider: activeProvider.id,
          scope: isOrgAdmin ? newConnScope : 'project',
          config: connCfg,
        })
        connectionId = createdConn.id
      }

      const effectiveTarget =
        activeProvider.id === 'coolify' ? sanitizeCoolifyTarget(syncEnv, targetCfg) : targetCfg

      const createdSync = await api.createSync(project.id, {
        name: syncName.trim() || (syncEnv === '*' ? activeProvider.name : `${syncEnv} → ${activeProvider.name}`),
        env: syncEnv,
        folder_path: '*',
        connection_id: connectionId,
        target_config: effectiveTarget,
        auto_sync: autoSync,
        delete_removed: deleteRemoved,
      })

      setShowWizard(false)
      if (runImmediately) {
        try {
          const run = await api.runSync(project.id, createdSync.id)
          setNotice(`Sync "${createdSync.name}" created and synced (+${run.added_count} added, ${run.updated_count} updated).`)
        } catch (runErr) {
          setError(`Sync "${createdSync.name}" was created, but the initial sync failed: ${(runErr as Error).message}`)
        }
      } else {
        setNotice(`Sync "${createdSync.name}" created.`)
      }
      await loadAll()
      onRefreshOverview()
    } catch (err) {
      setWizardErr((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleSaveEditSync = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editingSync) return
    setEditSyncErr('')
    setSaving(true)
    try {
      const effectiveTarget =
        editingSync.provider === 'coolify' ? sanitizeCoolifyTarget(editSyncEnv, editSyncTarget) : editSyncTarget

      await api.updateSync(project.id, editingSync.id, {
        name: editSyncName,
        env: editSyncEnv,
        folder_path: editingSync.folder_path || '*',
        connection_id: editSyncConnId,
        target_config: effectiveTarget,
        auto_sync: editSyncAuto,
        delete_removed: editSyncDel,
        enabled: editSyncEnabled,
      })
      setEditingSync(null)
      setNotice(`Sync "${editSyncName}" updated.`)
      await loadAll()
    } catch (err) {
      setEditSyncErr((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleSaveEditConn = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editingConn) return
    setEditConnErr('')
    setSaving(true)
    try {
      if (editingConn.scope === 'organization') {
        await api.updateOrgSyncConnection(editingConn.id, {
          name: editConnName,
          config: editConnCfg,
        })
      } else {
        await api.updateSyncConnection(project.id, editingConn.id, {
          name: editConnName,
          config: editConnCfg,
        })
      }
      setEditingConn(null)
      setNotice(`Connection "${editConnName}" updated.`)
      await loadAll()
    } catch (err) {
      setEditConnErr((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleRun = async (sy: SecretSync) => {
    setError('')
    setNotice('')
    try {
      const run = await api.runSync(project.id, sy.id)
      setNotice(`Synced "${sy.name}" (+${run.added_count}, ~${run.updated_count}, -${run.deleted_count}).`)
      await loadAll()
    } catch (err) {
      setError(`Sync "${sy.name}" failed: ${(err as Error).message}`)
      await loadAll()
    }
  }

  const handleDiff = async (sy: SecretSync) => {
    setError('')
    try {
      const res = await api.diffSync(project.id, sy.id)
      setDiffResult({ name: sy.name, diff: res.diff })
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRuns = async (sy: SecretSync) => {
    const runs = await api.listSyncRuns(project.id, sy.id)
    setRunsDrawer({ name: sy.name, runs })
  }

  const providerLabel = (id: string) => providers.find((p) => p.id === id)?.name || id
  const editSyncProvider = editingSync ? providers.find((p) => p.id === editingSync.provider) : undefined
  const editConnProvider = editingConn ? providers.find((p) => p.id === editingConn.provider) : undefined

  const renderCoolifyTargetsSection = (
    envSlug: string,
    cfg: Record<string, string>,
    setCfg: React.Dispatch<React.SetStateAction<Record<string, string>>>,
  ) => {
    const targetEnvs =
      envSlug === '*'
        ? project.environments || []
        : (project.environments || []).filter((e) => e.slug === envSlug)
    const configuredTargetsCount = targetEnvs.reduce((acc, e) => acc + (e.coolify_targets?.length || 0), 0)
    const manualUUID = (cfg.resource_uuid || '').trim()

    return (
      <>
        <div className="rule-box" style={{ gap: 10 }}>
          <div className="row-between">
            <div style={{ fontWeight: 500, fontSize: 13 }}>Coolify targets from project environments</div>
            <span className="tab-count">{configuredTargetsCount} linked</span>
          </div>
          <div className="hint">
            Each environment defines its own Coolify Application or Service UUID(s). Secrets from each environment are pushed to its configured Coolify targets using the selected team token.
          </div>
          <div className="form-stack" style={{ gap: 6 }}>
            {targetEnvs.map((env) => {
              const targets = env.coolify_targets || []
              return (
                <div
                  key={env.id}
                  className="row-between"
                  style={{
                    gap: 8,
                    padding: '6px 8px',
                    borderRadius: 6,
                    background: 'var(--bg-subtle, rgba(255,255,255,0.02))',
                    border: '1px solid var(--border)',
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                      <span style={{ fontWeight: 500, fontSize: 12.5 }}>{env.name}</span>
                      <span className="hint mono" style={{ fontSize: 11.5 }}>{env.slug}</span>
                    </div>
                    {targets.length === 0 ? (
                      <div className="hint" style={{ fontSize: 11.5 }}>
                        No Coolify targets — skipped during sync
                      </div>
                    ) : (
                      <div className="row" style={{ gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                        {targets.map((t, idx) => (
                          <span key={idx} className="tag mono" style={{ fontSize: 11 }}>
                            {t.label ? `${t.label}: ` : ''}{t.resource_uuid}
                            {t.resource_type === 'service' ? ' · svc' : ''}
                            {t.is_preview ? ' · preview' : ''}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  {canAdmin && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setConfigEnv(env)}
                    >
                      <Settings size={11} /> Configure
                    </button>
                  )}
                </div>
              )
            })}
          </div>
          {configuredTargetsCount === 0 && !manualUUID && (
            <div className="hint" style={{ color: 'var(--status-warn, #d97706)' }}>
              Configure at least one Coolify Application or Service UUID on a targeted environment above before running this sync.
            </div>
          )}
        </div>

        <div className="field">
          <label className="label">Restart After Sync <span className="hint">(optional)</span></label>
          <select
            className="select-clean"
            value={cfg.restart_after_sync ?? 'false'}
            onChange={(e) => setCfg((prev) => ({ ...prev, restart_after_sync: e.target.value }))}
          >
            <option value="false">No (update variables only)</option>
            <option value="true">Yes (trigger Coolify restart)</option>
          </select>
        </div>

        {envSlug !== '*' && (
          <details open={!!manualUUID} style={{ fontSize: 12.5 }}>
            <summary className="hint" style={{ cursor: 'pointer', userSelect: 'none' }}>
              Advanced: override with a single Resource UUID instead of environment settings
            </summary>
            <div className="form-stack" style={{ marginTop: 10 }}>
              <div className="field">
                <label className="label">Resource UUID Override <span className="hint">(optional)</span></label>
                <input
                  className="input mono"
                  placeholder="Leave blank to use Project Environment targets"
                  value={cfg.resource_uuid || ''}
                  onChange={(e) => setCfg((prev) => ({ ...prev, resource_uuid: e.target.value }))}
                />
              </div>
              {manualUUID && (
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Override Resource Type</label>
                    <select
                      className="select-clean"
                      value={cfg.resource_type ?? 'application'}
                      onChange={(e) => setCfg((prev) => ({ ...prev, resource_type: e.target.value }))}
                    >
                      <option value="application">Application</option>
                      <option value="service">Service (Docker Compose)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Override Deployment Scope</label>
                    <select
                      className="select-clean"
                      value={cfg.is_preview ?? 'false'}
                      onChange={(e) => setCfg((prev) => ({ ...prev, is_preview: e.target.value }))}
                    >
                      <option value="false">Production / Standard</option>
                      <option value="true">Preview Deployments</option>
                    </select>
                  </div>
                </div>
              )}
            </div>
          </details>
        )}
      </>
    )
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="syncs-heading">Syncs</h1>
          <p className="page-desc">Automatically deliver environment secrets to external platforms and files.</p>
        </div>
        {canAdmin && (
          <button data-testid="syncs-add-btn" className="btn btn-primary" onClick={openWizard}>
            <Plus size={14} /> Add sync
          </button>
        )}
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="seg-tabs">
        <button data-testid="syncs-tab-syncs" className={`seg-tab ${tab === 'syncs' ? 'active' : ''}`} onClick={() => setTab('syncs')}>
          Syncs <span className="tab-count">{syncs.length}</span>
        </button>
        <button data-testid="syncs-tab-connections" className={`seg-tab ${tab === 'connections' ? 'active' : ''}`} onClick={() => setTab('connections')}>
          Saved connections <span className="tab-count">{connections.length}</span>
        </button>
      </div>

      {tab === 'syncs' ? (
        <div className="card">
          <div className="table-scroll">
            {syncs.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><RefreshCw size={18} /></div>
                <div className="empty-title">No syncs configured</div>
                <p className="empty-desc">
                  Connect Coolify, GitHub Actions, GitLab CI/CD, Cloudflare Workers, Vercel, Kubernetes, webhooks, or files to keep secrets in sync automatically.
                </p>
                {canAdmin && (
                  <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openWizard}>
                    <Plus size={14} /> Add sync
                  </button>
                )}
              </div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Environment</th>
                    <th>Destination</th>
                    <th>Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {syncs.map((sy) => (
                    <tr key={sy.id}>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span style={{ fontWeight: 500 }}>{sy.name}</span>
                          {!sy.enabled && <span className="tag">Paused</span>}
                        </div>
                        <div className="hint">{sy.auto_sync ? 'Automatic on secret change' : 'Manual only'}</div>
                      </td>
                      <td>
                        {sy.environment_slug === '*' ? (
                          <span className="tag ok">All environments</span>
                        ) : (
                          <span className="tag">{sy.environment_slug}</span>
                        )}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span>{providerLabel(sy.provider)}</span>
                          {sy.connection_scope === 'organization' && <span className="tag">Org</span>}
                        </div>
                        <div className="hint">
                          {sy.connection_name}
                          {typeof sy.target_config?.environment_scope === 'string' && sy.target_config.environment_scope && (
                            <> · env: <span className="mono">{sy.target_config.environment_scope}</span></>
                          )}
                        </div>
                      </td>
                      <td>
                        <span className={`status-dot ${sy.last_status === 'success' ? 'ok' : sy.last_status === 'failed' ? 'err' : ''}`}>
                          {sy.last_status === 'never' ? 'Pending' : sy.last_status === 'success' ? 'Synced' : sy.last_status}
                        </span>
                        {sy.last_error && <div className="hint" style={{ color: 'var(--status-err)', maxWidth: 220 }}>{sy.last_error}</div>}
                      </td>
                      <td>
                        <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                          {canEdit && (
                            <button className="btn btn-sm" onClick={() => handleRun(sy)}>
                              <Play size={12} /> Sync
                            </button>
                          )}
                          <button className="btn btn-ghost btn-icon-sm" title="Preview diff" onClick={() => handleDiff(sy)}>
                            <GitCompare size={14} />
                          </button>
                          <button className="btn btn-ghost btn-icon-sm" title="Run history" onClick={() => handleRuns(sy)}>
                            <History size={14} />
                          </button>
                          {canAdmin && (
                            <>
                              <button className="btn btn-ghost btn-icon-sm" title="Edit sync" onClick={() => openEditSync(sy)}>
                                <Pencil size={14} />
                              </button>
                              <button
                                className="btn btn-ghost btn-icon-sm"
                                title="Delete sync"
                                onClick={async () => {
                                  if (!confirm(`Delete sync "${sy.name}"?`)) return
                                  await api.deleteSync(project.id, sy.id)
                                  await loadAll()
                                  onRefreshOverview()
                                }}
                              >
                                <Trash2 size={14} />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="table-scroll">
            {connections.length === 0 ? (
              <div className="empty">
                <div className="empty-title">No saved connections yet</div>
                <p className="empty-desc">Connections are created when you add a sync or under Team → Connections and can be reused across projects.</p>
                {canAdmin && (
                  <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openWizard}>
                    <Plus size={14} /> Add sync
                  </button>
                )}
              </div>
            ) : (
              <table>
                <thead>
                  <tr><th>Name</th><th>Provider</th><th>Scope</th><th>Created</th>{canAdmin && <th style={{ textAlign: 'right' }}>Actions</th>}</tr>
                </thead>
                <tbody>
                  {connections.map((c) => {
                    const isOrg = c.scope === 'organization'
                    const canMutateConn = isOrg ? isOrgAdmin : canAdmin
                    return (
                      <tr key={c.id}>
                        <td>
                          <div style={{ fontWeight: 500 }}>{c.name}</div>
                          {c.config_preview?.base_url ? (
                            <div className="hint mono" style={{ fontSize: 11.5 }}>{String(c.config_preview.base_url)}</div>
                          ) : null}
                        </td>
                        <td><span className="tag">{providerLabel(c.provider)}</span></td>
                        <td>
                          <span className={`tag ${isOrg ? 'ok' : ''}`}>
                            {isOrg ? 'Organization' : 'Project'}
                          </span>
                        </td>
                        <td className="hint">{new Date(c.created_at).toLocaleDateString()}</td>
                        {canAdmin && (
                          <td style={{ textAlign: 'right' }}>
                            {canMutateConn ? (
                              <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                                <button className="btn btn-ghost btn-icon-sm" title="Edit connection" onClick={() => openEditConn(c)}>
                                  <Pencil size={14} />
                                </button>
                                <button
                                  className="btn btn-ghost btn-icon-sm"
                                  title="Delete connection"
                                  onClick={async () => {
                                    const msg = isOrg
                                      ? `Delete organization connection "${c.name}"? All syncs across all projects using it will also be deleted.`
                                      : `Delete connection "${c.name}" and any syncs using it?`
                                    if (!confirm(msg)) return
                                    if (isOrg) {
                                      await api.deleteOrgSyncConnection(c.id)
                                    } else {
                                      await api.deleteSyncConnection(project.id, c.id)
                                    }
                                    await loadAll()
                                    onRefreshOverview()
                                  }}
                                >
                                  <Trash2 size={14} />
                                </button>
                              </div>
                            ) : (
                              <span className="hint" style={{ fontSize: 12 }}>Team-managed</span>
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

      {/* Unified 2-Step Sync Setup Drawer */}
      {showWizard && (
        <div className="overlay" onClick={() => setShowWizard(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="row" style={{ gap: 8 }}>
                {step === 2 && (
                  <button className="btn btn-ghost btn-icon-sm" aria-label="Back" onClick={() => setStep(1)} title="Change destination">
                    <ArrowLeft size={15} />
                  </button>
                )}
                <div className="drawer-title">
                  {step === 1 ? 'Add sync' : `Sync to ${activeProvider?.name}`}
                </div>
              </div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowWizard(false)}><X size={16} /></button>
            </div>

            {step === 1 ? (
              <div className="drawer-body">
                <div className="steps-bar">
                  <span className="step-pill active"><span className="step-num">1</span> Destination</span>
                  <span>/</span>
                  <span className="step-pill"><span className="step-num">2</span> Connection &amp; target</span>
                </div>
                <p className="hint" style={{ marginBottom: 14 }}>Choose where to sync secrets from {project.name}.</p>
                <div className="provider-grid">
                  {providers.map((p) => (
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
              <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleWizardSubmit}>
                <div className="drawer-body form-stack">
                  <div className="steps-bar" style={{ marginBottom: 4 }}>
                    <span className="step-pill"><span className="step-num">1</span> Destination</span>
                    <span>/</span>
                    <span className="step-pill active"><span className="step-num">2</span> Connection &amp; target</span>
                  </div>

                  {wizardErr && <div className="alert err" style={{ marginBottom: 0 }}>{wizardErr}</div>}

                  {matchingConns.length > 0 && (
                    <div className="seg-tabs" style={{ marginBottom: 0, width: 'fit-content' }}>
                      <button type="button" className={`seg-tab ${connMode === 'existing' ? 'active' : ''}`} onClick={() => setConnMode('existing')}>
                        Use saved connection
                      </button>
                      <button type="button" className={`seg-tab ${connMode === 'new' ? 'active' : ''}`} onClick={() => setConnMode('new')}>
                        New connection
                      </button>
                    </div>
                  )}

                  {connMode === 'existing' && matchingConns.length > 0 ? (
                    <div className="field">
                      <label className="label">Connection</label>
                      <select className="select-clean" value={existingConnId} onChange={(e) => setExistingConnId(e.target.value)}>
                        {matchingConns.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name} ({c.scope === 'organization' ? 'Organization' : 'Project'})
                          </option>
                        ))}
                      </select>
                    </div>
                  ) : (
                    <div className="rule-box">
                      <div style={{ fontWeight: 500, fontSize: 13 }}>Connection credentials</div>
                      <div className="field">
                        <label className="label">Connection label</label>
                        <input
                          className="input"
                          required
                          placeholder={`${activeProvider?.name} account`}
                          value={newConnName}
                          onChange={(e) => setNewConnName(e.target.value)}
                        />
                      </div>
                      {(activeProvider?.connection_fields || []).map((f) => (
                        <div className="field" key={f.name}>
                          <label className="label">{f.label}{!f.required && <span className="hint"> (optional)</span>}</label>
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
                      {isOrgAdmin && (
                        <label className="checkbox-row" style={{ marginTop: 4 }}>
                          <input
                            type="checkbox"
                            checked={newConnScope === 'organization'}
                            onChange={(e) => setNewConnScope(e.target.checked ? 'organization' : 'project')}
                          />
                          Share across all projects (Organization connection)
                        </label>
                      )}
                    </div>
                  )}

                  <div className="divider" />

                  <div className="form-grid-2">
                    <div className="field">
                      <label className="label">Source environment</label>
                      <select
                        className="select-clean"
                        value={syncEnv}
                        onChange={(e) => {
                          const next = e.target.value
                          setSyncEnv(next)
                          if (activeProvider?.id === 'coolify' && next === '*') {
                            setTargetCfg((prev) => ({ ...prev, resource_uuid: '' }))
                          }
                        }}
                      >
                        {activeProvider?.id === 'coolify' && (
                          <option value="*">All environments (from environment settings)</option>
                        )}
                        {(project.environments || []).map((e) => (
                          <option key={e.id} value={e.slug}>{e.name}</option>
                        ))}
                      </select>
                    </div>
                    <div className="field">
                      <label className="label">Sync name</label>
                      <input className="input" required value={syncName} onChange={(e) => setSyncName(e.target.value)} />
                    </div>
                  </div>

                  {activeProvider?.id === 'coolify'
                    ? renderCoolifyTargetsSection(syncEnv, targetCfg, setTargetCfg)
                    : (activeProvider?.target_fields || []).map((f) => (
                        <div className="field" key={f.name}>
                          <label className="label">{f.label}{!f.required && <span className="hint"> (optional)</span>}</label>
                          {f.type === 'select' && f.options?.length ? (
                            <select
                              className="select-clean"
                              value={targetCfg[f.name] ?? f.default ?? f.options[0].value}
                              onChange={(e) => setTargetCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                            >
                              {f.options.map((opt) => (
                                <option key={opt.value} value={opt.value}>{opt.label}</option>
                              ))}
                            </select>
                          ) : (
                            <input
                              className="input mono"
                              required={f.required}
                              placeholder={f.placeholder || ''}
                              value={targetCfg[f.name] || ''}
                              onChange={(e) => setTargetCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                            />
                          )}
                        </div>
                      ))}

                  <div className="form-stack" style={{ gap: 10, paddingTop: 4 }}>
                    <label className="checkbox-row">
                      <input type="checkbox" checked={autoSync} onChange={(e) => setAutoSync(e.target.checked)} />
                      Automatically sync when secrets change
                    </label>
                    <label className="checkbox-row">
                      <input type="checkbox" checked={deleteRemoved} onChange={(e) => setDeleteRemoved(e.target.checked)} />
                      Remove keys from destination when deleted here
                    </label>
                    <label className="checkbox-row">
                      <input type="checkbox" checked={runImmediately} onChange={(e) => setRunImmediately(e.target.checked)} />
                      Run initial sync immediately
                    </label>
                  </div>
                </div>

                <div className="drawer-foot">
                  <button type="button" className="btn" onClick={() => setShowWizard(false)}>Cancel</button>
                  <button type="submit" className="btn btn-primary" disabled={saving}>
                    {saving ? 'Saving…' : runImmediately ? 'Create & sync' : 'Create sync'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Edit Sync Drawer */}
      {editingSync && (
        <div className="overlay" onClick={() => setEditingSync(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Edit sync — {editingSync.name}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setEditingSync(null)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSaveEditSync}>
              <div className="drawer-body form-stack">
                {editSyncErr && <div className="alert err" style={{ marginBottom: 0 }}>{editSyncErr}</div>}
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Sync name</label>
                    <input className="input" required value={editSyncName} onChange={(e) => setEditSyncName(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Source environment</label>
                    <select
                      className="select-clean"
                      value={editSyncEnv}
                      onChange={(e) => {
                        const next = e.target.value
                        setEditSyncEnv(next)
                        if (editingSync.provider === 'coolify' && next === '*') {
                          setEditSyncTarget((prev) => ({ ...prev, resource_uuid: '' }))
                        }
                      }}
                    >
                      {editingSync.provider === 'coolify' && (
                        <option value="*">All environments (from environment settings)</option>
                      )}
                      {(project.environments || []).map((e) => (
                        <option key={e.id} value={e.slug}>{e.name}</option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="field">
                  <label className="label">Connection</label>
                  <select className="select-clean" value={editSyncConnId} onChange={(e) => setEditSyncConnId(e.target.value)}>
                    {connections
                      .filter((c) => c.provider === editingSync.provider)
                      .map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.scope === 'organization' ? 'Organization' : 'Project'})
                        </option>
                      ))}
                  </select>
                </div>

                {editingSync.provider === 'coolify'
                  ? renderCoolifyTargetsSection(editSyncEnv, editSyncTarget, setEditSyncTarget)
                  : (editSyncProvider?.target_fields || []).map((f) => (
                      <div className="field" key={f.name}>
                        <label className="label">{f.label}{!f.required && <span className="hint"> (optional)</span>}</label>
                        {f.type === 'select' && f.options?.length ? (
                          <select
                            className="select-clean"
                            value={editSyncTarget[f.name] ?? f.default ?? f.options[0].value}
                            onChange={(e) => setEditSyncTarget((prev) => ({ ...prev, [f.name]: e.target.value }))}
                          >
                            {f.options.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                          </select>
                        ) : (
                          <input
                            className="input mono"
                            required={f.required}
                            placeholder={f.placeholder || ''}
                            value={editSyncTarget[f.name] || ''}
                            onChange={(e) => setEditSyncTarget((prev) => ({ ...prev, [f.name]: e.target.value }))}
                          />
                        )}
                      </div>
                    ))}

                <div className="form-stack" style={{ gap: 10, paddingTop: 4 }}>
                  <label className="checkbox-row">
                    <input type="checkbox" checked={editSyncEnabled} onChange={(e) => setEditSyncEnabled(e.target.checked)} />
                    Sync enabled
                  </label>
                  <label className="checkbox-row">
                    <input type="checkbox" checked={editSyncAuto} onChange={(e) => setEditSyncAuto(e.target.checked)} />
                    Automatically sync when secrets change
                  </label>
                  <label className="checkbox-row">
                    <input type="checkbox" checked={editSyncDel} onChange={(e) => setEditSyncDel(e.target.checked)} />
                    Remove keys from destination when deleted here
                  </label>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setEditingSync(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save changes'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit Connection Drawer */}
      {editingConn && (
        <div className="overlay" onClick={() => setEditingConn(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Edit connection — {editingConn.name}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setEditingConn(null)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSaveEditConn}>
              <div className="drawer-body form-stack">
                {editConnErr && <div className="alert err" style={{ marginBottom: 0 }}>{editConnErr}</div>}
                <div className="field">
                  <label className="label">Connection label</label>
                  <input className="input" required value={editConnName} onChange={(e) => setEditConnName(e.target.value)} />
                </div>
                {(editConnProvider?.connection_fields || []).map((f) => (
                  <div className="field" key={f.name}>
                    <label className="label">
                      {f.label}
                      {f.secret && <span className="hint"> (leave blank to keep existing)</span>}
                    </label>
                    {f.type === 'select' && f.options?.length ? (
                      <select
                        className="select-clean"
                        value={editConnCfg[f.name] ?? f.default ?? f.options[0].value}
                        onChange={(e) => setEditConnCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                      >
                        {f.options.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                      </select>
                    ) : (
                      <input
                        className="input mono"
                        type={f.type === 'password' || f.secret ? 'password' : 'text'}
                        required={f.required && !f.secret}
                        placeholder={f.secret ? 'Leave blank to keep existing secret' : f.placeholder || ''}
                        value={editConnCfg[f.name] || ''}
                        onChange={(e) => setEditConnCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                      />
                    )}
                  </div>
                ))}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setEditingConn(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save connection'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Diff Drawer */}
      {diffResult && (
        <div className="overlay" onClick={() => setDiffResult(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Diff preview — {diffResult.name}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setDiffResult(null)}><X size={16} /></button>
            </div>
            <div className="drawer-body form-stack">
              <div className="rule-box">
                <div className="label">Added ({diffResult.diff.added.length})</div>
                <div className="mono hint">{diffResult.diff.added.join(', ') || 'None'}</div>
              </div>
              <div className="rule-box">
                <div className="label">Updated ({diffResult.diff.updated.length})</div>
                <div className="mono hint">{diffResult.diff.updated.join(', ') || 'None'}</div>
              </div>
              <div className="rule-box">
                <div className="label">Deleted ({diffResult.diff.deleted.length})</div>
                <div className="mono hint">{diffResult.diff.deleted.join(', ') || 'None'}</div>
              </div>
              <div className="rule-box">
                <div className="label">Unchanged ({diffResult.diff.unchanged.length})</div>
                <div className="mono hint">{diffResult.diff.unchanged.join(', ') || 'None'}</div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Runs History Drawer */}
      {runsDrawer && (
        <div className="overlay" onClick={() => setRunsDrawer(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Sync history — {runsDrawer.name}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setRunsDrawer(null)}><X size={16} /></button>
            </div>
            <div className="drawer-body">
              {runsDrawer.runs.length === 0 ? (
                <div className="empty"><span className="hint">No sync runs yet.</span></div>
              ) : (
                <div className="form-stack">
                  {runsDrawer.runs.map((r) => (
                    <div key={r.id} className="rule-box">
                      <div className="row-between">
                        <span className={`status-dot ${r.status === 'success' ? 'ok' : 'err'}`}>{r.status}</span>
                        <span className="hint">{new Date(r.started_at).toLocaleString()}</span>
                      </div>
                      <div className="hint mono">
                        Trigger: {r.trigger} · +{r.added_count} added · ~{r.updated_count} updated · -{r.deleted_count} deleted
                      </div>
                      {r.error_message && <div className="hint" style={{ color: 'var(--status-err)' }}>{r.error_message}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Inline Environment Settings Drawer (layered on top of Sync Wizard / Edit Drawer) */}
      {configEnv && (
        <EnvironmentSettingsDrawer
          projectId={project.id}
          environment={configEnv}
          canEdit={canAdmin}
          onClose={() => setConfigEnv(null)}
          onSaved={(updated) => {
            setConfigEnv(null)
            setNotice(`Environment "${updated.name}" targets saved.`)
            onRefreshOverview()
          }}
        />
      )}
    </div>
  )
}
