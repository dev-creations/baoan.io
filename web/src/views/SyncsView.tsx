import React, { useEffect, useState } from 'react'
import { GitCompare, History, Infinity as InfinityIcon, Play, Plus, Plug, Trash2 } from 'lucide-react'
import { api, Project, SecretSync, SyncConnection, SyncProviderMeta, SyncRun } from '../api'

interface Props {
  project: Project
  onRefreshOverview: () => void
}

export function SyncsView({ project, onRefreshOverview }: Props) {
  const [tab, setTab] = useState<'syncs' | 'connections'>('syncs')
  const [providers, setProviders] = useState<SyncProviderMeta[]>([])
  const [connections, setConnections] = useState<SyncConnection[]>([])
  const [syncs, setSyncs] = useState<SecretSync[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Connection modal
  const [showConn, setShowConn] = useState(false)
  const [connName, setConnName] = useState('')
  const [connProvider, setConnProvider] = useState('webhook')
  const [connCfg, setConnCfg] = useState<Record<string, string>>({})

  // Sync modal
  const [showSync, setShowSync] = useState(false)
  const [syncName, setSyncName] = useState('')
  const [syncEnv, setSyncEnv] = useState(project.environments?.[0]?.slug || 'development')
  const [syncConnId, setSyncConnId] = useState('')
  const [targetCfg, setTargetCfg] = useState<Record<string, string>>({})
  const [autoSync, setAutoSync] = useState(true)
  const [deleteRemoved, setDeleteRemoved] = useState(false)

  // Diff / Runs modal
  const [diffResult, setDiffResult] = useState<{ name: string; remoteKnown: boolean; diff: { added: string[]; updated: string[]; deleted: string[]; unchanged: string[] } } | null>(null)
  const [runsModal, setRunsModal] = useState<{ name: string; runs: SyncRun[] } | null>(null)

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
      if (!syncConnId && conns.length > 0) setSyncConnId(conns[0].id)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  const selectedConnProviderMeta = providers.find((p) => p.id === connProvider)
  const selectedSyncConn = connections.find((c) => c.id === syncConnId)
  const selectedSyncProviderMeta = providers.find((p) => p.id === selectedSyncConn?.provider)

  const handleCreateConn = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.createSyncConnection(project.id, { name: connName, provider: connProvider, config: connCfg })
      setShowConn(false)
      setConnName('')
      setConnCfg({})
      await loadAll()
      setNotice('Connection saved (credentials encrypted with AES-256-GCM).')
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleCreateSync = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.createSync(project.id, {
        name: syncName,
        env: syncEnv,
        folder_path: '*',
        connection_id: syncConnId,
        target_config: targetCfg,
        auto_sync: autoSync,
        delete_removed: deleteRemoved,
      })
      setShowSync(false)
      setSyncName('')
      setTargetCfg({})
      await loadAll()
      onRefreshOverview()
      setNotice('Unlimited secret sync created.')
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRun = async (sy: SecretSync) => {
    setError('')
    setNotice('')
    try {
      const run = await api.runSync(project.id, sy.id)
      setNotice(`Sync "${sy.name}" completed: +${run.added_count} added, ~${run.updated_count} updated, -${run.deleted_count} deleted.`)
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
      setDiffResult({ name: sy.name, remoteKnown: res.remote_known, diff: res.diff })
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRuns = async (sy: SecretSync) => {
    const runs = await api.listSyncRuns(project.id, sy.id)
    setRunsModal({ name: sy.name, runs })
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            Secret Syncs
            <span className="badge jade"><InfinityIcon size={12} /> {syncs.length} / UNLIMITED</span>
          </h1>
          <div className="page-sub">
            Zero paywalls, zero 10-sync caps. Push secrets automatically to Webhooks, Local/Docker `.env`, GitHub Actions, Cloudflare Workers, Vercel, and Kubernetes.
          </div>
        </div>
        <div className="actions-row">
          <button className="btn" onClick={() => { setConnCfg({}); setShowConn(true) }}>
            <Plug size={14} /> New Connection
          </button>
          <button className="btn btn-primary" disabled={connections.length === 0} onClick={() => { setTargetCfg({}); setShowSync(true) }}>
            <Plus size={14} /> New Sync
          </button>
        </div>
      </div>

      {error && <div className="banner crimson">{error}</div>}
      {notice && <div className="banner jade">{notice}</div>}

      <div className="tabs">
        <button className={`tab-btn ${tab === 'syncs' ? 'active' : ''}`} onClick={() => setTab('syncs')}>
          Active Syncs ({syncs.length} / ∞)
        </button>
        <button className={`tab-btn ${tab === 'connections' ? 'active' : ''}`} onClick={() => setTab('connections')}>
          Provider Connections ({connections.length})
        </button>
      </div>

      {tab === 'syncs' ? (
        <div className="panel">
          <div className="table-wrap">
            {syncs.length === 0 ? (
              <div className="empty-state">
                {connections.length === 0
                  ? 'Step 1: Create a Provider Connection (e.g. Webhook to http://devtarget:9090/webhook or Local .env File).'
                  : 'Create your first unlimited Secret Sync using the button above.'}
              </div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Sync Name</th>
                    <th>Source Env</th>
                    <th>Destination</th>
                    <th>Mode</th>
                    <th>Last Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {syncs.map((sy) => (
                    <tr key={sy.id}>
                      <td style={{ fontWeight: 600 }}>{sy.name}</td>
                      <td><span className="badge sky">{sy.environment_slug}</span></td>
                      <td>
                        <div className="mono" style={{ fontSize: 12 }}>{sy.connection_name}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{sy.provider}</div>
                      </td>
                      <td>
                        <span className={`badge ${sy.auto_sync ? 'jade' : ''}`}>{sy.auto_sync ? 'Auto-Sync' : 'Manual'}</span>
                      </td>
                      <td>
                        <span className={`badge ${sy.last_status === 'success' ? 'jade' : sy.last_status === 'failed' ? 'crimson' : 'amber'}`}>
                          {sy.last_status}
                        </span>
                        {sy.last_error && <div style={{ fontSize: 11, color: '#fca5a5', maxWidth: 220 }}>{sy.last_error}</div>}
                      </td>
                      <td>
                        <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                          <button className="btn btn-sm" title="Dry-run diff" onClick={() => handleDiff(sy)}>
                            <GitCompare size={13} /> Diff
                          </button>
                          <button className="btn btn-sm btn-primary" onClick={() => handleRun(sy)}>
                            <Play size={13} /> Run
                          </button>
                          <button className="btn btn-sm" title="Run history" onClick={() => handleRuns(sy)}>
                            <History size={13} />
                          </button>
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={async () => {
                              await api.deleteSync(project.id, sy.id)
                              await loadAll()
                              onRefreshOverview()
                            }}
                          >
                            <Trash2 size={13} />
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
      ) : (
        <div className="panel">
          <div className="table-wrap">
            {connections.length === 0 ? (
              <div className="empty-state">No provider connections yet. Click "New Connection" to add one.</div>
            ) : (
              <table>
                <thead>
                  <tr><th>Name</th><th>Provider</th><th>Config (Redacted)</th><th style={{ textAlign: 'right' }}>Actions</th></tr>
                </thead>
                <tbody>
                  {connections.map((c) => (
                    <tr key={c.id}>
                      <td style={{ fontWeight: 600 }}>{c.name}</td>
                      <td><span className="badge jade">{c.provider}</span></td>
                      <td><code style={{ fontSize: 11.5 }}>{JSON.stringify(c.config_preview || {})}</code></td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={async () => {
                            await api.deleteSyncConnection(project.id, c.id)
                            await loadAll()
                          }}
                        >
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
      )}

      {showConn && (
        <div className="modal-backdrop" onClick={() => setShowConn(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">New Sync Connection</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateConn}>
              <div className="form-row">
                <div>
                  <label className="field-label">Connection Name</label>
                  <input className="input" required placeholder="e.g. Local Webhook Target" value={connName} onChange={(e) => setConnName(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Provider</label>
                  <select className="select" value={connProvider} onChange={(e) => { setConnProvider(e.target.value); setConnCfg({}) }}>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>{p.name}</option>
                    ))}
                  </select>
                </div>
              </div>
              {selectedConnProviderMeta && (
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{selectedConnProviderMeta.description}</div>
              )}
              {(selectedConnProviderMeta?.connection_fields || []).map((f) => (
                <div key={f.name}>
                  <label className="field-label">{f.label}{f.required ? ' *' : ''}</label>
                  <input
                    className="input mono"
                    type={f.type === 'password' ? 'password' : 'text'}
                    required={f.required}
                    placeholder={f.placeholder || ''}
                    value={connCfg[f.name] || ''}
                    onChange={(e) => setConnCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                  />
                </div>
              ))}
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowConn(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Save Connection</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showSync && (
        <div className="modal-backdrop" onClick={() => setShowSync(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Create Unlimited Secret Sync</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateSync}>
              <div>
                <label className="field-label">Sync Name</label>
                <input className="input" required placeholder="e.g. Prod -> GitHub Actions" value={syncName} onChange={(e) => setSyncName(e.target.value)} />
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Source Environment</label>
                  <select className="select" value={syncEnv} onChange={(e) => setSyncEnv(e.target.value)}>
                    {(project.environments || []).map((e) => (
                      <option key={e.id} value={e.slug}>{e.name} ({e.slug})</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="field-label">Connection</label>
                  <select className="select" value={syncConnId} onChange={(e) => { setSyncConnId(e.target.value); setTargetCfg({}) }}>
                    {connections.map((c) => (
                      <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
                    ))}
                  </select>
                </div>
              </div>
              {(selectedSyncProviderMeta?.target_fields || []).map((f) => (
                <div key={f.name}>
                  <label className="field-label">{f.label}{f.required ? ' *' : ''}</label>
                  <input
                    className="input mono"
                    required={f.required}
                    placeholder={f.placeholder || ''}
                    value={targetCfg[f.name] || ''}
                    onChange={(e) => setTargetCfg((prev) => ({ ...prev, [f.name]: e.target.value }))}
                  />
                </div>
              ))}
              <div className="actions-row">
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={autoSync} onChange={(e) => setAutoSync(e.target.checked)} /> Auto-sync on secret change
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={deleteRemoved} onChange={(e) => setDeleteRemoved(e.target.checked)} /> Delete removed keys remotely
                </label>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowSync(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create Sync</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {diffResult && (
        <div className="modal-backdrop" onClick={() => setDiffResult(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div className="panel-title">Dry-Run Diff — {diffResult.name}</div>
              <button className="btn btn-sm" onClick={() => setDiffResult(null)}>Close</button>
            </div>
            <div className="panel-body form-grid">
              <div><span className="badge jade">Added ({diffResult.diff.added.length})</span> <code style={{ marginLeft: 8 }}>{diffResult.diff.added.join(', ') || 'none'}</code></div>
              <div><span className="badge amber">Updated ({diffResult.diff.updated.length})</span> <code style={{ marginLeft: 8 }}>{diffResult.diff.updated.join(', ') || 'none'}</code></div>
              <div><span className="badge crimson">Deleted ({diffResult.diff.deleted.length})</span> <code style={{ marginLeft: 8 }}>{diffResult.diff.deleted.join(', ') || 'none'}</code></div>
              <div><span className="badge">Unchanged ({diffResult.diff.unchanged.length})</span> <code style={{ marginLeft: 8 }}>{diffResult.diff.unchanged.join(', ') || 'none'}</code></div>
            </div>
          </div>
        </div>
      )}

      {runsModal && (
        <div className="modal-backdrop" onClick={() => setRunsModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div className="panel-title">Sync Run History — {runsModal.name}</div>
              <button className="btn btn-sm" onClick={() => setRunsModal(null)}>Close</button>
            </div>
            <div className="panel-body">
              {runsModal.runs.length === 0 ? (
                <div className="empty-state">No runs recorded yet.</div>
              ) : (
                <table>
                  <thead><tr><th>Status</th><th>Trigger</th><th>Changes</th><th>Time</th></tr></thead>
                  <tbody>
                    {runsModal.runs.map((r) => (
                      <tr key={r.id}>
                        <td><span className={`badge ${r.status === 'success' ? 'jade' : 'crimson'}`}>{r.status}</span></td>
                        <td><span className="mono">{r.trigger}</span></td>
                        <td className="mono">+{r.added_count} / ~{r.updated_count} / -{r.deleted_count}</td>
                        <td style={{ fontSize: 12, color: 'var(--text-muted)' }}>{new Date(r.started_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
