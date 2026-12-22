import React, { useEffect, useState } from 'react'
import { Plus, Settings, Trash2 } from 'lucide-react'
import { api, Environment, Project } from '../api'
import { formatRole } from '../utils/format'
import { projectHasSyncProvider } from '../utils/projects'
import { EnvironmentSettingsDrawer } from '../components/EnvironmentSettingsDrawer'

interface Props {
  project: Project
  isOrgAdmin: boolean
  isOrgOwner: boolean
  onRefreshProjects: () => void
  onProjectDeleted: () => void
}

export function ProjectSettingsView({ project, isOrgAdmin, isOrgOwner, onRefreshProjects, onProjectDeleted }: Props) {
  const isOwner = isOrgOwner || project.project_role === 'owner'
  const isAdmin = isOwner || isOrgAdmin || project.project_role === 'admin'
  const hasCoolifySync = projectHasSyncProvider(project, 'coolify')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [editProjName, setEditProjName] = useState(project.name)
  const [editProjDesc, setEditProjDesc] = useState(project.description || '')
  const [savingProj, setSavingProj] = useState(false)
  const [editingEnv, setEditingEnv] = useState<Environment | null>(null)
  const [showAddEnv, setShowAddEnv] = useState(false)
  const [newEnvName, setNewEnvName] = useState('')
  const [newEnvSlug, setNewEnvSlug] = useState('')
  const [creatingEnv, setCreatingEnv] = useState(false)

  useEffect(() => {
    setEditProjName(project.name)
    setEditProjDesc(project.description || '')
    setEditingEnv(null)
    setShowAddEnv(false)
    setNewEnvName('')
    setNewEnvSlug('')
    setError('')
    setNotice('')
  }, [project.id, project.name, project.description])

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="settings-heading">Settings</h1>
          <p className="page-desc">Configure project details, environments, and deletion controls for {project.name}.</p>
        </div>
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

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
              <div className="row" style={{ gap: 8 }}>
                <span className="card-title">Environments</span>
                <span className="tab-count">{(project.environments || []).length}</span>
              </div>
              {!showAddEnv && (
                <button
                  data-testid="settings-add-env-btn"
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setError('')
                    setNotice('')
                    setNewEnvName('')
                    setNewEnvSlug('')
                    setShowAddEnv(true)
                  }}
                >
                  <Plus size={13} /> Add environment
                </button>
              )}
            </div>
            {showAddEnv && (
              <form
                style={{
                  padding: '12px 18px',
                  borderBottom: '1px solid var(--border-subtle)',
                  display: 'flex',
                  gap: 8,
                  alignItems: 'center',
                  flexWrap: 'wrap',
                }}
                onSubmit={async (e) => {
                  e.preventDefault()
                  setError('')
                  setNotice('')
                  setCreatingEnv(true)
                  try {
                    const created = await api.createEnvironment(project.id, {
                      name: newEnvName.trim(),
                      slug: newEnvSlug.trim() || undefined,
                    })
                    setShowAddEnv(false)
                    setNewEnvName('')
                    setNewEnvSlug('')
                    setNotice(`Environment "${created.name}" created.`)
                    onRefreshProjects()
                  } catch (err) {
                    setError((err as Error).message)
                  } finally {
                    setCreatingEnv(false)
                  }
                }}
              >
                <input
                  data-testid="settings-new-env-name"
                  className="input"
                  style={{ flex: '1 1 200px', height: 34 }}
                  required
                  autoFocus
                  placeholder="Environment name (e.g. QA, Preview)"
                  value={newEnvName}
                  onChange={(e) => setNewEnvName(e.target.value)}
                />
                <input
                  data-testid="settings-new-env-slug"
                  className="input mono"
                  style={{ flex: '0 1 170px', height: 34 }}
                  placeholder="slug (optional)"
                  value={newEnvSlug}
                  onChange={(e) => setNewEnvSlug(e.target.value)}
                />
                <button data-testid="settings-new-env-submit" type="submit" className="btn btn-sm btn-primary" disabled={creatingEnv || !newEnvName.trim()}>
                  {creatingEnv ? 'Adding…' : 'Add'}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setShowAddEnv(false)}>
                  Cancel
                </button>
              </form>
            )}
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Slug</th>
                    {hasCoolifySync && <th>Coolify targets</th>}
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(project.environments || []).map((env) => {
                    const targets = env.coolify_targets || []
                    return (
                      <tr key={env.id}>
                        <td style={{ fontWeight: 500 }}>{env.name}</td>
                        <td className="mono hint">{env.slug}</td>
                        {hasCoolifySync && (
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
                        )}
                        <td style={{ textAlign: 'right' }}>
                          <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                            <button
                              className="btn btn-sm"
                              data-testid={`env-configure-btn-${env.slug}`}
                              title={hasCoolifySync ? 'Configure environment & Coolify targets' : 'Edit environment settings'}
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

      {editingEnv && (
        <EnvironmentSettingsDrawer
          projectId={project.id}
          environment={editingEnv}
          canEdit={isAdmin}
          showCoolifyTargets={hasCoolifySync}
          onClose={() => setEditingEnv(null)}
          onSaved={(updated) => {
            setEditingEnv(null)
            setNotice(`Environment "${updated.name}" updated.`)
            onRefreshProjects()
          }}
        />
      )}
    </div>
  )
}
