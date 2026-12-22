import React, { useEffect, useMemo, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { api, CoolifyEnvTarget, Environment } from '../api'
import { hasUnsavedChanges, snapshotFormState } from '../utils/dirty'
import { Drawer } from './Drawer'

interface Props {
  projectId: string
  environment: Environment
  canEdit: boolean
  showCoolifyTargets?: boolean
  onClose: () => void
  onSaved: (env: Environment) => void
}

export function EnvironmentSettingsDrawer({
  projectId,
  environment,
  canEdit,
  showCoolifyTargets = false,
  onClose,
  onSaved,
}: Props) {
  const [name, setName] = useState(environment.name)
  const [targets, setTargets] = useState<CoolifyEnvTarget[]>(
    (environment.coolify_targets || []).map((t) => ({
      label: t.label || '',
      resource_type: t.resource_type === 'service' ? 'service' : 'application',
      resource_uuid: t.resource_uuid || '',
      is_preview: !!t.is_preview,
    })),
  )
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    setName(environment.name)
    setTargets(
      (environment.coolify_targets || []).map((t) => ({
        label: t.label || '',
        resource_type: t.resource_type === 'service' ? 'service' : 'application',
        resource_uuid: t.resource_uuid || '',
        is_preview: !!t.is_preview,
      })),
    )
    setErr('')
  }, [environment])

  const addTarget = () => {
    setTargets((prev) => [
      ...prev,
      { label: '', resource_type: 'application', resource_uuid: '', is_preview: false },
    ])
  }

  const updateTarget = (index: number, patch: Partial<CoolifyEnvTarget>) => {
    setTargets((prev) => prev.map((t, i) => (i === index ? { ...t, ...patch } : t)))
  }

  const removeTarget = (index: number) => {
    setTargets((prev) => prev.filter((_, i) => i !== index))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canEdit) return
    setErr('')
    setSaving(true)
    try {
      const payload: { name: string; coolify_targets?: CoolifyEnvTarget[] } = {
        name: name.trim(),
      }
      if (showCoolifyTargets) {
        payload.coolify_targets = targets.map((t) => ({
          label: (t.label || '').trim(),
          resource_type: t.resource_type === 'service' ? 'service' : 'application',
          resource_uuid: t.resource_uuid.trim(),
          is_preview: !!t.is_preview,
        }))
      }
      const updated = await api.updateEnvironment(projectId, environment.id, payload)
      onSaved(updated)
    } catch (e2) {
      setErr((e2 as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const initialTargets = useMemo<CoolifyEnvTarget[]>(
    () =>
      (environment.coolify_targets || []).map((t) => ({
        label: t.label || '',
        resource_type: t.resource_type === 'service' ? 'service' : 'application',
        resource_uuid: t.resource_uuid || '',
        is_preview: !!t.is_preview,
      })),
    [environment],
  )
  const initialSnap = useMemo(
    () =>
      snapshotFormState(
        showCoolifyTargets ? { name: environment.name, targets: initialTargets } : { name: environment.name },
      ),
    [environment.name, initialTargets, showCoolifyTargets],
  )
  const isDirty =
    canEdit && hasUnsavedChanges(initialSnap, showCoolifyTargets ? { name, targets } : { name })

  return (
    <Drawer
      title={`Environment settings — ${environment.name}`}
      dirty={isDirty}
      saving={saving}
      onClose={onClose}
    >
      {({ requestClose }) => (
        <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSubmit}>
          <div className="drawer-body form-stack">
            {err && <div className="alert err" style={{ marginBottom: 0 }}>{err}</div>}

            <div className="form-grid-2">
              <div className="field">
                <label className="label">Environment name</label>
                <input
                  data-testid="env-settings-name"
                  className="input"
                  required
                  disabled={!canEdit}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="label">Slug</label>
                <input className="input mono" value={environment.slug} disabled style={{ opacity: 0.7 }} />
              </div>
            </div>

            {showCoolifyTargets && (
              <>
                <div className="divider" />

                <div className="row-between">
                  <div>
                    <div style={{ fontWeight: 500, fontSize: 13.5 }}>Coolify targets</div>
                    <div className="hint" style={{ marginTop: 2 }}>
                      Map this environment to one or more Coolify Applications or Services. Any Coolify sync using a shared Team Token automatically pulls these UUIDs.
                    </div>
                  </div>
                  {canEdit && (
                    <button
                      type="button"
                      data-testid="env-add-coolify-target-btn"
                      className="btn btn-sm"
                      onClick={addTarget}
                    >
                      <Plus size={12} /> Add target
                    </button>
                  )}
                </div>

                {targets.length === 0 ? (
                  <div className="rule-box">
                    <div className="hint">
                      No Coolify applications or services linked to <strong>{environment.name}</strong> yet.
                      {canEdit && ' Click "Add target" to link a Coolify Application or Service UUID.'}
                    </div>
                  </div>
                ) : (
                  <div className="form-stack" style={{ gap: 12 }}>
                    {targets.map((t, idx) => (
                      <div key={idx} className="rule-box" data-testid={`env-coolify-target-${idx}`}>
                        <div className="row-between">
                          <span className="label" style={{ marginBottom: 0 }}>Target #{idx + 1}</span>
                          {canEdit && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-icon-sm"
                              title="Remove target"
                              onClick={() => removeTarget(idx)}
                            >
                              <Trash2 size={13} />
                            </button>
                          )}
                        </div>

                        <div className="form-grid-2">
                          <div className="field">
                            <label className="label">Resource UUID</label>
                            <input
                              data-testid={`env-coolify-uuid-${idx}`}
                              className="input mono"
                              required
                              disabled={!canEdit}
                              placeholder="e.g. z8k4o0g8k08g..."
                              value={t.resource_uuid}
                              onChange={(e) => updateTarget(idx, { resource_uuid: e.target.value })}
                            />
                          </div>
                          <div className="field">
                            <label className="label">Resource type</label>
                            <select
                              data-testid={`env-coolify-type-${idx}`}
                              className="select-clean"
                              disabled={!canEdit}
                              value={t.resource_type}
                              onChange={(e) =>
                                updateTarget(idx, {
                                  resource_type: e.target.value === 'service' ? 'service' : 'application',
                                })
                              }
                            >
                              <option value="application">Application</option>
                              <option value="service">Service (Docker Compose)</option>
                            </select>
                          </div>
                        </div>

                        <div className="form-grid-2">
                          <div className="field">
                            <label className="label">Label <span className="hint">(optional)</span></label>
                            <input
                              data-testid={`env-coolify-label-${idx}`}
                              className="input"
                              disabled={!canEdit}
                              placeholder="e.g. API, Worker, Frontend"
                              value={t.label || ''}
                              onChange={(e) => updateTarget(idx, { label: e.target.value })}
                            />
                          </div>
                          <div className="field" style={{ justifyContent: 'flex-end' }}>
                            <label className="checkbox-row" style={{ marginTop: 18 }}>
                              <input
                                type="checkbox"
                                disabled={!canEdit}
                                checked={!!t.is_preview}
                                onChange={(e) => updateTarget(idx, { is_preview: e.target.checked })}
                              />
                              Preview deployments scope
                            </label>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>

          <div className="drawer-foot">
            <button type="button" className="btn" onClick={requestClose}>
              {canEdit ? 'Cancel' : 'Close'}
            </button>
            {canEdit && (
              <button type="submit" data-testid="env-settings-save-btn" className="btn btn-primary" disabled={saving}>
                {saving ? 'Saving…' : 'Save environment'}
              </button>
            )}
          </div>
        </form>
      )}
    </Drawer>
  )
}
