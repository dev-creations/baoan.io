import React, { useEffect, useState } from 'react'
import { ArrowDown, ArrowUp, Plus, RotateCcw, Trash2 } from 'lucide-react'
import { api, DefaultEnvironmentSpec, GlobalSettings } from '../api'

interface Props {
  onSettingsUpdated: (cfg: GlobalSettings) => void
}

const BUILTIN_DEFAULTS: DefaultEnvironmentSpec[] = [
  { name: 'Development', slug: 'development' },
  { name: 'Staging', slug: 'staging' },
  { name: 'Production', slug: 'production' },
]

function previewSlug(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/[_ ]+/g, '-')
    .replace(/[^a-z0-9-]+/g, '')
    .replace(/^-+|-+$/g, '')
}

export function GlobalSettingsView({ onSettingsUpdated }: Props) {
  const [envs, setEnvs] = useState<DefaultEnvironmentSpec[]>(BUILTIN_DEFAULTS)
  const [savedSnapshot, setSavedSnapshot] = useState<string>(JSON.stringify(BUILTIN_DEFAULTS))
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [newName, setNewName] = useState('')
  const [newSlug, setNewSlug] = useState('')

  useEffect(() => {
    let active = true
    setLoading(true)
    setError('')
    api
      .getGlobalSettings()
      .then((cfg) => {
        if (!active) return
        const list = cfg.default_environments?.length ? cfg.default_environments : BUILTIN_DEFAULTS
        setEnvs(list)
        setSavedSnapshot(JSON.stringify(list))
      })
      .catch((err) => {
        if (active) setError((err as Error).message)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  const isDirty = JSON.stringify(envs) !== savedSnapshot

  const handleAddEnv = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    const name = newName.trim()
    if (!name) return
    const slug = previewSlug(newSlug || name)
    if (!slug) {
      setError('Environment name must contain at least one letter or digit.')
      return
    }
    if (envs.some((item) => previewSlug(item.slug || item.name) === slug)) {
      setError(`An environment with slug "${slug}" is already in the default list.`)
      return
    }
    setEnvs((prev) => [...prev, { name, slug }])
    setNewName('')
    setNewSlug('')
  }

  const moveEnv = (index: number, delta: -1 | 1) => {
    const nextIdx = index + delta
    if (nextIdx < 0 || nextIdx >= envs.length) return
    setEnvs((prev) => {
      const copy = [...prev]
      const [moved] = copy.splice(index, 1)
      copy.splice(nextIdx, 0, moved)
      return copy
    })
  }

  const updateRow = (index: number, field: 'name' | 'slug', value: string) => {
    setEnvs((prev) => prev.map((item, idx) => (idx === index ? { ...item, [field]: value } : item)))
  }

  const removeRow = (index: number) => {
    if (envs.length <= 1) return
    setEnvs((prev) => prev.filter((_, idx) => idx !== index))
  }

  const handleSave = async () => {
    setError('')
    setNotice('')
    setSaving(true)
    try {
      const payload = envs.map((e) => ({
        name: e.name.trim(),
        slug: previewSlug(e.slug || e.name),
      }))
      const updated = await api.updateGlobalSettings({ default_environments: payload })
      setEnvs(updated.default_environments)
      setSavedSnapshot(JSON.stringify(updated.default_environments))
      onSettingsUpdated(updated)
      setNotice('Global default project environments saved.')
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div style={{ maxWidth: 820 }}>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="global-settings-heading">Global Settings</h1>
          <p className="page-desc">
            Configure organization-wide defaults applied automatically when new projects are created.
          </p>
        </div>
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="card">
        <div className="card-header">
          <div>
            <span className="card-title">Default project environments</span>
            <div className="hint" style={{ marginTop: 2 }}>
              New projects automatically start with these environments in order. Existing projects are not modified.
            </div>
          </div>
          <span className="tab-count">{envs.length}</span>
        </div>

        {loading ? (
          <div className="empty"><span className="hint">Loading settings…</span></div>
        ) : (
          <>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 48 }}>#</th>
                    <th>Name</th>
                    <th>Slug</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {envs.map((env, idx) => (
                    <tr key={`${idx}-${env.slug}`}>
                      <td className="mono hint">{idx + 1}</td>
                      <td>
                        <input
                          className="input"
                          style={{ padding: '6px 9px' }}
                          aria-label={`Environment ${idx + 1} name`}
                          value={env.name}
                          onChange={(e) => updateRow(idx, 'name', e.target.value)}
                          placeholder="e.g. QA"
                        />
                      </td>
                      <td>
                        <input
                          className="input mono"
                          style={{ padding: '6px 9px' }}
                          aria-label={`Environment ${idx + 1} slug`}
                          value={env.slug}
                          onChange={(e) => updateRow(idx, 'slug', e.target.value)}
                          placeholder={previewSlug(env.name) || 'slug'}
                        />
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon-sm"
                            title="Move up"
                            disabled={idx === 0}
                            onClick={() => moveEnv(idx, -1)}
                          >
                            <ArrowUp size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon-sm"
                            title="Move down"
                            disabled={idx === envs.length - 1}
                            onClick={() => moveEnv(idx, 1)}
                          >
                            <ArrowDown size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon-sm"
                            title="Remove environment"
                            disabled={envs.length <= 1}
                            onClick={() => removeRow(idx)}
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form
              onSubmit={handleAddEnv}
              style={{
                padding: '14px 18px',
                borderTop: '1px solid var(--border-subtle)',
                display: 'flex',
                gap: 8,
                alignItems: 'center',
                flexWrap: 'wrap',
              }}
            >
              <input
                data-testid="global-new-env-name"
                className="input"
                style={{ flex: '1 1 200px', height: 34 }}
                placeholder="New default environment (e.g. QA, Preview)"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
              <input
                data-testid="global-new-env-slug"
                className="input mono"
                style={{ flex: '0 1 180px', height: 34 }}
                placeholder={newName ? previewSlug(newName) || 'slug (optional)' : 'slug (optional)'}
                value={newSlug}
                onChange={(e) => setNewSlug(e.target.value)}
              />
              <button data-testid="global-add-env-btn" type="submit" className="btn" disabled={!newName.trim()}>
                <Plus size={14} /> Add
              </button>
            </form>

            <div className="card-footer">
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setEnvs(BUILTIN_DEFAULTS)
                  setError('')
                  setNotice('')
                }}
              >
                <RotateCcw size={13} /> Reset to defaults
              </button>
              <button
                data-testid="global-settings-save-btn"
                type="button"
                className="btn btn-primary"
                disabled={saving || !isDirty || envs.length === 0}
                onClick={handleSave}
              >
                {saving ? 'Saving…' : 'Save changes'}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
