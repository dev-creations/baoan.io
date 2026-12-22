import React, { useEffect, useState } from 'react'
import { ArrowDown, ArrowUp, Lock, Plus, RotateCcw, Settings, ShieldCheck, Trash2 } from 'lucide-react'
import { api, DefaultEnvironmentSpec, GlobalSettings, SSOPolicy, SSORoleMapping } from '../api'

interface Props {
  isOrgOwner?: boolean
  onSettingsUpdated: (cfg: GlobalSettings) => void
  onSSOPolicyUpdated?: (pol: SSOPolicy) => void
  onOpenSSOProviders?: () => void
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

export function GlobalSettingsView({
  isOrgOwner = false,
  onSettingsUpdated,
  onSSOPolicyUpdated,
  onOpenSSOProviders,
}: Props) {
  const [envs, setEnvs] = useState<DefaultEnvironmentSpec[]>(BUILTIN_DEFAULTS)
  const [savedSnapshot, setSavedSnapshot] = useState<string>(JSON.stringify(BUILTIN_DEFAULTS))
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [newName, setNewName] = useState('')
  const [newSlug, setNewSlug] = useState('')

  // Enterprise SSO Policy state
  const [ssoPolicy, setSsoPolicy] = useState<SSOPolicy | null>(null)
  const [enabledSSOProviders, setEnabledSSOProviders] = useState(0)
  const [disableLocalReg, setDisableLocalReg] = useState(false)
  const [enforceSSO, setEnforceSSO] = useState(false)
  const [enforceSSOAllowOwner, setEnforceSSOAllowOwner] = useState(true)
  const [autoProvision, setAutoProvision] = useState(true)
  const [domainsText, setDomainsText] = useState('')
  const [roleMappings, setRoleMappings] = useState<SSORoleMapping[]>([])
  const [newClaimVal, setNewClaimVal] = useState('')
  const [newClaimRole, setNewClaimRole] = useState<'owner' | 'admin' | 'member'>('member')
  const [savedPolicySnap, setSavedPolicySnap] = useState('')
  const [policySaving, setPolicySaving] = useState(false)
  const [policyErr, setPolicyErr] = useState('')
  const [policyNotice, setPolicyNotice] = useState('')

  const buildPolicySnapshot = (
    dLocal: boolean,
    enf: boolean,
    allowOwn: boolean,
    autoProv: boolean,
    doms: string,
    maps: SSORoleMapping[],
  ) => JSON.stringify({ dLocal, enf, allowOwn, autoProv, doms: doms.trim(), maps })

  useEffect(() => {
    let active = true
    setLoading(true)
    setError('')
    Promise.all([
      api.getGlobalSettings(),
      api.getSSOPolicy().catch(() => null),
      api.listSSOProviders().catch(() => []),
    ])
      .then(([cfg, pol, provs]) => {
        if (!active) return
        const list = cfg.default_environments?.length ? cfg.default_environments : BUILTIN_DEFAULTS
        setEnvs(list)
        setSavedSnapshot(JSON.stringify(list))

        setEnabledSSOProviders((provs || []).filter((p) => p.enabled).length)
        if (pol) {
          setSsoPolicy(pol)
          const doms = (pol.sso_allowed_domains || []).join(', ')
          const maps = pol.sso_role_mappings || []
          setDisableLocalReg(pol.disable_local_registration)
          setEnforceSSO(pol.enforce_sso)
          setEnforceSSOAllowOwner(pol.enforce_sso_allow_owner)
          setAutoProvision(pol.sso_auto_provision)
          setDomainsText(doms)
          setRoleMappings(maps)
          setSavedPolicySnap(
            buildPolicySnapshot(
              pol.disable_local_registration,
              pol.enforce_sso,
              pol.enforce_sso_allow_owner,
              pol.sso_auto_provision,
              doms,
              maps,
            ),
          )
        }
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
  const isPolicyDirty =
    ssoPolicy !== null &&
    buildPolicySnapshot(
      disableLocalReg,
      enforceSSO,
      enforceSSOAllowOwner,
      autoProvision,
      domainsText,
      roleMappings,
    ) !== savedPolicySnap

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

  const handleAddMapping = (e: React.FormEvent) => {
    e.preventDefault()
    setPolicyErr('')
    const val = newClaimVal.trim()
    if (!val) return
    if (roleMappings.some((m) => m.claim_value.toLowerCase() === val.toLowerCase())) {
      setPolicyErr(`A role mapping for "${val}" already exists.`)
      return
    }
    setRoleMappings((prev) => [...prev, { claim_value: val, role: newClaimRole }])
    setNewClaimVal('')
    setNewClaimRole('member')
  }

  const handleSavePolicy = async () => {
    setPolicyErr('')
    setPolicyNotice('')
    setPolicySaving(true)
    try {
      const allowedDomains = domainsText
        .split(/[\n,]+/)
        .map((d) => d.trim())
        .filter(Boolean)
      const updated = await api.updateSSOPolicy({
        disable_local_registration: disableLocalReg,
        enforce_sso: enforceSSO,
        enforce_sso_allow_owner: enforceSSOAllowOwner,
        sso_auto_provision: autoProvision,
        sso_allowed_domains: allowedDomains,
        sso_role_mappings: roleMappings,
      })
      const doms = (updated.sso_allowed_domains || []).join(', ')
      const maps = updated.sso_role_mappings || []
      setSsoPolicy(updated)
      setDisableLocalReg(updated.disable_local_registration)
      setEnforceSSO(updated.enforce_sso)
      setEnforceSSOAllowOwner(updated.enforce_sso_allow_owner)
      setAutoProvision(updated.sso_auto_provision)
      setDomainsText(doms)
      setRoleMappings(maps)
      setSavedPolicySnap(
        buildPolicySnapshot(
          updated.disable_local_registration,
          updated.enforce_sso,
          updated.enforce_sso_allow_owner,
          updated.sso_auto_provision,
          doms,
          maps,
        ),
      )
      onSSOPolicyUpdated?.(updated)
      setPolicyNotice('Authentication & SSO policy saved.')
    } catch (err) {
      setPolicyErr((err as Error).message)
    } finally {
      setPolicySaving(false)
    }
  }

  const locks = ssoPolicy?.locks || { disable_local_registration_env: false, enforce_sso_env: false }

  return (
    <div style={{ maxWidth: 820 }} className="form-stack">
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="global-settings-heading">Global Settings</h1>
          <p className="page-desc">
            Configure organization-wide project defaults and enterprise authentication policies.
          </p>
        </div>
      </div>

      {error && <div className="alert err" style={{ marginBottom: 0 }}>{error}</div>}
      {notice && <div className="alert ok" style={{ marginBottom: 0 }}>{notice}</div>}

      {/* Default project environments */}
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

      {/* Authentication & Enterprise SSO Policy */}
      {!loading && ssoPolicy && (
        <div className="card" data-testid="sso-policy-card">
          <div className="card-header">
            <div className="row" style={{ gap: 8 }}>
              <ShieldCheck size={15} style={{ color: 'var(--accent-text)' }} />
              <div>
                <span className="card-title">Authentication &amp; SSO Policy</span>
                <div className="hint" style={{ marginTop: 2 }}>
                  Control password sign-in enforcement, allowed email domains, just-in-time provisioning, and Entra ID / OIDC role mapping.
                </div>
              </div>
            </div>
            {onOpenSSOProviders && (
              <button type="button" className="btn btn-sm btn-ghost" onClick={onOpenSSOProviders}>
                <Settings size={13} /> SSO Providers ({enabledSSOProviders})
              </button>
            )}
          </div>

          <div className="card-body form-stack" style={{ gap: 16 }}>
            {policyErr && <div className="alert err" style={{ marginBottom: 0 }}>{policyErr}</div>}
            {policyNotice && <div className="alert ok" style={{ marginBottom: 0 }}>{policyNotice}</div>}

            {/* Disable local password registration */}
            <div
              className="rule-box"
              style={locks.disable_local_registration_env ? { opacity: 0.72 } : undefined}
            >
              <label
                className="checkbox-row"
                style={{ cursor: locks.disable_local_registration_env || enforceSSO ? 'not-allowed' : 'pointer' }}
              >
                <input
                  type="checkbox"
                  data-testid="sso-policy-disable-local-reg"
                  checked={disableLocalReg || enforceSSO || locks.disable_local_registration_env}
                  disabled={locks.disable_local_registration_env || enforceSSO}
                  onChange={(e) => setDisableLocalReg(e.target.checked)}
                />
                <span style={{ fontWeight: 500 }}>Disable local password registration</span>
                {locks.disable_local_registration_env && (
                  <span className="tag" data-testid="env-lock-disable-local-reg" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <Lock size={10} /> Locked via env
                  </span>
                )}
              </label>
              <div className="hint" style={{ paddingLeft: 24 }}>
                {locks.disable_local_registration_env ? (
                  <>
                    Managed and locked by environment variable <code className="mono">BAOAN_DISABLE_LOCAL_REGISTRATION=true</code>.
                  </>
                ) : (
                  'Require new users to onboard via a configured SSO provider when accepting invitations or initializing the workspace.'
                )}
              </div>
            </div>

            {/* Enforce SSO */}
            <div
              className="rule-box"
              style={locks.enforce_sso_env ? { opacity: 0.72 } : undefined}
            >
              <label
                className="checkbox-row"
                style={{
                  cursor: locks.enforce_sso_env || (!enforceSSO && enabledSSOProviders === 0) ? 'not-allowed' : 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  data-testid="sso-policy-enforce-sso"
                  checked={enforceSSO || locks.enforce_sso_env}
                  disabled={locks.enforce_sso_env || (!enforceSSO && enabledSSOProviders === 0)}
                  onChange={(e) => setEnforceSSO(e.target.checked)}
                />
                <span style={{ fontWeight: 500 }}>Enforce SSO for sign-in</span>
                {locks.enforce_sso_env && (
                  <span className="tag" data-testid="env-lock-enforce-sso" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <Lock size={10} /> Locked via env
                  </span>
                )}
              </label>
              <div className="hint" style={{ paddingLeft: 24 }}>
                {locks.enforce_sso_env ? (
                  <>
                    Managed and locked by environment variable <code className="mono">BAOAN_ENFORCE_SSO=true</code>.
                  </>
                ) : enabledSSOProviders === 0 && !enforceSSO ? (
                  'Enable at least one SSO provider (Google, Microsoft Entra ID, GitHub, GitLab, or Custom OIDC) before enforcing SSO.'
                ) : (
                  'Disable email & password sign-in and password resets so all members authenticate exclusively through your identity provider.'
                )}
              </div>

              {(enforceSSO || locks.enforce_sso_env) && (
                <label className="checkbox-row" style={{ paddingLeft: 24, marginTop: 6 }}>
                  <input
                    type="checkbox"
                    data-testid="sso-policy-allow-owner"
                    checked={enforceSSOAllowOwner}
                    onChange={(e) => setEnforceSSOAllowOwner(e.target.checked)}
                  />
                  <span>
                    Allow organization owners break-glass password sign-in{' '}
                    <span className="hint">(recommended to prevent IdP outage lockouts)</span>
                  </span>
                </label>
              )}
            </div>

            {/* JIT Auto-Provisioning */}
            <div className="rule-box">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  data-testid="sso-policy-auto-provision"
                  checked={autoProvision}
                  onChange={(e) => setAutoProvision(e.target.checked)}
                />
                <span style={{ fontWeight: 500 }}>Automatic SSO account provisioning (JIT)</span>
              </label>
              <div className="hint" style={{ paddingLeft: 24 }}>
                When enabled, verified SSO users are provisioned automatically on first sign-in. Disable to require an explicit admin invitation first.
              </div>
            </div>

            {/* Allowed email domains */}
            <div className="field">
              <label className="label">
                Allowed SSO email domains <span className="hint">(optional, comma-separated)</span>
              </label>
              <input
                data-testid="sso-policy-domains-input"
                className="input mono"
                placeholder="contoso.com, subsidiary.de"
                value={domainsText}
                onChange={(e) => setDomainsText(e.target.value)}
              />
              <span className="hint">
                Restrict SSO sign-in and account linking to verified email addresses on these domains. Leave blank to allow any domain.
              </span>
            </div>

            {/* SSO Role / Group Mapping */}
            <div className="field">
              <label className="label">
                SSO role &amp; group mappings <span className="hint">(Microsoft Entra ID App Roles / OIDC roles &amp; groups claims)</span>
              </label>
              {roleMappings.length > 0 && (
                <div className="table-scroll" style={{ border: '1px solid var(--border-subtle)', borderRadius: 8 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>IdP role or group claim</th>
                        <th style={{ width: 150 }}>Baoan role</th>
                        <th style={{ width: 64, textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {roleMappings.map((m, idx) => {
                        const restricted = !isOrgOwner && (m.role === 'owner' || m.role === 'admin')
                        return (
                          <tr key={`${m.claim_value}-${idx}`}>
                            <td className="mono">{m.claim_value}</td>
                            <td>
                              <select
                                className="select-clean"
                                style={{ height: 30, fontSize: 12.5 }}
                                value={m.role}
                                disabled={restricted}
                                onChange={(e) => {
                                  const nextRole = e.target.value as 'owner' | 'admin' | 'member'
                                  setRoleMappings((prev) =>
                                    prev.map((item, i) => (i === idx ? { ...item, role: nextRole } : item)),
                                  )
                                }}
                              >
                                <option value="member">Member</option>
                                {(isOrgOwner || m.role === 'admin') && <option value="admin">Admin</option>}
                                {(isOrgOwner || m.role === 'owner') && <option value="owner">Owner</option>}
                              </select>
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              <button
                                type="button"
                                className="btn btn-ghost btn-icon-sm"
                                title={restricted ? 'Only organization owners can remove admin/owner mappings' : 'Remove mapping'}
                                disabled={restricted}
                                onClick={() => setRoleMappings((prev) => prev.filter((_, i) => i !== idx))}
                              >
                                <Trash2 size={14} />
                              </button>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              <form onSubmit={handleAddMapping} className="row" style={{ gap: 8, marginTop: 6 }}>
                <input
                  data-testid="sso-policy-mapping-claim"
                  className="input mono"
                  style={{ flex: '1 1 240px', height: 34 }}
                  placeholder="e.g. baoan.admin or Entra group object ID"
                  value={newClaimVal}
                  onChange={(e) => setNewClaimVal(e.target.value)}
                />
                <select
                  data-testid="sso-policy-mapping-role"
                  className="select-clean"
                  style={{ width: 130, height: 34 }}
                  value={newClaimRole}
                  onChange={(e) => setNewClaimRole(e.target.value as 'owner' | 'admin' | 'member')}
                >
                  <option value="member">Member</option>
                  {isOrgOwner && <option value="admin">Admin</option>}
                  {isOrgOwner && <option value="owner">Owner</option>}
                </select>
                <button data-testid="sso-policy-mapping-add-btn" type="submit" className="btn" disabled={!newClaimVal.trim()}>
                  <Plus size={14} /> Add mapping
                </button>
              </form>
              <span className="hint">
                Matched claims automatically assign the highest matching Baoan role on sign-in (last organization owner is always protected).
                {!isOrgOwner && ' Only organization owners can map Admin or Owner roles.'}
              </span>
            </div>
          </div>

          <div className="card-footer">
            <span className="hint">
              {locks.disable_local_registration_env || locks.enforce_sso_env
                ? 'Options marked "Locked via env" are enforced at startup and cannot be relaxed in the UI.'
                : 'Changes take effect immediately on the next sign-in.'}
            </span>
            <button
              data-testid="sso-policy-save-btn"
              type="button"
              className="btn btn-primary"
              disabled={policySaving || !isPolicyDirty}
              onClick={handleSavePolicy}
            >
              {policySaving ? 'Saving…' : 'Save SSO policy'}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
