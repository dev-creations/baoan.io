import React, { useEffect, useState } from 'react'
import { Key, Link2, Settings, Unlink } from 'lucide-react'
import { api, UserProfile } from '../api'
import { ProviderIcon } from '../components/ProviderIcon'

interface Props {
  canManageSSO: boolean
  initialNotice?: string
  initialError?: string
  onProfileUpdated: (name: string) => void
  onOpenSSOConfig?: () => void
}

const PROVIDER_LABELS: Record<string, string> = {
  google: 'Google',
  github: 'GitHub',
  gitlab: 'GitLab',
  oidc: 'OIDC SSO',
}

const formatRole = (role: string) => (role ? role.charAt(0).toUpperCase() + role.slice(1) : 'Member')

export function ProfileView({
  canManageSSO,
  initialNotice,
  initialError,
  onProfileUpdated,
  onOpenSSOConfig,
}: Props) {
  const [profile, setProfile] = useState<UserProfile | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadErr, setLoadErr] = useState('')

  // Account name form
  const [name, setName] = useState('')
  const [nameBusy, setNameBusy] = useState(false)
  const [nameMsg, setNameMsg] = useState('')
  const [nameErr, setNameErr] = useState('')

  // SSO section feedback
  const [ssoMsg, setSsoMsg] = useState(initialNotice || '')
  const [ssoErr, setSsoErr] = useState(initialError || '')
  const [unlinking, setUnlinking] = useState('')

  // Password form
  const [curPw, setCurPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [pwBusy, setPwBusy] = useState(false)
  const [pwMsg, setPwMsg] = useState('')
  const [pwErr, setPwErr] = useState('')

  useEffect(() => {
    if (initialNotice) setSsoMsg(initialNotice)
    if (initialError) setSsoErr(initialError)
  }, [initialNotice, initialError])

  const load = async () => {
    setLoadErr('')
    try {
      const p = await api.getProfile()
      setProfile(p)
      setName(p.name)
    } catch (err) {
      setLoadErr((err as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const handleSaveName = async (e: React.FormEvent) => {
    e.preventDefault()
    setNameErr('')
    setNameMsg('')
    setNameBusy(true)
    try {
      const updated = await api.updateProfile({ name })
      setProfile((prev) => (prev ? { ...prev, name: updated.name } : prev))
      onProfileUpdated(updated.name)
      setNameMsg('Profile updated.')
    } catch (err) {
      setNameErr((err as Error).message)
    } finally {
      setNameBusy(false)
    }
  }

  const handleDisconnect = async (provider: string, label: string) => {
    if (!confirm(`Disconnect ${label} from your account?`)) return
    setSsoErr('')
    setSsoMsg('')
    setUnlinking(provider)
    try {
      await api.unlinkSSOIdentity(provider)
      setSsoMsg(`${label} disconnected from your account.`)
      await load()
    } catch (err) {
      setSsoErr((err as Error).message)
    } finally {
      setUnlinking('')
    }
  }

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwErr('')
    setPwMsg('')
    if (newPw !== confirmPw) {
      setPwErr('New passwords do not match.')
      return
    }
    setPwBusy(true)
    try {
      await api.changePassword({ current_password: curPw, new_password: newPw })
      setCurPw('')
      setNewPw('')
      setConfirmPw('')
      setPwMsg(
        profile?.has_password
          ? 'Password updated. All other active sessions have been signed out.'
          : 'Password set. You can now sign in with your email and password.',
      )
      await load()
    } catch (err) {
      setPwErr((err as Error).message)
    } finally {
      setPwBusy(false)
    }
  }

  if (loading) {
    return <div className="hint" style={{ padding: '24px 0' }}>Loading profile…</div>
  }

  if (loadErr || !profile) {
    return <div className="alert err">{loadErr || 'Failed to load profile.'}</div>
  }

  // Merge enabled providers with any already-linked providers (even if currently disabled)
  const providerRows: { id: string; name: string; enabled: boolean }[] = []
  const seen = new Set<string>()
  for (const p of profile.available_providers || []) {
    seen.add(p.id)
    providerRows.push({ id: p.id, name: p.name, enabled: true })
  }
  for (const id of profile.identities || []) {
    if (!seen.has(id.provider)) {
      seen.add(id.provider)
      providerRows.push({
        id: id.provider,
        name: PROVIDER_LABELS[id.provider] || id.provider,
        enabled: false,
      })
    }
  }

  const canDisconnectAny = profile.has_password || (profile.identities?.length || 0) > 1

  return (
    <div style={{ maxWidth: 760 }}>
      <div className="page-head">
        <div>
          <h1 className="page-title">Profile</h1>
          <p className="page-desc">
            Manage your account details, connected SSO login providers, and password.
          </p>
        </div>
      </div>

      <div className="form-stack" style={{ gap: 20 }}>
        {/* Account details */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Account</span>
            <span className="tag">{formatRole(profile.role)}</span>
          </div>
          <form className="card-body form-stack" onSubmit={handleSaveName}>
            {nameErr && <div className="alert err" style={{ marginBottom: 0 }}>{nameErr}</div>}
            {nameMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{nameMsg}</div>}
            <div className="form-grid-2">
              <div className="field">
                <label className="label">Full name</label>
                <input
                  className="input"
                  required
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="label">Email</label>
                <input className="input mono" value={profile.email} disabled style={{ opacity: 0.7 }} />
              </div>
            </div>
            <div className="row-between">
              <span className="hint">
                Member since {new Date(profile.created_at).toLocaleDateString()}
              </span>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={nameBusy || name.trim() === profile.name}
              >
                {nameBusy ? 'Saving…' : 'Save changes'}
              </button>
            </div>
          </form>
        </div>

        {/* Connected SSO Accounts */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Connected SSO providers</span>
            {canManageSSO && onOpenSSOConfig && (
              <button type="button" className="btn btn-sm btn-ghost" onClick={onOpenSSOConfig}>
                <Settings size={13} /> Manage providers
              </button>
            )}
          </div>
          <div className="card-body form-stack" style={{ gap: 12 }}>
            {ssoErr && <div className="alert err" style={{ marginBottom: 0 }}>{ssoErr}</div>}
            {ssoMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{ssoMsg}</div>}

            {providerRows.length === 0 ? (
              <div className="empty" style={{ padding: '28px 16px' }}>
                <div className="empty-icon"><Link2 size={18} /></div>
                <div className="empty-title">No SSO providers enabled</div>
                <p className="empty-desc">
                  Google, GitHub, GitLab, and custom OIDC sign-in can be enabled for this workspace by an organization owner or admin.
                </p>
                {canManageSSO && onOpenSSOConfig && (
                  <button type="button" className="btn" style={{ marginTop: 4 }} onClick={onOpenSSOConfig}>
                    <Settings size={14} /> Configure SSO providers
                  </button>
                )}
              </div>
            ) : (
              <div className="sso-list">
                {providerRows.map((p) => {
                  const linked = (profile.identities || []).find((i) => i.provider === p.id)
                  const handle = linked?.provider_username
                    ? `@${linked.provider_username}`
                    : linked?.provider_email || ''
                  return (
                    <div key={p.id} className="sso-row">
                      <div className="sso-row-left">
                        <div className="sso-icon-box">
                          <ProviderIcon provider={p.id} size={16} />
                        </div>
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 500, display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span>{p.name}</span>
                            {linked ? (
                              <span className="status-dot ok">Connected</span>
                            ) : (
                              <span className="hint" style={{ fontWeight: 400 }}>Not connected</span>
                            )}
                          </div>
                          {linked && (
                            <div className="hint mono" style={{ marginTop: 2 }}>
                              {handle}
                              {linked.provider_username && linked.provider_email ? ` · ${linked.provider_email}` : ''}
                            </div>
                          )}
                        </div>
                      </div>
                      <div className="row" style={{ flexWrap: 'nowrap' }}>
                        {linked ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={!canDisconnectAny || unlinking === p.id}
                            title={
                              !canDisconnectAny
                                ? 'Set a password or connect another SSO provider before disconnecting your only sign-in method.'
                                : `Disconnect ${p.name}`
                            }
                            onClick={() => handleDisconnect(p.id, p.name)}
                          >
                            <Unlink size={13} /> {unlinking === p.id ? 'Disconnecting…' : 'Disconnect'}
                          </button>
                        ) : p.enabled ? (
                          <a className="btn btn-sm" href={`/api/v1/auth/sso/${encodeURIComponent(p.id)}/link`}>
                            <Link2 size={13} /> Connect
                          </a>
                        ) : null}
                      </div>
                    </div>
                  )
                })}
                {!canDisconnectAny && (profile.identities?.length || 0) === 1 && (
                  <p className="hint" style={{ marginTop: 4 }}>
                    Set a password below or connect another SSO provider before disconnecting your only sign-in method.
                  </p>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Password management */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">{profile.has_password ? 'Password' : 'Set a password'}</span>
            {!profile.has_password && <span className="tag">SSO-only account</span>}
          </div>
          <form className="card-body form-stack" onSubmit={handlePasswordSubmit}>
            {pwErr && <div className="alert err" style={{ marginBottom: 0 }}>{pwErr}</div>}
            {pwMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{pwMsg}</div>}
            {profile.has_password && (
              <div className="field">
                <label className="label">Current password</label>
                <input
                  className="input"
                  type="password"
                  required
                  autoComplete="current-password"
                  value={curPw}
                  onChange={(e) => setCurPw(e.target.value)}
                />
              </div>
            )}
            <div className="form-grid-2">
              <div className="field">
                <label className="label">New password</label>
                <input
                  className="input"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="At least 8 characters"
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="label">Confirm new password</label>
                <input
                  className="input"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="Repeat new password"
                  value={confirmPw}
                  onChange={(e) => setConfirmPw(e.target.value)}
                />
              </div>
            </div>
            <div className="row-between">
              <span className="hint">
                {profile.has_password
                  ? 'Updating your password automatically signs out all other active sessions.'
                  : 'Setting a password lets you sign in with email and password as a backup to SSO.'}
              </span>
              <button type="submit" className="btn btn-primary" disabled={pwBusy}>
                <Key size={13} /> {pwBusy ? 'Updating…' : profile.has_password ? 'Update password' : 'Set password'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  )
}
