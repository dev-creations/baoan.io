import React, { useEffect, useState } from 'react'
import { Check, Copy, Key, Link2, LogOut, Monitor, RefreshCw, Settings, ShieldCheck, ShieldOff, Unlink } from 'lucide-react'
import { api, TOTPSetupResponse, UserProfile, UserSession } from '../api'
import { ProviderIcon } from '../components/ProviderIcon'

interface Props {
  canManageSSO: boolean
  initialNotice?: string
  initialError?: string
  onProfileUpdated: (name: string) => void
  onOpenSSOConfig?: () => void
  onSignedOut?: () => void
}

const PROVIDER_LABELS: Record<string, string> = {
  google: 'Google',
  github: 'GitHub',
  gitlab: 'GitLab',
  oidc: 'OIDC SSO',
}

const formatRole = (role: string) => (role ? role.charAt(0).toUpperCase() + role.slice(1) : 'Member')

function summarizeUserAgent(ua: string): string {
  if (!ua) return 'Browser session'
  const lower = ua.toLowerCase()
  let browser = 'Browser'
  if (lower.includes('edg/')) browser = 'Edge'
  else if (lower.includes('firefox/')) browser = 'Firefox'
  else if (lower.includes('chrome/') && !lower.includes('edg/')) browser = 'Chrome'
  else if (lower.includes('safari/') && !lower.includes('chrome/')) browser = 'Safari'
  else if (lower.includes('curl') || lower.includes('go-http-client')) browser = 'API / CLI client'

  let os = ''
  if (lower.includes('windows')) os = 'Windows'
  else if (lower.includes('mac os') || lower.includes('macintosh')) os = 'macOS'
  else if (lower.includes('linux')) os = 'Linux'
  else if (lower.includes('iphone') || lower.includes('ipad')) os = 'iOS'
  else if (lower.includes('android')) os = 'Android'

  return os ? `${browser} · ${os}` : browser
}

export function ProfileView({
  canManageSSO,
  initialNotice,
  initialError,
  onProfileUpdated,
  onOpenSSOConfig,
  onSignedOut,
}: Props) {
  const [profile, setProfile] = useState<UserProfile | null>(null)
  const [sessions, setSessions] = useState<UserSession[]>([])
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

  // 2FA / TOTP section
  const [totpSetup, setTotpSetup] = useState<TOTPSetupResponse | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [totpBusy, setTotpBusy] = useState(false)
  const [totpMsg, setTotpMsg] = useState('')
  const [totpErr, setTotpErr] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [copiedKey, setCopiedKey] = useState('')
  const [showDisable2FA, setShowDisable2FA] = useState(false)
  const [disablePw, setDisablePw] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [showRegenCodes, setShowRegenCodes] = useState(false)
  const [regenCode, setRegenCode] = useState('')

  // Sessions section
  const [sessMsg, setSessMsg] = useState('')
  const [sessErr, setSessErr] = useState('')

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
      const [p, sess] = await Promise.all([api.getProfile(), api.listSessions()])
      setProfile(p)
      setName(p.name)
      setSessions(sess)
    } catch (err) {
      setLoadErr((err as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedKey(id)
    setTimeout(() => setCopiedKey(''), 1500)
  }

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

  const handleStartTOTP = async () => {
    setTotpErr('')
    setTotpMsg('')
    setTotpBusy(true)
    try {
      const res = await api.beginTOTPSetup()
      setTotpSetup(res)
      setTotpCode('')
    } catch (err) {
      setTotpErr((err as Error).message)
    } finally {
      setTotpBusy(false)
    }
  }

  const handleEnableTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    setTotpErr('')
    setTotpBusy(true)
    try {
      const res = await api.enableTOTP(totpCode)
      setRecoveryCodes(res.recovery_codes)
      setTotpSetup(null)
      setTotpCode('')
      setTotpMsg('Two-factor authentication is now enabled. Store your recovery codes in a safe place.')
      await load()
    } catch (err) {
      setTotpErr((err as Error).message)
    } finally {
      setTotpBusy(false)
    }
  }

  const handleDisableTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    setTotpErr('')
    setTotpBusy(true)
    try {
      await api.disableTOTP({ password: disablePw, code: disableCode })
      setShowDisable2FA(false)
      setDisablePw('')
      setDisableCode('')
      setRecoveryCodes([])
      setTotpMsg('Two-factor authentication has been disabled.')
      await load()
    } catch (err) {
      setTotpErr((err as Error).message)
    } finally {
      setTotpBusy(false)
    }
  }

  const handleRegenRecovery = async (e: React.FormEvent) => {
    e.preventDefault()
    setTotpErr('')
    setTotpBusy(true)
    try {
      const res = await api.regenerateRecoveryCodes(regenCode)
      setRecoveryCodes(res.recovery_codes)
      setShowRegenCodes(false)
      setRegenCode('')
      setTotpMsg('New recovery codes generated. Previous recovery codes are no longer valid.')
      await load()
    } catch (err) {
      setTotpErr((err as Error).message)
    } finally {
      setTotpBusy(false)
    }
  }

  const handleRevokeSession = async (s: UserSession) => {
    setSessErr('')
    setSessMsg('')
    try {
      const res = await api.revokeSession(s.id)
      if (res.was_current && onSignedOut) {
        onSignedOut()
        return
      }
      setSessMsg('Session signed out.')
      await load()
    } catch (err) {
      setSessErr((err as Error).message)
    }
  }

  const handleRevokeOthers = async () => {
    setSessErr('')
    setSessMsg('')
    try {
      const res = await api.revokeOtherSessions()
      setSessMsg(`Signed out ${res.revoked_count} other session(s).`)
      await load()
    } catch (err) {
      setSessErr((err as Error).message)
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
  const otherSessionCount = sessions.filter((s) => !s.current).length

  return (
    <div style={{ maxWidth: 780 }}>
      <div className="page-head">
        <div>
          <h1 className="page-title">Profile</h1>
          <p className="page-desc">
            Manage your account details, connected SSO login providers, two-factor authentication, active sessions, and password.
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

        {/* Two-Factor Authentication (TOTP) */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Two-factor authentication (2FA)</span>
            <span className={`status-dot ${profile.totp_enabled ? 'ok' : ''}`}>
              {profile.totp_enabled ? 'Enabled' : 'Not enabled'}
            </span>
          </div>
          <div className="card-body form-stack">
            {totpErr && <div className="alert err" style={{ marginBottom: 0 }}>{totpErr}</div>}
            {totpMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{totpMsg}</div>}

            {recoveryCodes.length > 0 && (
              <div className="rule-box">
                <div className="row-between">
                  <span style={{ fontWeight: 500 }}>One-time recovery codes</span>
                  <div className="row">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => copyText('recovery-codes', recoveryCodes.join('\n'))}
                    >
                      {copiedKey === 'recovery-codes' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'recovery-codes' ? 'Copied' : 'Copy all'}
                    </button>
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => setRecoveryCodes([])}>
                      Done
                    </button>
                  </div>
                </div>
                <p className="hint">Save these codes in a secure password manager — they will not be shown again.</p>
                <div className="recovery-grid">
                  {recoveryCodes.map((c) => (
                    <div key={c} className="code-box" style={{ padding: '6px 10px', textAlign: 'center' }}>{c}</div>
                  ))}
                </div>
              </div>
            )}

            {!profile.totp_enabled && !totpSetup && (
              <div className="row-between">
                <div>
                  <div style={{ fontWeight: 500 }}>Authenticator app (TOTP)</div>
                  <div className="hint">
                    Require a 6-digit code from 1Password, Bitwarden, Google Authenticator, or Authy when signing in with your password.
                  </div>
                </div>
                <button type="button" className="btn btn-primary" disabled={totpBusy} onClick={handleStartTOTP}>
                  <ShieldCheck size={14} /> Enable 2FA
                </button>
              </div>
            )}

            {!profile.totp_enabled && totpSetup && (
              <form className="form-stack" onSubmit={handleEnableTOTP}>
                <div className="totp-setup-grid">
                  <div className="qr-frame">
                    <img
                      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpSetup.qr_svg)}`}
                      alt="Authenticator QR code"
                      width={164}
                      height={164}
                    />
                  </div>
                  <div className="form-stack" style={{ flex: 1, minWidth: 220 }}>
                    <div>
                      <div style={{ fontWeight: 500 }}>1. Scan the QR code</div>
                      <p className="hint" style={{ marginTop: 2 }}>
                        Scan with your authenticator app or enter the setup key manually:
                      </p>
                    </div>
                    <div className="row" style={{ gap: 6 }}>
                      <div className="code-box" style={{ padding: '6px 10px', flex: 1 }}>{totpSetup.secret}</div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => copyText('totp-secret', totpSetup.secret)}
                      >
                        {copiedKey === 'totp-secret' ? <Check size={12} /> : <Copy size={12} />}
                      </button>
                    </div>
                    <div className="field">
                      <label className="label">2. Enter the 6-digit code to verify</label>
                      <input
                        className="input mono"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        required
                        placeholder="123456"
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                      />
                    </div>
                    <div className="row">
                      <button type="submit" className="btn btn-primary" disabled={totpBusy}>
                        {totpBusy ? 'Verifying…' : 'Verify & enable 2FA'}
                      </button>
                      <button type="button" className="btn" onClick={() => { setTotpSetup(null); setTotpErr('') }}>
                        Cancel
                      </button>
                    </div>
                  </div>
                </div>
              </form>
            )}

            {profile.totp_enabled && (
              <div className="form-stack" style={{ gap: 14 }}>
                <div className="row-between">
                  <div>
                    <div style={{ fontWeight: 500 }}>Authenticator app active</div>
                    <div className="hint">
                      {profile.recovery_codes_remaining} unused recovery code{profile.recovery_codes_remaining === 1 ? '' : 's'} remaining.
                    </div>
                  </div>
                  <div className="row">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => { setShowRegenCodes((v) => !v); setShowDisable2FA(false); setTotpErr('') }}
                    >
                      <RefreshCw size={12} /> Regenerate recovery codes
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => { setShowDisable2FA((v) => !v); setShowRegenCodes(false); setTotpErr('') }}
                    >
                      <ShieldOff size={12} /> Disable 2FA
                    </button>
                  </div>
                </div>

                {showRegenCodes && (
                  <form className="rule-box" onSubmit={handleRegenRecovery}>
                    <div className="field">
                      <label className="label">Enter a current 6-digit authenticator code to replace all recovery codes</label>
                      <div className="row">
                        <input
                          className="input mono"
                          style={{ maxWidth: 200 }}
                          required
                          placeholder="123456"
                          value={regenCode}
                          onChange={(e) => setRegenCode(e.target.value)}
                        />
                        <button type="submit" className="btn btn-primary btn-sm" disabled={totpBusy}>Generate</button>
                        <button type="button" className="btn btn-sm" onClick={() => setShowRegenCodes(false)}>Cancel</button>
                      </div>
                    </div>
                  </form>
                )}

                {showDisable2FA && (
                  <form className="rule-box" onSubmit={handleDisableTOTP}>
                    <div className="form-grid-2">
                      {profile.has_password && (
                        <div className="field">
                          <label className="label">Current password</label>
                          <input
                            className="input"
                            type="password"
                            required
                            value={disablePw}
                            onChange={(e) => setDisablePw(e.target.value)}
                          />
                        </div>
                      )}
                      <div className="field">
                        <label className="label">6-digit code or recovery code</label>
                        <input
                          className="input mono"
                          required
                          placeholder="123456 or XXXX-XXXX"
                          value={disableCode}
                          onChange={(e) => setDisableCode(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="row">
                      <button type="submit" className="btn btn-danger btn-sm" disabled={totpBusy}>
                        Confirm disable 2FA
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => setShowDisable2FA(false)}>Cancel</button>
                    </div>
                  </form>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Active Sessions */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Active sessions</span>
            {otherSessionCount > 0 && (
              <button type="button" className="btn btn-sm btn-danger" onClick={handleRevokeOthers}>
                <LogOut size={12} /> Sign out {otherSessionCount} other session{otherSessionCount === 1 ? '' : 's'}
              </button>
            )}
          </div>
          <div className="card-body form-stack" style={{ gap: 10 }}>
            {sessErr && <div className="alert err" style={{ marginBottom: 0 }}>{sessErr}</div>}
            {sessMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{sessMsg}</div>}
            <div className="sso-list">
              {sessions.map((s) => (
                <div key={s.id} className="sso-row">
                  <div className="sso-row-left">
                    <div className="sso-icon-box">
                      <Monitor size={15} />
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 500, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span>{summarizeUserAgent(s.user_agent)}</span>
                        {s.current && <span className="tag ok">Current session</span>}
                      </div>
                      <div className="hint mono" style={{ marginTop: 2 }}>
                        {s.ip_address || 'Unknown IP'} · Last active {new Date(s.last_seen_at).toLocaleString()}
                      </div>
                    </div>
                  </div>
                  {!s.current && (
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => handleRevokeSession(s)}>
                      Sign out
                    </button>
                  )}
                </div>
              ))}
            </div>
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
