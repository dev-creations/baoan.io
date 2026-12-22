import React, { useEffect, useState } from 'react'
import { Lock } from 'lucide-react'
import { api, PublicInviteInfo, PublicSSOProvider } from '../api'
import { BaoanLogo } from '../components/BaoanLogo'
import { ProviderIcon } from '../components/ProviderIcon'
import { parseLocation } from '../router'
import { formatRole } from '../utils/format'

interface Props {
  needsSetup: boolean
  smtpEnabled: boolean
  localRegistrationDisabled?: boolean
  ssoEnforced?: boolean
  ssoEnforcedAllowOwner?: boolean
  ssoProviders: PublicSSOProvider[]
  initialError?: string
  onAuthenticated: () => Promise<void>
}

export function AuthScreen({
  needsSetup,
  smtpEnabled,
  localRegistrationDisabled = false,
  ssoEnforced = false,
  ssoEnforcedAllowOwner = true,
  ssoProviders,
  initialError = '',
  onAuthenticated,
}: Props) {
  const initialRoute = parseLocation(window.location.pathname)
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState(initialError)
  const [authNotice, setAuthNotice] = useState('')
  const [authBusy, setAuthBusy] = useState(false)
  const [showOwnerBreakGlass, setShowOwnerBreakGlass] = useState(false)

  // 2FA login step
  const [mfaChallenge, setMfaChallenge] = useState('')
  const [mfaCode, setMfaCode] = useState('')

  // Invitation acceptance (/invite/<token>)
  const [inviteToken, setInviteToken] = useState<string | null>(initialRoute.inviteToken || null)
  const [inviteInfo, setInviteInfo] = useState<PublicInviteInfo | null>(null)
  const [inviteErr, setInviteErr] = useState('')
  const [inviteProviders, setInviteProviders] = useState<PublicSSOProvider[]>(ssoProviders)

  // Forgot & Reset password (/forgot-password & /reset-password/<token>)
  const [forgotMode, setForgotMode] = useState<boolean>(!!initialRoute.forgotPassword)
  const [forgotSentMsg, setForgotSentMsg] = useState('')
  const [resetToken, setResetToken] = useState<string | null>(initialRoute.resetToken || null)
  const [resetInfo, setResetInfo] = useState<{ email: string; expires_at: string } | null>(null)
  const [resetErr, setResetErr] = useState('')
  const [newResetPassword, setNewResetPassword] = useState('')
  const [confirmResetPassword, setConfirmResetPassword] = useState('')

  useEffect(() => {
    setInviteProviders(ssoProviders)
  }, [ssoProviders])

  useEffect(() => {
    if (initialError) setAuthError(initialError)
  }, [initialError])

  useEffect(() => {
    if (inviteToken) {
      api
        .getPublicInvite(inviteToken)
        .then((info) => {
          setInviteInfo(info)
          setName(info.name || '')
          if (info.sso_providers && info.sso_providers.length > 0) {
            setInviteProviders(info.sso_providers)
          }
        })
        .catch((err) => setInviteErr((err as Error).message))
    } else if (resetToken) {
      api
        .getPasswordReset(resetToken)
        .then((info) => setResetInfo(info))
        .catch((err) => setResetErr((err as Error).message))
    }
  }, [inviteToken, resetToken])

  useEffect(() => {
    const onPopState = () => {
      const route = parseLocation(window.location.pathname)
      setForgotMode(!!route.forgotPassword)
      if (!route.resetToken) setResetToken(null)
      if (!route.inviteToken) setInviteToken(null)
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setAuthError('')
    setAuthBusy(true)
    try {
      if (mfaChallenge) {
        await api.loginTOTP({ challenge_token: mfaChallenge, code: mfaCode })
        setMfaChallenge('')
        setMfaCode('')
      } else if (needsSetup) {
        await api.setup({ email, name, password })
      } else {
        const res = await api.login({ email, password })
        if (res.mfa_required && res.challenge_token) {
          setMfaChallenge(res.challenge_token)
          setMfaCode('')
          return
        }
      }
      await onAuthenticated()
    } catch (err) {
      setAuthError((err as Error).message)
    } finally {
      setAuthBusy(false)
    }
  }

  const handleAcceptInvite = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!inviteToken) return
    setAuthError('')
    setAuthBusy(true)
    try {
      await api.acceptInvite(inviteToken, { name, password })
      setInviteToken(null)
      setInviteInfo(null)
      window.history.replaceState(null, '', '/')
      await onAuthenticated()
    } catch (err) {
      setAuthError((err as Error).message)
    } finally {
      setAuthBusy(false)
    }
  }

  const handleForgotSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setAuthError('')
    setForgotSentMsg('')
    setAuthBusy(true)
    try {
      const res = await api.forgotPassword(email)
      setForgotSentMsg(res.message)
    } catch (err) {
      setAuthError((err as Error).message)
    } finally {
      setAuthBusy(false)
    }
  }

  const handleCompleteReset = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!resetToken) return
    setAuthError('')
    if (newResetPassword !== confirmResetPassword) {
      setAuthError('Passwords do not match')
      return
    }
    setAuthBusy(true)
    try {
      const res = await api.completePasswordReset(resetToken, newResetPassword)
      setResetToken(null)
      setResetInfo(null)
      setNewResetPassword('')
      setConfirmResetPassword('')
      setPassword('')
      setAuthNotice(res.message)
      window.history.replaceState(null, '', '/')
    } catch (err) {
      setAuthError((err as Error).message)
    } finally {
      setAuthBusy(false)
    }
  }

  const brandHeader = (
    <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
      <div className="brand-icon"><BaoanLogo size={18} /></div>
      <span>Baoan</span>
    </div>
  )

  if (inviteToken) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            {brandHeader}
            <h1 className="auth-title" data-testid="auth-heading">Accept invitation</h1>
            <p className="auth-sub">
              {inviteInfo
                ? `You’ve been invited as ${formatRole(inviteInfo.role)}.`
                : 'Complete your account setup to join this workspace.'}
            </p>
          </div>

          {inviteErr ? (
            <div className="form-stack">
              <div className="alert err" style={{ marginBottom: 0 }}>{inviteErr}</div>
              <button
                type="button"
                className="btn"
                data-testid="back-to-signin-btn"
                onClick={() => {
                  setInviteToken(null)
                  setInviteErr('')
                  window.history.replaceState(null, '', '/')
                }}
              >
                Go to sign in
              </button>
            </div>
          ) : inviteInfo ? (
            <>
              {authError && <div className="alert err">{authError}</div>}
              {localRegistrationDisabled || inviteInfo.local_registration_disabled ? (
                <div className="form-stack">
                  <div className="field">
                    <label className="label">Invited email</label>
                    <input className="input mono" value={inviteInfo.email} disabled style={{ opacity: 0.7 }} />
                  </div>
                  {inviteProviders.length > 0 ? (
                    <div className="sso-auth-stack">
                      {inviteProviders.map((prov) => (
                        <a
                          key={prov.id}
                          data-testid={`invite-sso-${prov.id}`}
                          className="btn sso-login-btn"
                          href={`/api/v1/auth/sso/${encodeURIComponent(prov.id)}/login`}
                        >
                          <ProviderIcon provider={prov.id} size={15} />
                          <span>Accept invitation with {prov.name}</span>
                        </a>
                      ))}
                    </div>
                  ) : (
                    <div className="alert err" data-testid="local-reg-disabled-alert" style={{ marginBottom: 0 }}>
                      Local registration without SSO is disabled on this server, and no SSO provider is configured yet.
                    </div>
                  )}
                </div>
              ) : (
                <>
                  <form className="form-stack" onSubmit={handleAcceptInvite}>
                    <div className="field">
                      <label className="label">Email</label>
                      <input className="input mono" value={inviteInfo.email} disabled style={{ opacity: 0.7 }} />
                    </div>
                    <div className="field">
                      <label className="label">Full name</label>
                      <input className="input" required autoFocus placeholder="Alex Morgan" value={name} onChange={(e) => setName(e.target.value)} />
                    </div>
                    <div className="field">
                      <label className="label">Choose a password</label>
                      <input className="input" type="password" required minLength={8} placeholder="At least 8 characters" value={password} onChange={(e) => setPassword(e.target.value)} />
                    </div>
                    <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
                      <Lock size={14} /> {authBusy ? 'Creating account…' : 'Create account & join'}
                    </button>
                  </form>
                  {inviteProviders.length > 0 && (
                    <>
                      <div className="auth-divider"><span>or join with SSO</span></div>
                      <div className="sso-auth-stack">
                        {inviteProviders.map((prov) => (
                          <a
                            key={prov.id}
                            data-testid={`invite-sso-${prov.id}`}
                            className="btn sso-login-btn"
                            href={`/api/v1/auth/sso/${encodeURIComponent(prov.id)}/login`}
                          >
                            <ProviderIcon provider={prov.id} size={15} />
                            <span>Continue with {prov.name}</span>
                          </a>
                        ))}
                      </div>
                    </>
                  )}
                </>
              )}
            </>
          ) : (
            <div className="hint">Checking invitation…</div>
          )}
        </div>
      </div>
    )
  }

  if (resetToken) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            {brandHeader}
            <h1 className="auth-title" data-testid="auth-heading">Set new password</h1>
            <p className="auth-sub">Choose a strong new password. All existing sessions will be signed out.</p>
          </div>

          {resetErr ? (
            <div className="form-stack">
              <div className="alert err" style={{ marginBottom: 0 }}>{resetErr}</div>
              <button
                type="button"
                className="btn"
                data-testid="back-to-signin-btn"
                onClick={() => {
                  setResetToken(null)
                  setResetErr('')
                  window.history.replaceState(null, '', '/')
                }}
              >
                Go to sign in
              </button>
            </div>
          ) : resetInfo ? (
            <>
              {authError && <div className="alert err">{authError}</div>}
              <form className="form-stack" onSubmit={handleCompleteReset}>
                <div className="field">
                  <label className="label">Account</label>
                  <input className="input mono" value={resetInfo.email} disabled style={{ opacity: 0.7 }} />
                </div>
                <div className="field">
                  <label className="label">New password</label>
                  <input
                    className="input"
                    type="password"
                    required
                    autoFocus
                    minLength={8}
                    placeholder="At least 8 characters"
                    value={newResetPassword}
                    onChange={(e) => setNewResetPassword(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="label">Confirm password</label>
                  <input
                    className="input"
                    type="password"
                    required
                    minLength={8}
                    placeholder="Repeat new password"
                    value={confirmResetPassword}
                    onChange={(e) => setConfirmResetPassword(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
                  <Lock size={14} /> {authBusy ? 'Updating password…' : 'Update password'}
                </button>
              </form>
            </>
          ) : (
            <div className="hint">Checking reset link…</div>
          )}
        </div>
      </div>
    )
  }

  if (forgotMode && !needsSetup) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            {brandHeader}
            <h1 className="auth-title" data-testid="auth-heading">Reset your password</h1>
            <p className="auth-sub">Enter your email address and we’ll send you a one-time password reset link.</p>
          </div>

          {!smtpEnabled ? (
            <div className="form-stack">
              <div className="alert info" style={{ marginBottom: 0 }}>
                Outbound email (SMTP) is not configured for this workspace yet. Ask an organization owner or admin to configure SMTP in <strong>Team → Email &amp; Alerts</strong>.
              </div>
              <button
                type="button"
                className="btn"
                data-testid="back-to-signin-btn"
                style={{ width: '100%' }}
                onClick={() => {
                  setForgotMode(false)
                  setAuthError('')
                  window.history.replaceState(null, '', '/')
                }}
              >
                Back to sign in
              </button>
            </div>
          ) : (
            <>
              {authError && <div className="alert err">{authError}</div>}
              {forgotSentMsg && <div className="alert ok">{forgotSentMsg}</div>}
              <form className="form-stack" onSubmit={handleForgotSubmit}>
                <div className="field">
                  <label className="label">Email</label>
                  <input
                    className="input"
                    type="email"
                    required
                    autoFocus
                    placeholder="name@company.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
                  {authBusy ? 'Sending…' : 'Send reset link'}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  data-testid="back-to-signin-btn"
                  style={{ width: '100%' }}
                  onClick={() => {
                    setForgotMode(false)
                    setForgotSentMsg('')
                    setAuthError('')
                    window.history.replaceState(null, '', '/')
                  }}
                >
                  Back to sign in
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    )
  }

  const hideLocalSetupForm = needsSetup && localRegistrationDisabled && !mfaChallenge
  const hidePasswordLoginForSSO = !needsSetup && !mfaChallenge && ssoEnforced && (!ssoEnforcedAllowOwner || !showOwnerBreakGlass)
  const showPasswordForm = !hideLocalSetupForm && !hidePasswordLoginForSSO

  return (
    <div className="auth-page">
      <div className="auth-box">
        <div className="auth-head">
          {brandHeader}
          <h1 className="auth-title" data-testid="auth-heading">
            {mfaChallenge ? 'Two-factor authentication' : needsSetup ? 'Create owner account' : 'Sign in'}
          </h1>
          <p className="auth-sub">
            {mfaChallenge
              ? 'Enter the 6-digit code from your authenticator app or an 8-character recovery code.'
              : needsSetup
                ? localRegistrationDisabled
                  ? ssoProviders.length > 0
                    ? 'Sign in with an SSO provider to create your organization’s first owner account.'
                    : 'Local registration without SSO is disabled on this server.'
                  : ssoProviders.length > 0
                    ? 'Set up your organization’s first owner account with email & password or via SSO.'
                    : 'Set up your organization’s first owner account.'
                : ssoEnforced
                  ? 'Single sign-on is required by your organization.'
                  : 'Enter your credentials to access your workspace.'}
          </p>
        </div>

        {authNotice && <div className="alert ok">{authNotice}</div>}
        {authError && <div className="alert err">{authError}</div>}

        {hideLocalSetupForm && ssoProviders.length === 0 && (
          <div className="alert err" data-testid="local-reg-disabled-alert" style={{ marginBottom: 0 }}>
            Local registration without SSO is disabled, and no SSO provider is configured yet. Configure Google, Microsoft Entra ID, GitHub, GitLab, or OIDC via environment variables to create the initial owner account.
          </div>
        )}

        {!needsSetup && !mfaChallenge && ssoEnforced && ssoProviders.length === 0 && !showOwnerBreakGlass && (
          <div className="alert err" data-testid="sso-enforced-no-providers-alert" style={{ marginBottom: 12 }}>
            SSO sign-in is enforced on this workspace, but no SSO provider is currently enabled.
          </div>
        )}

        {!needsSetup && !mfaChallenge && ssoEnforced && ssoProviders.length > 0 && (
          <div className="sso-auth-stack" style={{ marginBottom: ssoEnforcedAllowOwner ? 14 : 0 }}>
            {ssoProviders.map((prov) => (
              <a
                key={prov.id}
                data-testid={`sso-login-${prov.id}`}
                className="btn btn-primary sso-login-btn"
                href={`/api/v1/auth/sso/${encodeURIComponent(prov.id)}/login`}
              >
                <ProviderIcon provider={prov.id} size={15} />
                <span>Continue with {prov.name}</span>
              </a>
            ))}
          </div>
        )}

        {!needsSetup && !mfaChallenge && ssoEnforced && ssoEnforcedAllowOwner && !showOwnerBreakGlass && (
          <div style={{ textAlign: 'center', marginTop: 4 }}>
            <button
              type="button"
              className="link-btn"
              data-testid="owner-breakglass-toggle"
              onClick={() => {
                setAuthError('')
                setShowOwnerBreakGlass(true)
              }}
            >
              Organization owner emergency password sign-in
            </button>
          </div>
        )}

        {showPasswordForm && (
          <form className="form-stack" onSubmit={handleAuthSubmit}>
            {mfaChallenge ? (
              <>
                <div className="field">
                  <label className="label">Authentication code</label>
                  <input
                    className="input mono"
                    required
                    autoFocus
                    autoComplete="one-time-code"
                    placeholder="123456 or XXXX-XXXX"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
                  <Lock size={14} /> {authBusy ? 'Verifying…' : 'Verify & sign in'}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ width: '100%' }}
                  onClick={() => { setMfaChallenge(''); setMfaCode(''); setAuthError('') }}
                >
                  Back to sign in
                </button>
              </>
            ) : (
              <>
                {!needsSetup && ssoEnforced && (
                  <div className="auth-divider"><span>owner break-glass sign-in</span></div>
                )}
                {needsSetup && (
                  <div className="field">
                    <label className="label">Full name</label>
                    <input className="input" required autoFocus placeholder="Alex Morgan" value={name} onChange={(e) => setName(e.target.value)} />
                  </div>
                )}
                <div className="field">
                  <label className="label">Email</label>
                  <input className="input" type="email" required autoFocus={!needsSetup} placeholder="name@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
                </div>
                <div className="field">
                  <div className="row-between">
                    <label className="label">Password</label>
                    {!needsSetup && (!ssoEnforced || ssoEnforcedAllowOwner) && (
                      <button
                        type="button"
                        className="link-btn"
                        data-testid="forgot-password-btn"
                        onClick={() => {
                          setAuthError('')
                          setAuthNotice('')
                          setForgotSentMsg('')
                          setForgotMode(true)
                          window.history.pushState(null, '', '/forgot-password')
                        }}
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <input className="input" type="password" required minLength={8} placeholder="••••••••" value={password} onChange={(e) => setPassword(e.target.value)} />
                </div>
                <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
                  <Lock size={14} /> {authBusy ? 'Please wait…' : needsSetup ? 'Create account' : 'Sign in'}
                </button>
              </>
            )}
          </form>
        )}

        {ssoProviders.length > 0 && !mfaChallenge && (needsSetup || !ssoEnforced) && (
          <>
            {!hideLocalSetupForm && <div className="auth-divider"><span>or continue with</span></div>}
            <div className="sso-auth-stack">
              {ssoProviders.map((prov) => (
                <a
                  key={prov.id}
                  data-testid={`sso-login-${prov.id}`}
                  className="btn sso-login-btn"
                  href={`/api/v1/auth/sso/${encodeURIComponent(prov.id)}/login`}
                >
                  <ProviderIcon provider={prov.id} size={15} />
                  <span>{needsSetup ? `Set up owner with ${prov.name}` : `Continue with ${prov.name}`}</span>
                </a>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  )
}
