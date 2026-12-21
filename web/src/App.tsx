import React, { useEffect, useState } from 'react'
import {
  Bot,
  FolderPlus,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Plus,
  Radar,
  RefreshCw,
  Shield,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react'
import { api, OverviewStats, Project, PublicInviteInfo, PublicSSOProvider } from './api'
import { VaultView } from './views/VaultView'
import { SyncsView } from './views/SyncsView'
import { AgentVaultView } from './views/AgentVaultView'
import { RadarView } from './views/RadarView'
import { TokensAuditView } from './views/TokensAuditView'
import { TeamView } from './views/TeamView'
import { ProfileView } from './views/ProfileView'
import { ProviderIcon } from './components/ProviderIcon'
import { buildPath, parseLocation, Section, SECTION_TITLES, TeamTab } from './router'

const PROVIDER_NAMES: Record<string, string> = {
  google: 'Google',
  github: 'GitHub',
  gitlab: 'GitLab',
  oidc: 'SSO',
}

function getInitials(name: string, email: string): string {
  const src = (name || email || '?').trim()
  const parts = src.split(/\s+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
  }
  return src.slice(0, 2).toUpperCase()
}

export default function App() {
  const [booting, setBooting] = useState(true)
  const [needsSetup, setNeedsSetup] = useState(false)
  const [authed, setAuthed] = useState(false)
  const [smtpEnabled, setSmtpEnabled] = useState(false)
  const [ssoProviders, setSsoProviders] = useState<PublicSSOProvider[]>([])
  const [userId, setUserId] = useState('')
  const [userName, setUserName] = useState('')
  const [userEmail, setUserEmail] = useState('')
  const [userRole, setUserRole] = useState('member')

  // Profile / SSO callback flash banners
  const [profileNotice, setProfileNotice] = useState('')
  const [profileError, setProfileError] = useState('')
  const [teamTab, setTeamTab] = useState<TeamTab>(parseLocation(window.location.pathname).teamTab || 'users')

  // Auth form
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState('')
  const [authNotice, setAuthNotice] = useState('')
  const [authBusy, setAuthBusy] = useState(false)
  const [mfaChallenge, setMfaChallenge] = useState('')
  const [mfaCode, setMfaCode] = useState('')

  // Forgot / Reset password flows
  const [forgotMode, setForgotMode] = useState<boolean>(!!parseLocation(window.location.pathname).forgotPassword)
  const [forgotSentMsg, setForgotSentMsg] = useState('')
  const [resetToken, setResetToken] = useState<string | null>(parseLocation(window.location.pathname).resetToken || null)
  const [resetInfo, setResetInfo] = useState<{ email: string; expires_at: string } | null>(null)
  const [resetErr, setResetErr] = useState('')
  const [newResetPassword, setNewResetPassword] = useState('')
  const [confirmResetPassword, setConfirmResetPassword] = useState('')

  // Invitation acceptance flow (/invite/<token>)
  const [inviteToken, setInviteToken] = useState<string | null>(parseLocation(window.location.pathname).inviteToken || null)
  const [inviteInfo, setInviteInfo] = useState<PublicInviteInfo | null>(null)
  const [inviteErr, setInviteErr] = useState('')

  // Workspace (initialized from current URL permalink)
  const initialRoute = parseLocation(window.location.pathname)
  const [section, setSection] = useState<Section>(initialRoute.section)
  const [overview, setOverview] = useState<OverviewStats | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  // New project dialog
  const [showNewProj, setShowNewProj] = useState(false)
  const [projName, setProjName] = useState('')
  const [projDesc, setProjDesc] = useState('')
  const [projErr, setProjErr] = useState('')

  const bootstrap = async () => {
    setBooting(true)
    try {
      const params = new URLSearchParams(window.location.search)
      const ssoErr = params.get('sso_error')
      const ssoLinked = params.get('sso_linked')
      if (ssoErr || ssoLinked) {
        const cleanPath = window.location.pathname || '/'
        window.history.replaceState(null, '', cleanPath)
        if (cleanPath.startsWith('/profile')) {
          if (ssoErr) setProfileError(ssoErr)
          if (ssoLinked) {
            const label = PROVIDER_NAMES[ssoLinked] || ssoLinked
            setProfileNotice(`${label} connected to your account.`)
          }
        } else if (ssoErr) {
          setAuthError(ssoErr)
        }
      }

      const st = await api.authStatus()
      setNeedsSetup(st.needs_setup)
      setAuthed(st.authenticated)
      setSmtpEnabled(!!st.smtp_enabled)
      const providers =
        st.sso_providers && st.sso_providers.length > 0
          ? st.sso_providers
          : st.oidc_enabled
            ? [{ id: 'oidc', name: 'SSO' }]
            : []
      setSsoProviders(providers)
      if (st.authenticated) {
        setInviteToken(null)
        setResetToken(null)
        setForgotMode(false)
        await loadWorkspace()
      } else {
        const parsed = parseLocation(window.location.pathname)
        if (parsed.inviteToken) {
          setInviteToken(parsed.inviteToken)
          try {
            const info = await api.getPublicInvite(parsed.inviteToken)
            setInviteInfo(info)
            setName(info.name || '')
            if (info.sso_providers && info.sso_providers.length > 0) {
              setSsoProviders(info.sso_providers)
            }
          } catch (err) {
            setInviteErr((err as Error).message)
          }
        } else if (parsed.resetToken) {
          setResetToken(parsed.resetToken)
          try {
            const info = await api.getPasswordReset(parsed.resetToken)
            setResetInfo(info)
          } catch (err) {
            setResetErr((err as Error).message)
          }
        } else if (parsed.forgotPassword) {
          setForgotMode(true)
        }
      }
    } finally {
      setBooting(false)
    }
  }

  const syncURL = (nextSection: Section, projectSlug?: string | null, replace = false) => {
    const target = buildPath(nextSection, projectSlug)
    if (window.location.pathname !== target) {
      if (replace) {
        window.history.replaceState(null, '', target)
      } else {
        window.history.pushState(null, '', target)
      }
    }
  }

  const loadWorkspace = async () => {
    const [me, ov, projs] = await Promise.all([api.me(), api.overview(), api.listProjects()])
    setUserId(me.UserID || '')
    setUserName(me.Name || '')
    setUserEmail(me.Email || '')
    setUserRole(me.Role || 'member')
    setOverview(ov)
    setProjects(projs)

    const meIsOrgAdmin = me.Role === 'owner' || me.Role === 'admin'
    const route = parseLocation(window.location.pathname)
    const effectiveSection: Section = route.section === 'team' && !meIsOrgAdmin ? 'vault' : route.section
    setSection(effectiveSection)
    if (effectiveSection === 'team' && route.teamTab) {
      setTeamTab(route.teamTab)
    }

    const fromURL = route.projectSlug ? projs.find((p) => p.slug === route.projectSlug) : undefined
    let chosen: Project | undefined = fromURL
    if (!chosen) {
      chosen = projs.find((p) => p.id === selectedProjectId) || projs[0]
    }
    setSelectedProjectId(chosen?.id || '')
    syncURL(effectiveSection, chosen?.slug, true)
  }

  useEffect(() => {
    bootstrap()
  }, [])

  const isOrgOwner = userRole === 'owner'
  const isOrgAdmin = userRole === 'owner' || userRole === 'admin'

  useEffect(() => {
    const onPopState = () => {
      const route = parseLocation(window.location.pathname)
      if (!authed) {
        setForgotMode(!!route.forgotPassword)
        if (!route.resetToken) setResetToken(null)
        if (!route.inviteToken) setInviteToken(null)
        return
      }
      const effectiveSection: Section = route.section === 'team' && !isOrgAdmin ? 'vault' : route.section
      setSection(effectiveSection)
      if (effectiveSection === 'team' && route.teamTab) {
        setTeamTab(route.teamTab)
      }
      if (route.projectSlug) {
        const matched = projects.find((p) => p.slug === route.projectSlug)
        if (matched) setSelectedProjectId(matched.id)
      }
      setMobileMenuOpen(false)
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [projects, isOrgAdmin, authed])

  const activeProject = projects.find((p) => p.id === selectedProjectId) || projects[0] || null

  useEffect(() => {
    if (!authed) {
      document.title = 'Baoan'
      return
    }
    const label = SECTION_TITLES[section]
    document.title =
      section === 'team' || section === 'profile' || !activeProject
        ? `${label} · Baoan`
        : `${label} — ${activeProject.name} · Baoan`
  }, [authed, section, activeProject])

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
      setNeedsSetup(false)
      setAuthed(true)
      await loadWorkspace()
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
      setAuthed(true)
      await loadWorkspace()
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

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault()
    setProjErr('')
    try {
      const created = await api.createProject({ name: projName, description: projDesc })
      setProjName('')
      setProjDesc('')
      setShowNewProj(false)
      syncURL('vault', created.slug)
      await loadWorkspace()
      setSelectedProjectId(created.id)
      setSection('vault')
    } catch (err) {
      setProjErr((err as Error).message)
    }
  }

  if (booting) {
    return (
      <div className="auth-page">
        <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Loading…</div>
      </div>
    )
  }

  if (!authed && inviteToken) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
              <div className="brand-icon"><Shield size={15} /></div>
              <span>Baoan</span>
            </div>
            <h1 className="auth-title" data-testid="auth-heading">Accept invitation</h1>
            <p className="auth-sub">
              {inviteInfo
                ? `You’ve been invited as ${inviteInfo.role.charAt(0).toUpperCase() + inviteInfo.role.slice(1)}.`
                : 'Complete your account setup to join this workspace.'}
            </p>
          </div>

          {inviteErr ? (
            <div className="form-stack">
              <div className="alert err" style={{ marginBottom: 0 }}>{inviteErr}</div>
              <button
                type="button"
                className="btn"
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
              {ssoProviders.length > 0 && (
                <>
                  <div className="auth-divider"><span>or join with SSO</span></div>
                  <div className="sso-auth-stack">
                    {ssoProviders.map((prov) => (
                      <a key={prov.id} className="btn sso-login-btn" href={`/api/v1/auth/sso/${encodeURIComponent(prov.id)}/login`}>
                        <ProviderIcon provider={prov.id} size={15} />
                        <span>Continue with {prov.name}</span>
                      </a>
                    ))}
                  </div>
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

  if (!authed && resetToken) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
              <div className="brand-icon"><Shield size={15} /></div>
              <span>Baoan</span>
            </div>
            <h1 className="auth-title" data-testid="auth-heading">Set new password</h1>
            <p className="auth-sub">Choose a strong new password. All existing sessions will be signed out.</p>
          </div>

          {resetErr ? (
            <div className="form-stack">
              <div className="alert err" style={{ marginBottom: 0 }}>{resetErr}</div>
              <button
                type="button"
                className="btn"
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

  if (!authed && forgotMode && !needsSetup) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
              <div className="brand-icon"><Shield size={15} /></div>
              <span>Baoan</span>
            </div>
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

  if (!authed) {
    return (
      <div className="auth-page">
        <div className="auth-box">
          <div className="auth-head">
            <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
              <div className="brand-icon"><Shield size={15} /></div>
              <span>Baoan</span>
            </div>
            <h1 className="auth-title" data-testid="auth-heading">
              {mfaChallenge ? 'Two-factor authentication' : needsSetup ? 'Create owner account' : 'Sign in'}
            </h1>
            <p className="auth-sub">
              {mfaChallenge
                ? 'Enter the 6-digit code from your authenticator app or an 8-character recovery code.'
                : needsSetup
                  ? 'Set up your organization’s first owner account.'
                  : 'Enter your credentials to access your workspace.'}
            </p>
          </div>

          {authNotice && <div className="alert ok">{authNotice}</div>}
          {authError && <div className="alert err">{authError}</div>}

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
                    {!needsSetup && (
                      <button
                        type="button"
                        className="link-btn"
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

          {ssoProviders.length > 0 && !needsSetup && !mfaChallenge && (
            <>
              <div className="auth-divider"><span>or continue with</span></div>
              <div className="sso-auth-stack">
                {ssoProviders.map((prov) => (
                  <a
                    key={prov.id}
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
        </div>
      </div>
    )
  }

  const navigate = (next: Section, e?: React.MouseEvent<HTMLAnchorElement>) => {
    if (e) {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
        return
      }
      e.preventDefault()
    }
    setSection(next)
    setMobileMenuOpen(false)
    syncURL(next, activeProject?.slug)
  }

  const handleSelectProject = (projectId: string) => {
    setSelectedProjectId(projectId)
    const nextProj = projects.find((p) => p.id === projectId)
    const nextSection: Section = section === 'team' || section === 'profile' ? 'vault' : section
    setSection(nextSection)
    syncURL(nextSection, nextProj?.slug)
  }

  return (
    <div className="shell">
      <div className="mobile-bar">
        <div className="brand" style={{ padding: 0 }}>
          <div className="brand-icon"><Shield size={15} /></div>
          <span>Baoan</span>
          {activeProject && <span className="hint" style={{ fontWeight: 400 }}>/ {activeProject.name}</span>}
        </div>
        <button className="btn btn-ghost btn-icon-sm" aria-label="Toggle menu" onClick={() => setMobileMenuOpen((v) => !v)}>
          {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      {mobileMenuOpen && <div className="sidebar-backdrop" onClick={() => setMobileMenuOpen(false)} />}

      <aside className={`sidebar ${mobileMenuOpen ? 'mobile-open' : ''}`}>
        <div className="brand">
          <div className="brand-icon"><Shield size={15} /></div>
          <span>Baoan</span>
        </div>

        <div className="switcher-box">
          <div className="switcher-label">
            <span>Project</span>
            <button
              className="btn-ghost"
              data-testid="new-project-btn"
              style={{ border: 'none', padding: '2px 4px', borderRadius: 4, fontSize: 11.5, display: 'inline-flex', alignItems: 'center', gap: 3 }}
              onClick={() => { setProjErr(''); setShowNewProj(true) }}
            >
              <Plus size={12} /> New
            </button>
          </div>
          <div className="switcher-row">
            {projects.length > 0 ? (
              <select
                className="select-clean"
                aria-label="Select project"
                value={activeProject?.id || ''}
                onChange={(e) => handleSelectProject(e.target.value)}
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            ) : (
              <button className="btn" style={{ width: '100%', justifyContent: 'flex-start' }} onClick={() => setShowNewProj(true)}>
                <Plus size={14} /> Create project
              </button>
            )}
          </div>
        </div>

        {activeProject && (
          <nav className="nav" aria-label="Primary navigation">
            <div className="nav-group-label">Workspace</div>
            <a
              data-testid="nav-vault"
              href={buildPath('vault', activeProject.slug)}
              className={`nav-btn ${section === 'vault' ? 'active' : ''}`}
              onClick={(e) => navigate('vault', e)}
            >
              <span className="nav-btn-left"><KeyRound size={15} /> Secrets</span>
              {activeProject.secret_count > 0 && <span className="nav-meta">{activeProject.secret_count}</span>}
            </a>
            <a
              data-testid="nav-syncs"
              href={buildPath('syncs', activeProject.slug)}
              className={`nav-btn ${section === 'syncs' ? 'active' : ''}`}
              onClick={(e) => navigate('syncs', e)}
            >
              <span className="nav-btn-left"><RefreshCw size={15} /> Syncs</span>
              {activeProject.sync_count > 0 && <span className="nav-meta">{activeProject.sync_count}</span>}
            </a>
            <a
              data-testid="nav-agent"
              href={buildPath('agent', activeProject.slug)}
              className={`nav-btn ${section === 'agent' ? 'active' : ''}`}
              onClick={(e) => navigate('agent', e)}
            >
              <span className="nav-btn-left"><Bot size={15} /> Agent Vault</span>
            </a>
            <a
              data-testid="nav-radar"
              href={buildPath('radar', activeProject.slug)}
              className={`nav-btn ${section === 'radar' ? 'active' : ''}`}
              onClick={(e) => navigate('radar', e)}
            >
              <span className="nav-btn-left"><Radar size={15} /> Secret Scanning</span>
              {activeProject.open_finding_count > 0 && (
                <span className="nav-meta alert">{activeProject.open_finding_count}</span>
              )}
            </a>

            <div className="nav-group-label" style={{ marginTop: 8 }}>Administration</div>
            <a
              data-testid="nav-access"
              href={buildPath('access', activeProject.slug)}
              className={`nav-btn ${section === 'access' ? 'active' : ''}`}
              onClick={(e) => navigate('access', e)}
            >
              <span className="nav-btn-left"><SlidersHorizontal size={15} /> Access &amp; Audit</span>
            </a>
            {isOrgAdmin && (
              <a
                data-testid="nav-team"
                href={buildPath('team')}
                className={`nav-btn ${section === 'team' ? 'active' : ''}`}
                onClick={(e) => {
                  setTeamTab('users')
                  navigate('team', e)
                }}
              >
                <span className="nav-btn-left"><Users size={15} /> Team</span>
              </a>
            )}
          </nav>
        )}

        {!activeProject && isOrgAdmin && (
          <nav className="nav" aria-label="Organization navigation">
            <div className="nav-group-label">Administration</div>
            <a
              data-testid="nav-team"
              href={buildPath('team')}
              className={`nav-btn ${section === 'team' ? 'active' : ''}`}
              onClick={(e) => {
                setTeamTab('users')
                navigate('team', e)
              }}
            >
              <span className="nav-btn-left"><Users size={15} /> Team</span>
            </a>
          </nav>
        )}

        <div className="sidebar-bottom">
          <a
            data-testid="nav-profile"
            href={buildPath('profile')}
            className={`sidebar-profile-link ${section === 'profile' ? 'active' : ''}`}
            title="Profile & security settings"
            onClick={(e) => navigate('profile', e)}
          >
            <span className="avatar-badge" aria-hidden="true">
              {getInitials(userName, userEmail)}
            </span>
            <span className="user-chip">
              <span className="user-name">{userName || userEmail}</span>
              {userName && <span className="user-email">{userEmail}</span>}
            </span>
          </a>
          <button
            className="btn btn-ghost btn-icon-sm"
            title="Sign out"
            aria-label="Sign out"
            onClick={async () => {
              await api.logout()
              setProfileNotice('')
              setProfileError('')
              setAuthed(false)
            }}
          >
            <LogOut size={14} />
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="container">
          {section === 'profile' ? (
            <ProfileView
              canManageSSO={isOrgAdmin}
              initialNotice={profileNotice}
              initialError={profileError}
              onProfileUpdated={(updatedName) => setUserName(updatedName)}
              onSignedOut={() => setAuthed(false)}
              onOpenSSOConfig={
                isOrgAdmin
                  ? () => {
                      setTeamTab('sso')
                      navigate('team')
                    }
                  : undefined
              }
            />
          ) : section === 'team' && isOrgAdmin ? (
            <TeamView
              currentUserId={userId}
              currentUserEmail={userEmail}
              currentUserRole={userRole}
              initialTab={teamTab}
              onSMTPChanged={(enabled) => setSmtpEnabled(enabled)}
            />
          ) : !activeProject ? (
            <div className="card" style={{ marginTop: 32 }}>
              <div className="empty" style={{ padding: '72px 24px' }}>
                <div className="empty-icon"><FolderPlus size={18} /></div>
                <div className="empty-title">Create your first project</div>
                <p className="empty-desc">
                  Projects organize your secrets across environments, sync destinations, agent access policies, and repository scanning.
                </p>
                <button className="btn btn-primary" style={{ marginTop: 8 }} onClick={() => setShowNewProj(true)}>
                  <Plus size={14} /> Create project
                </button>
              </div>
            </div>
          ) : (
            <>
              {section === 'vault' && <VaultView project={activeProject} onRefreshProjects={loadWorkspace} />}
              {section === 'syncs' && <SyncsView project={activeProject} onRefreshOverview={loadWorkspace} />}
              {section === 'agent' && <AgentVaultView project={activeProject} proxyPort={overview?.agent_proxy_port || '8443'} />}
              {section === 'radar' && <RadarView project={activeProject} onRefreshOverview={loadWorkspace} />}
              {section === 'access' && (
                <TokensAuditView
                  project={activeProject}
                  isOrgAdmin={isOrgAdmin}
                  isOrgOwner={isOrgOwner}
                  onRefreshProjects={loadWorkspace}
                  onProjectDeleted={async () => {
                    syncURL('vault', null, true)
                    await loadWorkspace()
                    setSection('vault')
                  }}
                />
              )}
            </>
          )}
        </div>
      </main>

      {showNewProj && (
        <div className="dialog-overlay" onClick={() => setShowNewProj(false)}>
          <div className="dialog" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">New project</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowNewProj(false)}>
                <X size={15} />
              </button>
            </div>
            <form onSubmit={handleCreateProject}>
              <div className="card-body form-stack">
                {projErr && <div className="alert err" style={{ marginBottom: 0 }}>{projErr}</div>}
                <div className="field">
                  <label className="label">Project name</label>
                  <input data-testid="project-name-input" className="input" required autoFocus placeholder="e.g. Core API" value={projName} onChange={(e) => setProjName(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Description <span className="hint">(optional)</span></label>
                  <input data-testid="project-desc-input" className="input" placeholder="Backend services and workers" value={projDesc} onChange={(e) => setProjDesc(e.target.value)} />
                </div>
                <p className="hint">
                  Includes Development, Staging, and Production environments by default.
                </p>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowNewProj(false)}>Cancel</button>
                <button data-testid="project-create-submit" type="submit" className="btn btn-primary">Create project</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
