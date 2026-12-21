import React, { useEffect, useState } from 'react'
import {
  Bot,
  FolderPlus,
  Key,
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
import { api, OverviewStats, Project } from './api'
import { VaultView } from './views/VaultView'
import { SyncsView } from './views/SyncsView'
import { AgentVaultView } from './views/AgentVaultView'
import { RadarView } from './views/RadarView'
import { TokensAuditView } from './views/TokensAuditView'
import { TeamView } from './views/TeamView'

type Section = 'vault' | 'syncs' | 'agent' | 'radar' | 'access' | 'team'

export default function App() {
  const [booting, setBooting] = useState(true)
  const [needsSetup, setNeedsSetup] = useState(false)
  const [authed, setAuthed] = useState(false)
  const [oidcEnabled, setOidcEnabled] = useState(false)
  const [userId, setUserId] = useState('')
  const [userName, setUserName] = useState('')
  const [userEmail, setUserEmail] = useState('')
  const [userRole, setUserRole] = useState('member')

  // Password change dialog
  const [showChangePw, setShowChangePw] = useState(false)
  const [curPw, setCurPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [pwMsg, setPwMsg] = useState('')
  const [pwErr, setPwErr] = useState('')

  // Auth form
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState('')
  const [authBusy, setAuthBusy] = useState(false)

  // Workspace
  const [section, setSection] = useState<Section>('vault')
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
      const st = await api.authStatus()
      setNeedsSetup(st.needs_setup)
      setAuthed(st.authenticated)
      setOidcEnabled(st.oidc_enabled)
      if (st.authenticated) {
        await loadWorkspace()
      }
    } finally {
      setBooting(false)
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
    setSelectedProjectId((prev) => (prev && projs.some((p) => p.id === prev) ? prev : projs[0]?.id || ''))
  }

  useEffect(() => {
    bootstrap()
  }, [])

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setAuthError('')
    setAuthBusy(true)
    try {
      if (needsSetup) {
        await api.setup({ email, name, password })
      } else {
        await api.login({ email, password })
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

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault()
    setProjErr('')
    try {
      const created = await api.createProject({ name: projName, description: projDesc })
      setProjName('')
      setProjDesc('')
      setShowNewProj(false)
      await loadWorkspace()
      setSelectedProjectId(created.id)
      setSection('vault')
    } catch (err) {
      setProjErr((err as Error).message)
    }
  }

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwErr('')
    setPwMsg('')
    try {
      await api.changePassword({ current_password: curPw, new_password: newPw })
      setCurPw('')
      setNewPw('')
      setPwMsg('Password updated. All other active sessions have been signed out.')
    } catch (err) {
      setPwErr((err as Error).message)
    }
  }

  const activeProject = projects.find((p) => p.id === selectedProjectId) || projects[0] || null

  if (booting) {
    return (
      <div className="auth-page">
        <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Loading…</div>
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
            <h1 className="auth-title" data-testid="auth-heading">{needsSetup ? 'Create admin account' : 'Sign in'}</h1>
            <p className="auth-sub">
              {needsSetup
                ? 'Set up your organization’s first administrator account.'
                : 'Enter your credentials to access your workspace.'}
            </p>
          </div>

          {authError && <div className="alert err">{authError}</div>}

          <form className="form-stack" onSubmit={handleAuthSubmit}>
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
              <label className="label">Password</label>
              <input className="input" type="password" required minLength={8} placeholder="••••••••" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-primary" disabled={authBusy} style={{ width: '100%', height: 38, marginTop: 4 }}>
              <Lock size={14} /> {authBusy ? 'Please wait…' : needsSetup ? 'Create account' : 'Sign in'}
            </button>
          </form>

          {oidcEnabled && !needsSetup && (
            <div style={{ marginTop: 14 }}>
              <a className="btn" style={{ width: '100%', height: 38 }} href="/api/v1/auth/oidc/login">
                Continue with SSO
              </a>
            </div>
          )}
        </div>
      </div>
    )
  }

  const navigate = (next: Section) => {
    setSection(next)
    setMobileMenuOpen(false)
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
                onChange={(e) => setSelectedProjectId(e.target.value)}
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
            <button data-testid="nav-vault" className={`nav-btn ${section === 'vault' ? 'active' : ''}`} onClick={() => navigate('vault')}>
              <span className="nav-btn-left"><KeyRound size={15} /> Secrets</span>
              {activeProject.secret_count > 0 && <span className="nav-meta">{activeProject.secret_count}</span>}
            </button>
            <button data-testid="nav-syncs" className={`nav-btn ${section === 'syncs' ? 'active' : ''}`} onClick={() => navigate('syncs')}>
              <span className="nav-btn-left"><RefreshCw size={15} /> Syncs</span>
              {activeProject.sync_count > 0 && <span className="nav-meta">{activeProject.sync_count}</span>}
            </button>
            <button data-testid="nav-agent" className={`nav-btn ${section === 'agent' ? 'active' : ''}`} onClick={() => navigate('agent')}>
              <span className="nav-btn-left"><Bot size={15} /> Agent Vault</span>
            </button>
            <button data-testid="nav-radar" className={`nav-btn ${section === 'radar' ? 'active' : ''}`} onClick={() => navigate('radar')}>
              <span className="nav-btn-left"><Radar size={15} /> Secret Scanning</span>
              {activeProject.open_finding_count > 0 && (
                <span className="nav-meta alert">{activeProject.open_finding_count}</span>
              )}
            </button>

            <div className="nav-group-label" style={{ marginTop: 8 }}>Administration</div>
            <button data-testid="nav-access" className={`nav-btn ${section === 'access' ? 'active' : ''}`} onClick={() => navigate('access')}>
              <span className="nav-btn-left"><SlidersHorizontal size={15} /> Access &amp; Audit</span>
            </button>
            {userRole === 'admin' && (
              <button data-testid="nav-team" className={`nav-btn ${section === 'team' ? 'active' : ''}`} onClick={() => navigate('team')}>
                <span className="nav-btn-left"><Users size={15} /> Team</span>
              </button>
            )}
          </nav>
        )}

        {!activeProject && userRole === 'admin' && (
          <nav className="nav" aria-label="Organization navigation">
            <div className="nav-group-label">Administration</div>
            <button className={`nav-btn ${section === 'team' ? 'active' : ''}`} onClick={() => navigate('team')}>
              <span className="nav-btn-left"><Users size={15} /> Team</span>
            </button>
          </nav>
        )}

        <div className="sidebar-bottom">
          <div className="user-chip">
            <span className="user-name">{userName || userEmail}</span>
            {userName && <span className="user-email">{userEmail}</span>}
          </div>
          <div className="row" style={{ gap: 2, flexWrap: 'nowrap' }}>
            <button
              className="btn btn-ghost btn-icon-sm"
              title="Change password"
              aria-label="Change password"
              onClick={() => { setPwErr(''); setPwMsg(''); setCurPw(''); setNewPw(''); setShowChangePw(true) }}
            >
              <Key size={14} />
            </button>
            <button
              className="btn btn-ghost btn-icon-sm"
              title="Sign out"
              aria-label="Sign out"
              onClick={async () => {
                await api.logout()
                setAuthed(false)
              }}
            >
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </aside>

      <main className="main">
        <div className="container">
          {section === 'team' && userRole === 'admin' ? (
            <TeamView currentUserId={userId} />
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
                  isOrgAdmin={userRole === 'admin'}
                  onProjectDeleted={async () => {
                    await loadWorkspace()
                    setSection('vault')
                  }}
                />
              )}
            </>
          )}
        </div>
      </main>

      {showChangePw && (
        <div className="dialog-overlay" onClick={() => setShowChangePw(false)}>
          <div className="dialog" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Change password</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowChangePw(false)}>
                <X size={15} />
              </button>
            </div>
            <form onSubmit={handleChangePassword}>
              <div className="card-body form-stack">
                {pwErr && <div className="alert err" style={{ marginBottom: 0 }}>{pwErr}</div>}
                {pwMsg && <div className="alert ok" style={{ marginBottom: 0 }}>{pwMsg}</div>}
                <div className="field">
                  <label className="label">Current password</label>
                  <input className="input" type="password" required autoFocus value={curPw} onChange={(e) => setCurPw(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">New password</label>
                  <input className="input" type="password" required minLength={8} placeholder="At least 8 characters" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowChangePw(false)}>Close</button>
                <button type="submit" className="btn btn-primary">Update password</button>
              </div>
            </form>
          </div>
        </div>
      )}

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
