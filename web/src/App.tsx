import React, { useEffect, useState } from 'react'
import {
  Bot,
  FolderPlus,
  KeyRound,
  LayoutGrid,
  LogOut,
  Menu,
  Plus,
  Radar,
  RefreshCw,
  ScrollText,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react'
import { api, DefaultEnvironmentSpec, OverviewStats, Project, PublicSSOProvider } from './api'
import { AuthScreen } from './views/AuthScreen'
import { ProjectsView } from './views/ProjectsView'
import { VaultView } from './views/VaultView'
import { SyncsView } from './views/SyncsView'
import { AgentVaultView } from './views/AgentVaultView'
import { RadarView } from './views/RadarView'
import { ProjectAccessView } from './views/ProjectAccessView'
import { ProjectAuditView } from './views/ProjectAuditView'
import { ProjectSettingsView } from './views/ProjectSettingsView'
import { GlobalSettingsView } from './views/GlobalSettingsView'
import { TeamView } from './views/TeamView'
import { ProfileView } from './views/ProfileView'
import { BaoanLogo } from './components/BaoanLogo'
import { ProjectSwitcher } from './components/ProjectSwitcher'
import { buildPath, parseLocation, Section, SECTION_TITLES, TeamTab } from './router'
import { getInitials } from './utils/format'
import { pushRecentProjectId } from './utils/projects'

function loadRecentIds(uid: string): string[] {
  if (!uid) return []
  try {
    const raw = window.localStorage.getItem(`baoan_recent_projects_${uid}`)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

function saveRecentIds(uid: string, ids: string[]) {
  if (!uid) return
  try {
    window.localStorage.setItem(`baoan_recent_projects_${uid}`, JSON.stringify(ids))
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

const PROVIDER_NAMES: Record<string, string> = {
  google: 'Google',
  entra: 'Microsoft Entra ID',
  github: 'GitHub',
  gitlab: 'GitLab',
  oidc: 'SSO',
}

export default function App() {
  const [booting, setBooting] = useState(true)
  const [needsSetup, setNeedsSetup] = useState(false)
  const [authed, setAuthed] = useState(false)
  const [smtpEnabled, setSmtpEnabled] = useState(false)
  const [localRegistrationDisabled, setLocalRegistrationDisabled] = useState(false)
  const [ssoEnforced, setSsoEnforced] = useState(false)
  const [ssoEnforcedAllowOwner, setSsoEnforcedAllowOwner] = useState(true)
  const [ssoProviders, setSsoProviders] = useState<PublicSSOProvider[]>([])
  const [authFlashError, setAuthFlashError] = useState('')
  const [userId, setUserId] = useState('')
  const [userName, setUserName] = useState('')
  const [userEmail, setUserEmail] = useState('')
  const [userRole, setUserRole] = useState('member')

  // Profile / SSO callback flash banners
  const [profileNotice, setProfileNotice] = useState('')
  const [profileError, setProfileError] = useState('')
  const initialRoute = parseLocation(window.location.pathname)
  const [teamTab, setTeamTab] = useState<TeamTab>(initialRoute.teamTab || 'users')

  // Workspace (initialized from current URL permalink)
  const [section, setSection] = useState<Section>(initialRoute.section)
  const [overview, setOverview] = useState<OverviewStats | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [defaultEnvs, setDefaultEnvs] = useState<DefaultEnvironmentSpec[]>([
    { slug: 'development', name: 'Development' },
    { slug: 'staging', name: 'Staging' },
    { slug: 'production', name: 'Production' },
  ])
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [recentProjectIds, setRecentProjectIds] = useState<string[]>([])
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
          setAuthFlashError(ssoErr)
        }
      }

      const st = await api.authStatus()
      setNeedsSetup(st.needs_setup)
      setAuthed(st.authenticated)
      setSmtpEnabled(!!st.smtp_enabled)
      setLocalRegistrationDisabled(!!st.local_registration_disabled)
      setSsoEnforced(!!st.sso_enforced)
      setSsoEnforcedAllowOwner(st.sso_enforced_allow_owner !== false)
      const providers =
        st.sso_providers && st.sso_providers.length > 0
          ? st.sso_providers
          : st.oidc_enabled
            ? [{ id: 'oidc', name: 'SSO' }]
            : []
      setSsoProviders(providers)
      if (st.authenticated) {
        await loadWorkspace()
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
    const [me, ov, projs, globalCfg] = await Promise.all([
      api.me(),
      api.overview(),
      api.listProjects(),
      api.getGlobalSettings().catch(() => null),
    ])
    setUserId(me.UserID || '')
    setUserName(me.Name || '')
    setUserEmail(me.Email || '')
    setUserRole(me.Role || 'member')
    setOverview(ov)
    setProjects(projs)
    if (globalCfg?.default_environments?.length) {
      setDefaultEnvs(globalCfg.default_environments)
    }

    const meIsOrgAdmin = me.Role === 'owner' || me.Role === 'admin'
    const route = parseLocation(window.location.pathname)
    const effectiveSection: Section =
      (route.section === 'team' || route.section === 'global-settings') && !meIsOrgAdmin ? 'vault' : route.section
    setSection(effectiveSection)
    if (effectiveSection === 'team' && route.teamTab) {
      setTeamTab(route.teamTab)
    }

    const fromURL = route.projectSlug ? projs.find((p) => p.slug === route.projectSlug) : undefined
    const chosen = fromURL || projs.find((p) => p.id === selectedProjectId) || projs[0]
    setSelectedProjectId(chosen?.id || '')

    const uid = me.UserID || ''
    const storedRecent = loadRecentIds(uid)
    const nextRecent = chosen?.id ? pushRecentProjectId(storedRecent, chosen.id) : storedRecent
    setRecentProjectIds(nextRecent)
    if (chosen?.id) {
      saveRecentIds(uid, nextRecent)
    }

    if (effectiveSection === 'team' && route.teamTab && route.teamTab !== 'users') {
      window.history.replaceState(null, '', `/team/${route.teamTab}`)
    } else {
      syncURL(effectiveSection, chosen?.slug, true)
    }
  }

  useEffect(() => {
    bootstrap()
  }, [])

  const isOrgOwner = userRole === 'owner'
  const isOrgAdmin = userRole === 'owner' || userRole === 'admin'

  useEffect(() => {
    const onPopState = () => {
      if (!authed) return
      const route = parseLocation(window.location.pathname)
      const effectiveSection: Section =
        (route.section === 'team' || route.section === 'global-settings') && !isOrgAdmin ? 'vault' : route.section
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

  useEffect(() => {
    if (!mobileMenuOpen) return
    const prevOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented) setMobileMenuOpen(false)
    }
    const mq = window.matchMedia('(min-width: 861px)')
    const onMediaChange = (e: MediaQueryListEvent) => {
      if (e.matches) setMobileMenuOpen(false)
    }
    window.addEventListener('keydown', onKeyDown)
    mq.addEventListener('change', onMediaChange)
    return () => {
      document.body.style.overflow = prevOverflow
      window.removeEventListener('keydown', onKeyDown)
      mq.removeEventListener('change', onMediaChange)
    }
  }, [mobileMenuOpen])

  const activeProject = projects.find((p) => p.id === selectedProjectId) || projects[0] || null

  useEffect(() => {
    if (!authed) {
      document.title = 'Baoan'
      return
    }
    const label = SECTION_TITLES[section]
    document.title =
      section === 'projects' || section === 'team' || section === 'global-settings' || section === 'profile' || !activeProject
        ? `${label} · Baoan`
        : `${label} — ${activeProject.name} · Baoan`
  }, [authed, section, activeProject])

  const recordRecentProject = (projectId: string) => {
    setRecentProjectIds((prev) => {
      const next = pushRecentProjectId(prev, projectId)
      saveRecentIds(userId, next)
      return next
    })
  }

  const handleToggleFavorite = async (projectId: string, favorite: boolean) => {
    setProjects((prev) => prev.map((p) => (p.id === projectId ? { ...p, is_favorite: favorite } : p)))
    try {
      await api.setProjectFavorite(projectId, favorite)
    } catch {
      // Revert optimistic update on failure
      setProjects((prev) => prev.map((p) => (p.id === projectId ? { ...p, is_favorite: !favorite } : p)))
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
      recordRecentProject(created.id)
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

  if (!authed) {
    return (
      <AuthScreen
        needsSetup={needsSetup}
        smtpEnabled={smtpEnabled}
        localRegistrationDisabled={localRegistrationDisabled}
        ssoEnforced={ssoEnforced}
        ssoEnforcedAllowOwner={ssoEnforcedAllowOwner}
        ssoProviders={ssoProviders}
        initialError={authFlashError}
        onAuthenticated={async () => {
          setNeedsSetup(false)
          setAuthed(true)
          await loadWorkspace()
        }}
      />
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
    recordRecentProject(projectId)
    const nextProj = projects.find((p) => p.id === projectId)
    const nextSection: Section =
      section === 'projects' || section === 'team' || section === 'global-settings' || section === 'profile' ? 'vault' : section
    setSection(nextSection)
    setMobileMenuOpen(false)
    syncURL(nextSection, nextProj?.slug)
  }

  const isGlobalSection = section === 'team' || section === 'global-settings' || section === 'profile'

  return (
    <div className="app-frame">
      <header className="topbar">
        <div className="topbar-left">
          <button
            type="button"
            className="btn btn-ghost btn-icon-sm mobile-menu-btn"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            aria-controls="primary-sidebar"
            onClick={() => setMobileMenuOpen((v) => !v)}
          >
            {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
          </button>

          <a
            href={buildPath('projects')}
            className="topbar-brand"
            title="All projects"
            onClick={(e) => navigate('projects', e)}
          >
            <div className="brand-icon"><BaoanLogo size={18} /></div>
            <span className="topbar-brand-name">Baoan</span>
          </a>

          <span className="topbar-sep topbar-brand-sep" aria-hidden="true">/</span>

          <ProjectSwitcher
            projects={projects}
            activeProject={activeProject}
            isProjectsOverview={section === 'projects'}
            isGlobalSection={isGlobalSection}
            recentProjectIds={recentProjectIds}
            onSelectProject={handleSelectProject}
            onToggleFavorite={handleToggleFavorite}
            onOpenAllProjects={() => navigate('projects')}
            onNewProject={() => { setMobileMenuOpen(false); setProjErr(''); setShowNewProj(true) }}
          />

          {isGlobalSection && (
            <>
              <span className="topbar-sep topbar-global-crumb" aria-hidden="true">/</span>
              <span className="topbar-crumb topbar-global-crumb">{SECTION_TITLES[section]}</span>
            </>
          )}
        </div>

        <div className="topbar-right">
          <a
            data-testid="nav-projects"
            href={buildPath('projects')}
            className={`topbar-nav-link ${section === 'projects' ? 'active' : ''}`}
            onClick={(e) => navigate('projects', e)}
          >
            <LayoutGrid size={14} />
            <span>Projects</span>
            {projects.length > 0 && <span className="tab-count">{projects.length}</span>}
          </a>
          <button
            type="button"
            className="btn btn-sm btn-primary topbar-new-btn"
            data-testid="new-project-btn"
            onClick={() => { setMobileMenuOpen(false); setProjErr(''); setShowNewProj(true) }}
          >
            <Plus size={13} /> <span className="topbar-new-label">New project</span>
          </button>
        </div>
      </header>

      <div className="shell">
        {mobileMenuOpen && (
          <div
            className="sidebar-backdrop"
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
          />
        )}

        <aside id="primary-sidebar" className={`sidebar ${mobileMenuOpen ? 'mobile-open' : ''}`}>
        <div className="mobile-sidebar-projects">
          <a
            data-testid="mobile-nav-projects"
            href={buildPath('projects')}
            className={`nav-btn ${section === 'projects' ? 'active' : ''}`}
            onClick={(e) => navigate('projects', e)}
          >
            <span className="nav-btn-left"><LayoutGrid size={15} /> All projects</span>
            {projects.length > 0 && <span className="nav-meta">{projects.length}</span>}
          </a>
          <button
            type="button"
            data-testid="mobile-new-project-btn"
            className="nav-btn"
            onClick={() => { setMobileMenuOpen(false); setProjErr(''); setShowNewProj(true) }}
          >
            <span className="nav-btn-left"><FolderPlus size={15} /> New project</span>
          </button>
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
                <span className="nav-meta nav-meta-alert">{activeProject.open_finding_count}</span>
              )}
            </a>

            <div className="nav-group-label" style={{ marginTop: 8 }}>Project</div>
            <a
              data-testid="nav-access"
              href={buildPath('access', activeProject.slug)}
              className={`nav-btn ${section === 'access' ? 'active' : ''}`}
              onClick={(e) => navigate('access', e)}
            >
              <span className="nav-btn-left"><ShieldCheck size={15} /> Access</span>
            </a>
            <a
              data-testid="nav-audit"
              href={buildPath('audit', activeProject.slug)}
              className={`nav-btn ${section === 'audit' ? 'active' : ''}`}
              onClick={(e) => navigate('audit', e)}
            >
              <span className="nav-btn-left"><ScrollText size={15} /> Audit</span>
            </a>
            <a
              data-testid="nav-settings"
              href={buildPath('settings', activeProject.slug)}
              className={`nav-btn ${section === 'settings' ? 'active' : ''}`}
              onClick={(e) => navigate('settings', e)}
            >
              <span className="nav-btn-left"><Settings size={15} /> Settings</span>
            </a>

            {isOrgAdmin && (
              <>
                <div className="nav-group-label" style={{ marginTop: 8 }}>Global</div>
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
                <a
                  data-testid="nav-global-settings"
                  href={buildPath('global-settings')}
                  className={`nav-btn ${section === 'global-settings' ? 'active' : ''}`}
                  onClick={(e) => navigate('global-settings', e)}
                >
                  <span className="nav-btn-left"><SlidersHorizontal size={15} /> Settings</span>
                </a>
              </>
            )}
          </nav>
        )}

        {!activeProject && isOrgAdmin && (
          <nav className="nav" aria-label="Organization navigation">
            <div className="nav-group-label">Global</div>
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
            <a
              data-testid="nav-global-settings"
              href={buildPath('global-settings')}
              className={`nav-btn ${section === 'global-settings' ? 'active' : ''}`}
              onClick={(e) => navigate('global-settings', e)}
            >
              <span className="nav-btn-left"><SlidersHorizontal size={15} /> Settings</span>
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
              await bootstrap()
            }}
          >
            <LogOut size={14} />
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="container">
          {section === 'projects' ? (
            <ProjectsView
              projects={projects}
              activeProjectId={activeProject?.id || ''}
              onSelectProject={handleSelectProject}
              onToggleFavorite={handleToggleFavorite}
              onNewProject={() => { setMobileMenuOpen(false); setProjErr(''); setShowNewProj(true) }}
            />
          ) : section === 'profile' ? (
            <ProfileView
              canManageSSO={isOrgAdmin}
              projects={projects}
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
          ) : section === 'global-settings' && isOrgAdmin ? (
            <GlobalSettingsView
              isOrgOwner={isOrgOwner}
              onSettingsUpdated={(cfg) => {
                if (cfg.default_environments?.length) {
                  setDefaultEnvs(cfg.default_environments)
                }
              }}
              onSSOPolicyUpdated={(pol) => {
                setLocalRegistrationDisabled(pol.disable_local_registration || pol.enforce_sso)
                setSsoEnforced(pol.enforce_sso)
                setSsoEnforcedAllowOwner(pol.enforce_sso_allow_owner)
              }}
              onOpenSSOProviders={() => {
                setTeamTab('sso')
                navigate('team')
              }}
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
              {section === 'syncs' && <SyncsView project={activeProject} isOrgAdmin={isOrgAdmin} onRefreshOverview={loadWorkspace} />}
              {section === 'agent' && <AgentVaultView project={activeProject} proxyPort={overview?.agent_proxy_port || '8443'} />}
              {section === 'radar' && <RadarView project={activeProject} onRefreshOverview={loadWorkspace} />}
              {section === 'access' && (
                <ProjectAccessView
                  project={activeProject}
                  isOrgAdmin={isOrgAdmin}
                  isOrgOwner={isOrgOwner}
                />
              )}
              {section === 'audit' && <ProjectAuditView project={activeProject} />}
              {section === 'settings' && (
                <ProjectSettingsView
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
      </div>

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
                  Includes {defaultEnvs.map((e) => e.name).join(', ')} environment{defaultEnvs.length === 1 ? '' : 's'} by default.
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
