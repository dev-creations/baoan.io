import React, { useEffect, useState } from 'react'
import {
  Bot,
  FolderKey,
  Infinity as InfinityIcon,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Plus,
  Radar,
  RefreshCw,
  Shield,
} from 'lucide-react'
import { api, OverviewStats, Project } from './api'
import { VaultView } from './views/VaultView'
import { SyncsView } from './views/SyncsView'
import { AgentVaultView } from './views/AgentVaultView'
import { RadarView } from './views/RadarView'
import { TokensAuditView } from './views/TokensAuditView'

type Section = 'overview' | 'vault' | 'syncs' | 'agent' | 'radar' | 'tokens'

export default function App() {
  const [booting, setBooting] = useState(true)
  const [needsSetup, setNeedsSetup] = useState(false)
  const [authed, setAuthed] = useState(false)
  const [oidcEnabled, setOidcEnabled] = useState(false)
  const [userEmail, setUserEmail] = useState('')

  // Auth form
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState('')

  // App state
  const [section, setSection] = useState<Section>('overview')
  const [overview, setOverview] = useState<OverviewStats | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [showNewProj, setShowNewProj] = useState(false)
  const [projName, setProjName] = useState('')
  const [projDesc, setProjDesc] = useState('')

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
    setUserEmail(me.Email || me.Name || 'operator')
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
    }
  }

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault()
    const created = await api.createProject({ name: projName, description: projDesc })
    setProjName('')
    setProjDesc('')
    setShowNewProj(false)
    await loadWorkspace()
    setSelectedProjectId(created.id)
    setSection('vault')
  }

  const activeProject = projects.find((p) => p.id === selectedProjectId) || projects[0] || null

  if (booting) {
    return (
      <div className="auth-screen">
        <div className="mono" style={{ color: 'var(--text-muted)' }}>INITIALIZING BAOAN CRYPTOSYSTEM...</div>
      </div>
    )
  }

  if (!authed) {
    return (
      <div className="auth-screen">
        <div className="auth-card">
          <div className="brand-lockup" style={{ padding: 0, marginBottom: 18 }}>
            <div className="brand-title">
              <div className="brand-mark">BN</div>
              <span>baoan.io</span>
            </div>
            <span className="badge jade">MIT · UNLIMITED</span>
          </div>
          <h2 style={{ fontSize: 20, marginBottom: 6 }}>
            {needsSetup ? 'Initialize Self-Hosted Vault' : 'Operator Sign In'}
          </h2>
          <p style={{ color: 'var(--text-muted)', marginTop: 0, marginBottom: 18, fontSize: 13 }}>
            {needsSetup
              ? 'Create the first administrator account. Zero telemetry, zero paywall caps.'
              : 'Authenticate to access encrypted vaults, unlimited syncs, Agent Vault, and Radar.'}
          </p>
          {authError && <div className="banner crimson">{authError}</div>}
          <form className="form-grid" onSubmit={handleAuthSubmit}>
            {needsSetup && (
              <div>
                <label className="field-label">Display Name</label>
                <input className="input" required placeholder="Admin Operator" value={name} onChange={(e) => setName(e.target.value)} />
              </div>
            )}
            <div>
              <label className="field-label">Email</label>
              <input className="input" type="email" required placeholder="admin@baoan.local" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div>
              <label className="field-label">Password (min. 8 chars)</label>
              <input className="input" type="password" required minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-primary" style={{ marginTop: 4 }}>
              <Lock size={14} /> {needsSetup ? 'Create Admin & Unlock Vault' : 'Unlock Vault'}
            </button>
          </form>
          {oidcEnabled && !needsSetup && (
            <div style={{ marginTop: 12 }}>
              <a className="btn" style={{ width: '100%' }} href="/api/v1/auth/oidc/login">
                Continue with OIDC SSO (Free)
              </a>
            </div>
          )}
        </div>
      </div>
    )
  }

  return (
    <div className="app-shell">
      {/* Signature Top Telemetry Ribbon */}
      <header className="telemetry-ribbon">
        <div className="ribbon-group">
          <span className="ribbon-pill jade">
            <span className="dot" /> ENVELOPE: {overview?.encryption_algo || 'AES-256-GCM'}
          </span>
          <span className="ribbon-pill jade">
            <InfinityIcon size={12} /> SYNCS: {overview?.syncs ?? 0} / ∞ UNLIMITED
          </span>
          <span className="ribbon-pill amber">
            <span className="dot" /> AGENT PROXY :{overview?.agent_proxy_port || '8443'} ({overview?.active_agent_sessions ?? 0} LIVE)
          </span>
          <span className={`ribbon-pill ${(overview?.open_findings ?? 0) > 0 ? 'crimson' : ''}`}>
            <span className="dot" /> RADAR LEAKS: {overview?.open_findings ?? 0}
          </span>
        </div>
        <div className="ribbon-group">
          <span>MIT OPEN SOURCE</span>
          <span style={{ color: 'var(--text-secondary)' }}>{userEmail}</span>
        </div>
      </header>

      <div className="workspace-body">
        <aside className="sidebar">
          <div className="brand-lockup">
            <div className="brand-title">
              <div className="brand-mark">BN</div>
              <span>baoan.io</span>
            </div>
            <span className="brand-badge">v1.0</span>
          </div>

          <div className="project-picker">
            <label className="field-label">Active Project</label>
            <div style={{ display: 'flex', gap: 6 }}>
              <select
                className="select"
                value={activeProject?.id || ''}
                onChange={(e) => setSelectedProjectId(e.target.value)}
              >
                {projects.length === 0 && <option value="">No projects yet</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name} ({p.slug})</option>
                ))}
              </select>
              <button className="btn btn-sm" title="Create Project" onClick={() => setShowNewProj(true)}>
                <Plus size={14} />
              </button>
            </div>
          </div>

          <nav className="nav-section">
            <button className={`nav-item ${section === 'overview' ? 'active' : ''}`} onClick={() => setSection('overview')}>
              <span className="nav-item-left"><LayoutDashboard size={15} /> Overview</span>
              <span className="nav-count">{projects.length}</span>
            </button>
            <button className={`nav-item ${section === 'vault' ? 'active' : ''}`} onClick={() => setSection('vault')} disabled={!activeProject}>
              <span className="nav-item-left"><FolderKey size={15} /> Secrets Vault</span>
              <span className="nav-count">{activeProject?.secret_count ?? 0}</span>
            </button>
            <button className={`nav-item ${section === 'syncs' ? 'active' : ''}`} onClick={() => setSection('syncs')} disabled={!activeProject}>
              <span className="nav-item-left"><RefreshCw size={15} /> Syncs</span>
              <span className="nav-count">{activeProject?.sync_count ?? 0}/∞</span>
            </button>
            <button className={`nav-item ${section === 'agent' ? 'active' : ''}`} onClick={() => setSection('agent')} disabled={!activeProject}>
              <span className="nav-item-left"><Bot size={15} /> Agent Vault</span>
              <span className="nav-count">{overview?.agent_bundles ?? 0}</span>
            </button>
            <button className={`nav-item ${section === 'radar' ? 'active' : ''}`} onClick={() => setSection('radar')} disabled={!activeProject}>
              <span className="nav-item-left"><Radar size={15} /> Radar Scanning</span>
              <span className="nav-count">{activeProject?.open_finding_count ?? 0}</span>
            </button>
            <button className={`nav-item ${section === 'tokens' ? 'active' : ''}`} onClick={() => setSection('tokens')} disabled={!activeProject}>
              <span className="nav-item-left"><KeyRound size={15} /> Tokens &amp; Audit</span>
            </button>
          </nav>

          <div className="sidebar-footer">
            <button
              className="btn"
              onClick={async () => {
                await api.logout()
                setAuthed(false)
              }}
            >
              <LogOut size={14} /> Sign Out
            </button>
          </div>
        </aside>

        <main className="main-pane">
          {section === 'overview' && (
            <div>
              <div className="page-header">
                <div>
                  <h1 className="page-title">Security Posture &amp; Projects</h1>
                  <div className="page-sub">Self-hosted secret management, unlimited sync pipelines, zero-credential AI Agent Vault, and Radar leak detection.</div>
                </div>
                <button className="btn btn-primary" onClick={() => setShowNewProj(true)}>
                  <Plus size={14} /> New Project
                </button>
              </div>

              <div className="stats-grid">
                <div className="stat-card">
                  <div className="stat-label">Encrypted Secrets</div>
                  <div className="stat-value">{overview?.secrets ?? 0} <span className="stat-hint">AES-256-GCM</span></div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Active Syncs</div>
                  <div className="stat-value">{overview?.syncs ?? 0} <span className="stat-hint">/ ∞ UNLIMITED</span></div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Agent Vault Bundles</div>
                  <div className="stat-value">{overview?.agent_bundles ?? 0} <span className="stat-hint">:{overview?.agent_proxy_port}</span></div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Open Radar Leaks</div>
                  <div className="stat-value" style={{ color: (overview?.open_findings ?? 0) > 0 ? '#fca5a5' : 'var(--text-primary)' }}>
                    {overview?.open_findings ?? 0}
                  </div>
                </div>
              </div>

              <div className="panel" style={{ marginBottom: 16 }}>
                <div className="panel-header">
                  <div className="panel-title"><Shield size={15} /> Projects ({projects.length})</div>
                </div>
                <div className="table-wrap">
                  {projects.length === 0 ? (
                    <div className="empty-state">
                      No projects yet. Click <strong>New Project</strong> to generate your first per-project AES-256 DEK and start managing secrets.
                    </div>
                  ) : (
                    <table>
                      <thead>
                        <tr><th>Project</th><th>Environments</th><th>Secrets</th><th>Syncs</th><th>Open Leaks</th><th style={{ textAlign: 'right' }}>Open</th></tr>
                      </thead>
                      <tbody>
                        {projects.map((p) => (
                          <tr key={p.id}>
                            <td>
                              <div style={{ fontWeight: 600 }}>{p.name}</div>
                              <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{p.slug} · key v{p.key_version}</div>
                            </td>
                            <td>
                              <div className="actions-row">
                                {(p.environments || []).map((e) => <span key={e.id} className="badge">{e.slug}</span>)}
                              </div>
                            </td>
                            <td className="mono">{p.secret_count}</td>
                            <td className="mono">{p.sync_count} / ∞</td>
                            <td className="mono">{p.open_finding_count}</td>
                            <td style={{ textAlign: 'right' }}>
                              <button className="btn btn-sm btn-primary" onClick={() => { setSelectedProjectId(p.id); setSection('vault') }}>
                                Open Vault
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              <div className="panel">
                <div className="panel-header"><div className="panel-title">Quickstart CLI &amp; Agent Commands</div></div>
                <div className="panel-body">
                  <div className="code-block">
                    {`# 1. Inject secrets directly into any process without writing .env to disk
baoan run --project ${activeProject?.slug || 'my-app'} --env development -- npm run dev

# 2. Scan a local repository & Git history for leaked credentials (CI/pre-commit)
baoan scan . --git --fail-on-findings --report --project ${activeProject?.slug || 'my-app'}

# 3. Run an AI agent with ZERO raw API keys via Baoan Agent Vault Proxy
baoan agent exec --session bn_ag_... -- claude`}
                  </div>
                </div>
              </div>
            </div>
          )}

          {section === 'vault' && activeProject && <VaultView project={activeProject} onRefreshProjects={loadWorkspace} />}
          {section === 'syncs' && activeProject && <SyncsView project={activeProject} onRefreshOverview={loadWorkspace} />}
          {section === 'agent' && activeProject && <AgentVaultView project={activeProject} proxyPort={overview?.agent_proxy_port || '8443'} />}
          {section === 'radar' && activeProject && <RadarView project={activeProject} onRefreshOverview={loadWorkspace} />}
          {section === 'tokens' && activeProject && <TokensAuditView project={activeProject} />}
        </main>
      </div>

      {showNewProj && (
        <div className="modal-backdrop" onClick={() => setShowNewProj(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Create New Vault Project</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateProject}>
              <div>
                <label className="field-label">Project Name</label>
                <input className="input" required placeholder="e.g. Core API Platform" value={projName} onChange={(e) => setProjName(e.target.value)} />
              </div>
              <div>
                <label className="field-label">Description</label>
                <input className="input" placeholder="Optional description" value={projDesc} onChange={(e) => setProjDesc(e.target.value)} />
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Automatically generates a dedicated 256-bit DEK encrypted with the root Master Key, plus <code>development</code>, <code>staging</code>, and <code>production</code> environments.
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowNewProj(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create Project</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
