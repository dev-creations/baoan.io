import React, { useEffect, useState } from 'react'
import { Check, Copy, Link2, Mail, Plus, Send, Settings, Trash2, Users, X } from 'lucide-react'
import { api, SMTPSettings, SSOProviderConfig, UserAccount, UserInvite } from '../api'
import { ProviderIcon } from '../components/ProviderIcon'
import { TeamTab } from '../router'

interface Props {
  currentUserId: string
  currentUserEmail?: string
  currentUserRole: string
  initialTab?: TeamTab
  onSMTPChanged?: (enabled: boolean) => void
}

const formatRole = (r: string) => (r ? r.charAt(0).toUpperCase() + r.slice(1) : 'Member')

const PROVIDER_META: Record<string, { desc: string; setupHint: string; baseLabel?: string; basePlaceholder?: string }> = {
  google: {
    desc: 'Sign in with Google Workspace or personal Google accounts (OIDC + PKCE).',
    setupHint: 'Create an OAuth 2.0 Web Client in Google Cloud Console → APIs & Services → Credentials and add the callback URL above as an Authorized redirect URI.',
  },
  github: {
    desc: 'Sign in with GitHub.com or GitHub Enterprise Server OAuth Apps.',
    setupHint: 'Create an OAuth App in GitHub → Settings → Developer settings → OAuth Apps and paste the callback URL above as the Authorization callback URL.',
    baseLabel: 'GitHub base URL',
    basePlaceholder: 'https://github.com',
  },
  gitlab: {
    desc: 'Sign in with GitLab.com or self-hosted GitLab instances (OIDC + PKCE).',
    setupHint: 'Create an Application in GitLab → Preferences (or Admin) → Applications with scopes "openid", "profile", and "email", and add the callback URL above.',
    baseLabel: 'GitLab base URL',
    basePlaceholder: 'https://gitlab.com',
  },
  oidc: {
    desc: 'Connect any standard OpenID Connect provider (Authentik, Keycloak, Okta, Entra ID).',
    setupHint: 'Register an OIDC client with scopes "openid", "email", and "profile" and paste the callback URL above as the Redirect URI.',
    baseLabel: 'Issuer URL',
    basePlaceholder: 'https://auth.example.com/application/o/baoan/',
  },
}

export function TeamView({ currentUserId, currentUserEmail = '', currentUserRole, initialTab = 'users', onSMTPChanged }: Props) {
  const isOrgOwner = currentUserRole === 'owner'
  const canManageSSO = currentUserRole === 'owner' || currentUserRole === 'admin'
  const [tab, setTab] = useState<TeamTab>(canManageSSO ? initialTab : 'users')
  const [users, setUsers] = useState<UserAccount[]>([])
  const [invites, setInvites] = useState<UserInvite[]>([])
  const [ssoProviders, setSsoProviders] = useState<SSOProviderConfig[]>([])
  const [smtpCfg, setSmtpCfg] = useState<SMTPSettings | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Invite drawer
  const [showInvite, setShowInvite] = useState(false)
  const [invEmail, setInvEmail] = useState('')
  const [invName, setInvName] = useState('')
  const [invRole, setInvRole] = useState('member')
  const [invTTL, setInvTTL] = useState(48)
  const [invSendEmail, setInvSendEmail] = useState(true)
  const [invBusy, setInvBusy] = useState(false)
  const [invErr, setInvErr] = useState('')
  const [createdInvite, setCreatedInvite] = useState<{ url: string; email: string; emailSent: boolean; emailError: string } | null>(null)

  // Direct create user drawer
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('member')
  const [sendWelcomeEmail, setSendWelcomeEmail] = useState(true)
  const [createBusy, setCreateBusy] = useState(false)
  const [createErr, setCreateErr] = useState('')

  // SMTP & Alerts form state
  const [smtpEnabled, setSmtpEnabled] = useState(false)
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpPort, setSmtpPort] = useState(587)
  const [smtpUsername, setSmtpUsername] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpClearPassword, setSmtpClearPassword] = useState(false)
  const [smtpFromEmail, setSmtpFromEmail] = useState('')
  const [smtpFromName, setSmtpFromName] = useState('Baoan')
  const [smtpTLSMode, setSmtpTLSMode] = useState<'starttls' | 'tls' | 'none'>('starttls')
  const [smtpSkipVerify, setSmtpSkipVerify] = useState(false)
  const [alertRadar, setAlertRadar] = useState(true)
  const [alertSync, setAlertSync] = useState(true)
  const [alertExtra, setAlertExtra] = useState('')
  const [smtpBusy, setSmtpBusy] = useState(false)
  const [smtpErr, setSmtpErr] = useState('')
  const [testTo, setTestTo] = useState(currentUserEmail)
  const [testBusy, setTestBusy] = useState(false)
  const [testErr, setTestErr] = useState('')
  const [testOk, setTestOk] = useState('')

  // Configure SSO drawer
  const [editingProvider, setEditingProvider] = useState<SSOProviderConfig | null>(null)
  const [ssoEnabled, setSsoEnabled] = useState(true)
  const [ssoDisplayName, setSsoDisplayName] = useState('')
  const [ssoIssuerURL, setSsoIssuerURL] = useState('')
  const [ssoClientID, setSsoClientID] = useState('')
  const [ssoClientSecret, setSsoClientSecret] = useState('')
  const [ssoErr, setSsoErr] = useState('')
  const [ssoBusy, setSsoBusy] = useState(false)
  const [copiedId, setCopiedId] = useState('')

  useEffect(() => {
    if (canManageSSO && initialTab) {
      setTab(initialTab)
    }
  }, [initialTab, canManageSSO])

  const hydrateSMTPForm = (cfg: SMTPSettings) => {
    setSmtpCfg(cfg)
    setSmtpEnabled(cfg.enabled)
    setSmtpHost(cfg.host || '')
    setSmtpPort(cfg.port || 587)
    setSmtpUsername(cfg.username || '')
    setSmtpPassword('')
    setSmtpClearPassword(false)
    setSmtpFromEmail(cfg.from_email || '')
    setSmtpFromName(cfg.from_name || 'Baoan')
    setSmtpTLSMode(cfg.tls_mode || 'starttls')
    setSmtpSkipVerify(!!cfg.skip_tls_verify)
    setAlertRadar(cfg.alert_radar_findings)
    setAlertSync(cfg.alert_sync_failures)
    setAlertExtra(cfg.alert_extra_recipients || '')
    onSMTPChanged?.(cfg.enabled && !!cfg.host && !!cfg.from_email)
  }

  useEffect(() => {
    if (currentUserEmail && !testTo) {
      setTestTo(currentUserEmail)
    }
  }, [currentUserEmail])

  const load = async () => {
    setError('')
    try {
      const [u, inv] = await Promise.all([api.listUsers(), api.listInvites()])
      setUsers(u)
      setInvites(inv)
      if (canManageSSO) {
        const [provs, smtp] = await Promise.all([api.listSSOProviders(), api.getSMTPSettings()])
        setSsoProviders(provs)
        hydrateSMTPForm(smtp)
      }
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    load()
  }, [canManageSSO])

  const smtpActive = !!(smtpCfg?.enabled && smtpCfg.host && smtpCfg.from_email)

  const handleCreateInvite = async (e: React.FormEvent) => {
    e.preventDefault()
    setInvErr('')
    setNotice('')
    setInvBusy(true)
    try {
      const res = await api.createInvite({
        email: invEmail,
        name: invName,
        role: isOrgOwner ? invRole : 'member',
        ttl_hours: invTTL,
        send_email: smtpActive && invSendEmail,
      })
      setShowInvite(false)
      setInvEmail('')
      setInvName('')
      setInvRole('member')
      setCreatedInvite({
        url: res.invite_url,
        email: res.invite.email,
        emailSent: !!res.email_sent,
        emailError: res.email_error || '',
      })
      await load()
    } catch (err) {
      setInvErr((err as Error).message)
    } finally {
      setInvBusy(false)
    }
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreateErr('')
    setNotice('')
    setCreateBusy(true)
    try {
      const res = await api.createUser({
        email,
        name,
        password,
        role: isOrgOwner ? role : 'member',
        send_welcome_email: smtpActive && sendWelcomeEmail,
      })
      setShowCreate(false)
      setName('')
      setEmail('')
      setPassword('')
      setRole('member')
      if (res.email_sent) {
        setNotice(`User account created and welcome email sent to ${res.email}.`)
      } else if (res.email_error) {
        setNotice(`User account created for ${res.email}, but welcome email failed: ${res.email_error}`)
      } else {
        setNotice('User account created.')
      }
      await load()
    } catch (err) {
      setCreateErr((err as Error).message)
    } finally {
      setCreateBusy(false)
    }
  }

  const handleSaveSMTP = async (e: React.FormEvent) => {
    e.preventDefault()
    setSmtpErr('')
    setNotice('')
    setTestOk('')
    setTestErr('')
    setSmtpBusy(true)
    try {
      const saved = await api.updateSMTPSettings({
        enabled: smtpEnabled,
        host: smtpHost,
        port: Number(smtpPort) || 587,
        username: smtpUsername,
        password: smtpPassword,
        clear_password: smtpClearPassword,
        from_email: smtpFromEmail,
        from_name: smtpFromName,
        tls_mode: smtpTLSMode,
        skip_tls_verify: smtpSkipVerify,
        alert_radar_findings: alertRadar,
        alert_sync_failures: alertSync,
        alert_extra_recipients: alertExtra,
      })
      hydrateSMTPForm(saved)
      setNotice('SMTP & email alert settings saved.')
    } catch (err) {
      setSmtpErr((err as Error).message)
    } finally {
      setSmtpBusy(false)
    }
  }

  const handleRemoveSMTP = async () => {
    if (!confirm('Remove stored SMTP settings? Outbound emails (invitations, password resets, and security alerts) will be disabled.')) return
    setSmtpErr('')
    setNotice('')
    setSmtpBusy(true)
    try {
      await api.deleteSMTPSettings()
      setNotice('SMTP settings removed.')
      await load()
    } catch (err) {
      setSmtpErr((err as Error).message)
    } finally {
      setSmtpBusy(false)
    }
  }

  const handleTestSMTP = async (e: React.FormEvent) => {
    e.preventDefault()
    setTestErr('')
    setTestOk('')
    setTestBusy(true)
    try {
      const res = await api.testSMTPSettings(testTo.trim() || undefined)
      setTestOk(`Test email sent to ${res.to}.`)
    } catch (err) {
      setTestErr((err as Error).message)
    } finally {
      setTestBusy(false)
    }
  }

  const handleRoleChange = async (u: UserAccount, nextRole: string) => {
    setError('')
    try {
      await api.updateUserRole(u.id, nextRole)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleDelete = async (u: UserAccount) => {
    if (!confirm(`Delete user "${u.email}"? This revokes all their sessions and project memberships.`)) return
    setError('')
    try {
      await api.deleteUser(u.id)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRevokeInvite = async (inv: UserInvite) => {
    setError('')
    try {
      await api.revokeInvite(inv.id)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const openEditSSO = (cfg: SSOProviderConfig) => {
    setEditingProvider(cfg)
    setSsoEnabled(cfg.source === 'unconfigured' ? true : cfg.enabled)
    setSsoDisplayName(cfg.display_name)
    setSsoIssuerURL(cfg.issuer_url || '')
    setSsoClientID(cfg.client_id || '')
    setSsoClientSecret('')
    setSsoErr('')
  }

  const handleSaveSSO = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editingProvider) return
    setSsoErr('')
    setNotice('')
    setSsoBusy(true)
    try {
      await api.upsertSSOProvider(editingProvider.provider, {
        enabled: ssoEnabled,
        display_name: ssoDisplayName,
        issuer_url: ssoIssuerURL,
        client_id: ssoClientID,
        client_secret: ssoClientSecret,
      })
      setEditingProvider(null)
      setNotice(`${editingProvider.display_name} SSO settings saved.`)
      await load()
    } catch (err) {
      setSsoErr((err as Error).message)
    } finally {
      setSsoBusy(false)
    }
  }

  const handleRemoveSSO = async () => {
    if (!editingProvider) return
    if (!confirm(`Remove ${editingProvider.display_name} SSO configuration? Users will no longer be able to sign in with ${editingProvider.display_name}.`)) return
    setSsoErr('')
    setSsoBusy(true)
    try {
      await api.deleteSSOProvider(editingProvider.provider)
      setEditingProvider(null)
      setNotice(`${editingProvider.display_name} SSO configuration removed.`)
      await load()
    } catch (err) {
      setSsoErr((err as Error).message)
    } finally {
      setSsoBusy(false)
    }
  }

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedId(id)
    setTimeout(() => setCopiedId(''), 1500)
  }

  const enabledCount = ssoProviders.filter((p) => p.enabled).length

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Team</h1>
          <p className="page-desc">
            Manage organization accounts{canManageSSO ? ', Single Sign-On providers, and outbound SMTP email alerts' : ''}. Owners hold full control over all projects and roles; admins access all projects; members access projects they are explicitly assigned to.
          </p>
        </div>
        {tab === 'users' && (
          <div className="row">
            <button
              className="btn"
              onClick={() => {
                setCreateErr('')
                setRole('member')
                setSendWelcomeEmail(smtpActive)
                setShowCreate(true)
              }}
            >
              <Plus size={14} /> Create manually
            </button>
            <button
              className="btn btn-primary"
              onClick={() => {
                setInvErr('')
                setInvRole('member')
                setInvSendEmail(smtpActive)
                setShowInvite(true)
              }}
            >
              <Link2 size={14} /> Invite user
            </button>
          </div>
        )}
      </div>

      {canManageSSO && (
        <div className="seg-tabs">
          <button
            className={`seg-tab ${tab === 'users' ? 'active' : ''}`}
            onClick={() => {
              setTab('users')
              window.history.replaceState(null, '', '/team')
            }}
          >
            Users <span className="tab-count">{users.length}</span>
          </button>
          <button
            className={`seg-tab ${tab === 'sso' ? 'active' : ''}`}
            onClick={() => {
              setTab('sso')
              window.history.replaceState(null, '', '/team/sso')
            }}
          >
            SSO Providers <span className="tab-count">{enabledCount}</span>
          </button>
          <button
            className={`seg-tab ${tab === 'email' ? 'active' : ''}`}
            onClick={() => {
              setTab('email')
              window.history.replaceState(null, '', '/team/email')
            }}
          >
            Email &amp; Alerts <span className="tab-count">{smtpActive ? 'On' : 'Off'}</span>
          </button>
        </div>
      )}

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      {createdInvite && (
        <div className={`alert ${createdInvite.emailError ? 'info' : 'ok'}`}>
          <div className="row-between">
            <span style={{ fontWeight: 500 }}>
              {createdInvite.emailSent
                ? `Invitation email sent to ${createdInvite.email}. One-time link (also copyable below):`
                : createdInvite.emailError
                  ? `Invite link created for ${createdInvite.email}, but email delivery failed (${createdInvite.emailError}) — copy link below:`
                  : 'One-time invite link created — share it with the user (shown once):'}
            </span>
            <div className="row">
              <button className="btn btn-sm" onClick={() => copyText('invite-url', createdInvite.url)}>
                {copiedId === 'invite-url' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'invite-url' ? 'Copied' : 'Copy link'}
              </button>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setCreatedInvite(null)}>
                <X size={14} />
              </button>
            </div>
          </div>
          <div className="code-box">{createdInvite.url}</div>
        </div>
      )}

      {tab === 'users' && (
        <div className="form-stack" style={{ gap: 20 }}>
          <div className="card">
            <div className="table-scroll">
              {users.length === 0 ? (
                <div className="empty">
                  <div className="empty-icon"><Users size={18} /></div>
                  <div className="empty-title">No users</div>
                </div>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>User</th>
                      <th>Organization role</th>
                      <th>Created</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => {
                      const canDelete = u.id !== currentUserId && (isOrgOwner || u.role === 'member')
                      return (
                        <tr key={u.id}>
                          <td>
                            <div style={{ fontWeight: 500 }}>
                              {u.name} {u.id === currentUserId && <span className="tag" style={{ marginLeft: 6 }}>You</span>}
                            </div>
                            <div className="hint mono">{u.email}</div>
                          </td>
                          <td style={{ width: 170 }}>
                            {isOrgOwner ? (
                              <select
                                className="select-clean"
                                value={u.role}
                                onChange={(e) => handleRoleChange(u, e.target.value)}
                              >
                                <option value="owner">Owner</option>
                                <option value="admin">Admin</option>
                                <option value="member">Member</option>
                              </select>
                            ) : (
                              <span className="tag">{formatRole(u.role)}</span>
                            )}
                          </td>
                          <td className="hint">{new Date(u.created_at).toLocaleDateString()}</td>
                          <td style={{ textAlign: 'right' }}>
                            {canDelete && (
                              <button className="btn btn-ghost btn-icon-sm" title="Delete user" onClick={() => handleDelete(u)}>
                                <Trash2 size={14} />
                              </button>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          {invites.length > 0 && (
            <div className="card">
              <div className="card-header">
                <span className="card-title">Pending invitations</span>
                <span className="tab-count">{invites.length}</span>
              </div>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Expires</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {invites.map((inv) => {
                      const canRevoke = isOrgOwner || inv.role === 'member'
                      return (
                        <tr key={inv.id}>
                          <td>
                            <div className="mono" style={{ fontWeight: 500, fontSize: 12.5 }}>{inv.email}</div>
                            {inv.name && <div className="hint">{inv.name}</div>}
                          </td>
                          <td><span className="tag">{formatRole(inv.role)}</span></td>
                          <td className="hint">{new Date(inv.expires_at).toLocaleString()}</td>
                          <td style={{ textAlign: 'right' }}>
                            {canRevoke && (
                              <button className="btn btn-ghost btn-icon-sm" title="Revoke invitation" onClick={() => handleRevokeInvite(inv)}>
                                <Trash2 size={14} />
                              </button>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'sso' && canManageSSO && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">Login providers</span>
            <span className="hint">Client secrets are encrypted at rest with AES-256-GCM.</span>
          </div>
          <div className="card-body">
            <div className="sso-list">
              {ssoProviders.map((cfg) => {
                const meta = PROVIDER_META[cfg.provider]
                return (
                  <div key={cfg.provider} className="sso-row">
                    <div className="sso-row-left">
                      <div className="sso-icon-box">
                        <ProviderIcon provider={cfg.provider} size={17} />
                      </div>
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 500, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span>{cfg.display_name}</span>
                          {cfg.enabled ? (
                            <span className="status-dot ok">Enabled</span>
                          ) : (
                            <span className="status-dot">Not configured</span>
                          )}
                          {cfg.source === 'env' && <span className="tag">Env</span>}
                        </div>
                        <div className="hint" style={{ marginTop: 2 }}>{meta?.desc}</div>
                      </div>
                    </div>
                    <div className="row" style={{ flexWrap: 'nowrap' }}>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        title="Copy OAuth callback URL"
                        onClick={() => copyText(cfg.provider, cfg.callback_url)}
                      >
                        {copiedId === cfg.provider ? <Check size={12} /> : <Copy size={12} />}
                        {copiedId === cfg.provider ? 'Copied' : 'Callback URL'}
                      </button>
                      {cfg.source === 'env' ? (
                        <span className="hint" style={{ padding: '0 6px' }}>Managed via env</span>
                      ) : (
                        <button type="button" className="btn btn-sm" onClick={() => openEditSSO(cfg)}>
                          <Settings size={13} /> Configure
                        </button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      )}

      {tab === 'email' && canManageSSO && (
        <div className="form-stack" style={{ gap: 20 }}>
          <div className="card">
            <div className="card-header">
              <div className="row" style={{ gap: 8 }}>
                <Mail size={15} />
                <span className="card-title">SMTP &amp; Notification Alerts</span>
                {smtpActive ? (
                  <span className="status-dot ok">Enabled</span>
                ) : (
                  <span className="status-dot">Not configured</span>
                )}
                {smtpCfg?.source === 'env' && <span className="tag">Env</span>}
              </div>
              <span className="hint">SMTP passwords are encrypted at rest with AES-256-GCM.</span>
            </div>
            <form onSubmit={handleSaveSMTP}>
              <div className="card-body form-stack">
                {smtpErr && <div className="alert err" style={{ marginBottom: 0 }}>{smtpErr}</div>}
                {smtpCfg?.source === 'env' && (
                  <div className="alert info" style={{ marginBottom: 0 }}>
                    SMTP configuration is managed via <code className="mono">BAOAN_SMTP_*</code> environment variables. Update your deployment environment to change these settings.
                  </div>
                )}

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={smtpEnabled}
                    disabled={smtpCfg?.source === 'env'}
                    onChange={(e) => setSmtpEnabled(e.target.checked)}
                  />
                  <span>Enable outbound SMTP email delivery (invitations, password resets, and security alerts)</span>
                </label>

                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">SMTP host</label>
                    <input
                      className="input mono"
                      required={smtpEnabled}
                      disabled={smtpCfg?.source === 'env'}
                      placeholder="smtp.postmarkapp.com or smtp.gmail.com"
                      value={smtpHost}
                      onChange={(e) => setSmtpHost(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="label">Port</label>
                    <input
                      className="input mono"
                      type="number"
                      min={1}
                      max={65535}
                      required={smtpEnabled}
                      disabled={smtpCfg?.source === 'env'}
                      value={smtpPort}
                      onChange={(e) => setSmtpPort(Number(e.target.value))}
                    />
                  </div>
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Encryption (TLS mode)</label>
                    <select
                      className="select-clean"
                      disabled={smtpCfg?.source === 'env'}
                      value={smtpTLSMode}
                      onChange={(e) => {
                        const mode = e.target.value as 'starttls' | 'tls' | 'none'
                        setSmtpTLSMode(mode)
                        if (mode === 'tls' && smtpPort === 587) setSmtpPort(465)
                        if (mode === 'starttls' && smtpPort === 465) setSmtpPort(587)
                      }}
                    >
                      <option value="starttls">STARTTLS (Recommended · Port 587)</option>
                      <option value="tls">Implicit TLS / SMTPS (Port 465)</option>
                      <option value="none">None (Unencrypted local relay)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Username <span className="hint">(optional)</span></label>
                    <input
                      className="input mono"
                      disabled={smtpCfg?.source === 'env'}
                      placeholder="apikey or user@domain.com"
                      value={smtpUsername}
                      onChange={(e) => setSmtpUsername(e.target.value)}
                    />
                  </div>
                </div>

                <div className="field">
                  <label className="label">
                    Password <span className="hint">{smtpCfg?.has_password ? '(stored encrypted)' : '(optional for open relays)'}</span>
                  </label>
                  <input
                    className="input mono"
                    type="password"
                    disabled={smtpCfg?.source === 'env' || smtpClearPassword}
                    placeholder={smtpCfg?.has_password ? 'Leave blank to keep existing password' : 'SMTP password or app token'}
                    value={smtpPassword}
                    onChange={(e) => setSmtpPassword(e.target.value)}
                  />
                  {smtpCfg?.has_password && smtpCfg.source !== 'env' && (
                    <label className="checkbox-row" style={{ marginTop: 4 }}>
                      <input
                        type="checkbox"
                        checked={smtpClearPassword}
                        onChange={(e) => {
                          setSmtpClearPassword(e.target.checked)
                          if (e.target.checked) setSmtpPassword('')
                        }}
                      />
                      <span className="hint">Remove saved SMTP password</span>
                    </label>
                  )}
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">From email</label>
                    <input
                      className="input mono"
                      type="email"
                      required={smtpEnabled}
                      disabled={smtpCfg?.source === 'env'}
                      placeholder="baoan@company.com"
                      value={smtpFromEmail}
                      onChange={(e) => setSmtpFromEmail(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="label">From display name</label>
                    <input
                      className="input"
                      disabled={smtpCfg?.source === 'env'}
                      placeholder="Baoan"
                      value={smtpFromName}
                      onChange={(e) => setSmtpFromName(e.target.value)}
                    />
                  </div>
                </div>

                {smtpTLSMode !== 'none' && (
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={smtpSkipVerify}
                      disabled={smtpCfg?.source === 'env'}
                      onChange={(e) => setSmtpSkipVerify(e.target.checked)}
                    />
                    <span className="hint">Skip TLS certificate verification (self-signed internal relay only)</span>
                  </label>
                )}

                <div className="divider" />

                <div style={{ fontWeight: 500, fontSize: 13 }}>Security &amp; operational alerts</div>
                <p className="hint" style={{ margin: '-6px 0 2px' }}>
                  Alerts are sent to all organization owners &amp; admins as well as the affected project’s owners &amp; admins. Secret values are always redacted.
                </p>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={alertRadar}
                    disabled={smtpCfg?.source === 'env'}
                    onChange={(e) => setAlertRadar(e.target.checked)}
                  />
                  <span>Secret Scanning findings — notify admins &amp; owners when new exposed credentials are detected</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={alertSync}
                    disabled={smtpCfg?.source === 'env'}
                    onChange={(e) => setAlertSync(e.target.checked)}
                  />
                  <span>Secret Sync failures — notify admins &amp; owners when a sync fails</span>
                </label>

                <div className="field">
                  <label className="label">Additional alert recipients <span className="hint">(optional, comma-separated)</span></label>
                  <input
                    className="input mono"
                    disabled={smtpCfg?.source === 'env'}
                    placeholder="security@company.com, oncall@company.com"
                    value={alertExtra}
                    onChange={(e) => setAlertExtra(e.target.value)}
                  />
                </div>
              </div>

              {smtpCfg?.source !== 'env' && (
                <div className="drawer-foot" style={{ justifyContent: 'space-between' }}>
                  <div>
                    {smtpCfg?.source === 'database' && (
                      <button type="button" className="btn btn-danger" disabled={smtpBusy} onClick={handleRemoveSMTP}>
                        Remove
                      </button>
                    )}
                  </div>
                  <button type="submit" className="btn btn-primary" disabled={smtpBusy}>
                    {smtpBusy ? 'Saving…' : 'Save settings'}
                  </button>
                </div>
              )}
            </form>
          </div>

          {smtpActive && (
            <div className="card">
              <div className="card-header">
                <span className="card-title">Send test email</span>
                <span className="hint">Verify your SMTP connection and sender configuration.</span>
              </div>
              <form className="card-body form-stack" onSubmit={handleTestSMTP}>
                {testErr && <div className="alert err" style={{ marginBottom: 0 }}>{testErr}</div>}
                {testOk && <div className="alert ok" style={{ marginBottom: 0 }}>{testOk}</div>}
                <div className="row" style={{ alignItems: 'flex-end', gap: 10 }}>
                  <div className="field" style={{ flex: 1 }}>
                    <label className="label">Recipient email</label>
                    <input
                      className="input mono"
                      type="email"
                      required
                      placeholder="you@company.com"
                      value={testTo}
                      onChange={(e) => setTestTo(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="btn btn-primary" disabled={testBusy}>
                    <Send size={13} /> {testBusy ? 'Sending…' : 'Send test email'}
                  </button>
                </div>
              </form>
            </div>
          )}
        </div>
      )}

      {/* Invite User Drawer */}
      {showInvite && (
        <div className="overlay" onClick={() => setShowInvite(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Invite user</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowInvite(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreateInvite}>
              <div className="drawer-body form-stack">
                {invErr && <div className="alert err" style={{ marginBottom: 0 }}>{invErr}</div>}
                <p className="hint">
                  Generate a one-time invitation link. The recipient chooses their own password or signs in with an enabled SSO provider.
                </p>
                <div className="field">
                  <label className="label">Email</label>
                  <input className="input" type="email" required autoFocus placeholder="jordan@company.com" value={invEmail} onChange={(e) => setInvEmail(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Full name <span className="hint">(optional)</span></label>
                  <input className="input" placeholder="Jordan Lee" value={invName} onChange={(e) => setInvName(e.target.value)} />
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Organization role</label>
                    <select className="select-clean" value={isOrgOwner ? invRole : 'member'} disabled={!isOrgOwner} onChange={(e) => setInvRole(e.target.value)}>
                      <option value="member">Member</option>
                      {isOrgOwner && <option value="admin">Admin</option>}
                      {isOrgOwner && <option value="owner">Owner</option>}
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Link expires in</label>
                    <select className="select-clean" value={invTTL} onChange={(e) => setInvTTL(Number(e.target.value))}>
                      <option value={24}>24 hours</option>
                      <option value={48}>48 hours</option>
                      <option value={168}>7 days</option>
                    </select>
                  </div>
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={smtpActive && invSendEmail}
                    disabled={!smtpActive}
                    onChange={(e) => setInvSendEmail(e.target.checked)}
                  />
                  <span>Send invitation email automatically</span>
                </label>
                {!smtpActive && canManageSSO && (
                  <p className="hint" style={{ marginTop: -8 }}>
                    SMTP is not configured yet.{' '}
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => {
                        setShowInvite(false)
                        setTab('email')
                      }}
                    >
                      Configure SMTP →
                    </button>
                  </p>
                )}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowInvite(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={invBusy}>
                  {invBusy ? 'Sending…' : smtpActive && invSendEmail ? 'Create & send invite' : 'Create invite link'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Manual Create User Drawer */}
      {showCreate && (
        <div className="overlay" onClick={() => setShowCreate(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Create user manually</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowCreate(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreate}>
              <div className="drawer-body form-stack">
                {createErr && <div className="alert err" style={{ marginBottom: 0 }}>{createErr}</div>}
                <div className="field">
                  <label className="label">Full name</label>
                  <input className="input" required autoFocus placeholder="Jordan Lee" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Email</label>
                  <input className="input" type="email" required placeholder="jordan@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Initial password</label>
                  <input className="input" type="password" required minLength={8} placeholder="At least 8 characters" value={password} onChange={(e) => setPassword(e.target.value)} />
                  <span className="hint">The user can change their password or connect SSO providers from their Profile page.</span>
                </div>
                <div className="field">
                  <label className="label">Organization role</label>
                  <select className="select-clean" value={isOrgOwner ? role : 'member'} disabled={!isOrgOwner} onChange={(e) => setRole(e.target.value)}>
                    <option value="member">Member (project-scoped access)</option>
                    {isOrgOwner && <option value="admin">Admin (access all projects, manage members)</option>}
                    {isOrgOwner && <option value="owner">Owner (full control over organization and all projects)</option>}
                  </select>
                  {!isOrgOwner && (
                    <span className="hint">Only organization owners can assign admin or owner roles.</span>
                  )}
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={smtpActive && sendWelcomeEmail}
                    disabled={!smtpActive}
                    onChange={(e) => setSendWelcomeEmail(e.target.checked)}
                  />
                  <span>Send welcome email with one-time password setup link</span>
                </label>
                {smtpActive && sendWelcomeEmail && (
                  <span className="hint" style={{ marginTop: -8 }}>
                    Plaintext passwords are never emailed — the recipient gets a 24-hour link to set their own password.
                  </span>
                )}
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={createBusy}>
                  {createBusy ? 'Creating…' : 'Create user'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Configure SSO Provider Drawer */}
      {editingProvider && (
        <div className="overlay" onClick={() => setEditingProvider(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="row" style={{ gap: 10 }}>
                <ProviderIcon provider={editingProvider.provider} size={17} />
                <div className="drawer-title">Configure {editingProvider.display_name}</div>
              </div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setEditingProvider(null)}>
                <X size={16} />
              </button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSaveSSO}>
              <div className="drawer-body form-stack">
                {ssoErr && <div className="alert err" style={{ marginBottom: 0 }}>{ssoErr}</div>}

                <div className="field">
                  <div className="row-between">
                    <label className="label">Callback URL</label>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => copyText('drawer-cb', editingProvider.callback_url)}
                    >
                      {copiedId === 'drawer-cb' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedId === 'drawer-cb' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <div className="code-box">{editingProvider.callback_url}</div>
                  <span className="hint">{PROVIDER_META[editingProvider.provider]?.setupHint}</span>
                </div>

                <label className="checkbox-row">
                  <input type="checkbox" checked={ssoEnabled} onChange={(e) => setSsoEnabled(e.target.checked)} />
                  <span>Enable {editingProvider.display_name} sign-in and account linking</span>
                </label>

                {editingProvider.provider === 'oidc' && (
                  <div className="field">
                    <label className="label">Display name</label>
                    <input
                      className="input"
                      placeholder="e.g. Authentik, Keycloak, Okta"
                      value={ssoDisplayName}
                      onChange={(e) => setSsoDisplayName(e.target.value)}
                    />
                  </div>
                )}

                {PROVIDER_META[editingProvider.provider]?.baseLabel && (
                  <div className="field">
                    <label className="label">
                      {PROVIDER_META[editingProvider.provider].baseLabel}
                      {editingProvider.provider !== 'oidc' && <span className="hint"> (optional, for self-hosted)</span>}
                    </label>
                    <input
                      className="input mono"
                      required={editingProvider.provider === 'oidc' && ssoEnabled}
                      placeholder={PROVIDER_META[editingProvider.provider].basePlaceholder}
                      value={ssoIssuerURL}
                      onChange={(e) => setSsoIssuerURL(e.target.value)}
                    />
                  </div>
                )}

                <div className="field">
                  <label className="label">Client ID</label>
                  <input
                    className="input mono"
                    required={ssoEnabled}
                    autoFocus
                    placeholder="OAuth Client ID"
                    value={ssoClientID}
                    onChange={(e) => setSsoClientID(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label className="label">
                    Client Secret
                    {editingProvider.has_client_secret && <span className="hint"> (stored encrypted)</span>}
                  </label>
                  <input
                    className="input mono"
                    type="password"
                    required={ssoEnabled && !editingProvider.has_client_secret}
                    placeholder={editingProvider.has_client_secret ? 'Leave blank to keep existing secret' : 'OAuth Client Secret'}
                    value={ssoClientSecret}
                    onChange={(e) => setSsoClientSecret(e.target.value)}
                  />
                </div>
              </div>
              <div className="drawer-foot" style={{ justifyContent: 'space-between' }}>
                <div>
                  {editingProvider.source === 'database' && (
                    <button type="button" className="btn btn-danger" disabled={ssoBusy} onClick={handleRemoveSSO}>
                      Remove
                    </button>
                  )}
                </div>
                <div className="row">
                  <button type="button" className="btn" onClick={() => setEditingProvider(null)}>Cancel</button>
                  <button type="submit" className="btn btn-primary" disabled={ssoBusy}>
                    {ssoBusy ? 'Saving…' : 'Save provider'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
