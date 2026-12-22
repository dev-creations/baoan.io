import React, { useEffect, useState } from 'react'
import { Check, Copy, Link2, Plus, Trash2, Users, X } from 'lucide-react'
import { api, SMTPSettings, SSOProviderConfig, SyncConnection, SyncProviderMeta, UserAccount, UserInvite } from '../api'
import { TeamTab } from '../router'
import { formatRole } from '../utils/format'
import { SSOProvidersPanel } from './team/SSOProvidersPanel'
import { SMTPAlertsPanel } from './team/SMTPAlertsPanel'
import { OrgConnectionsPanel } from './team/OrgConnectionsPanel'
import { ActionMenu } from '../components/ActionMenu'

interface Props {
  currentUserId: string
  currentUserEmail?: string
  currentUserRole: string
  initialTab?: TeamTab
  onSMTPChanged?: (enabled: boolean) => void
}

export function TeamView({ currentUserId, currentUserEmail = '', currentUserRole, initialTab = 'users', onSMTPChanged }: Props) {
  const isOrgOwner = currentUserRole === 'owner'
  const canManageOrgSettings = currentUserRole === 'owner' || currentUserRole === 'admin'
  const [tab, setTab] = useState<TeamTab>(canManageOrgSettings ? initialTab : 'users')
  const [users, setUsers] = useState<UserAccount[]>([])
  const [invites, setInvites] = useState<UserInvite[]>([])
  const [orgConns, setOrgConns] = useState<SyncConnection[]>([])
  const [syncProviders, setSyncProviders] = useState<SyncProviderMeta[]>([])
  const [ssoProviders, setSsoProviders] = useState<SSOProviderConfig[]>([])
  const [smtpCfg, setSmtpCfg] = useState<SMTPSettings | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [copiedId, setCopiedId] = useState('')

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

  // Manual create user drawer
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('member')
  const [sendWelcomeEmail, setSendWelcomeEmail] = useState(true)
  const [createBusy, setCreateBusy] = useState(false)
  const [createErr, setCreateErr] = useState('')

  useEffect(() => {
    if (canManageOrgSettings && initialTab) {
      setTab(initialTab)
    }
  }, [initialTab, canManageOrgSettings])

  const applySMTPState = (cfg: SMTPSettings) => {
    setSmtpCfg(cfg)
    onSMTPChanged?.(cfg.enabled && !!cfg.host && !!cfg.from_email)
  }

  const load = async () => {
    setError('')
    try {
      const [u, inv] = await Promise.all([api.listUsers(), api.listInvites()])
      setUsers(u)
      setInvites(inv)
      if (canManageOrgSettings) {
        const [conns, syncProvs, provs, smtp] = await Promise.all([
          api.listOrgSyncConnections(),
          api.listSyncProviders(),
          api.listSSOProviders(),
          api.getSMTPSettings(),
        ])
        setOrgConns(conns)
        setSyncProviders(syncProvs)
        setSsoProviders(provs)
        applySMTPState(smtp)
      }
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    load()
  }, [canManageOrgSettings])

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

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedId(id)
    setTimeout(() => setCopiedId(''), 1500)
  }

  const switchTab = (next: TeamTab) => {
    setTab(next)
    window.history.replaceState(null, '', next === 'users' ? '/team' : `/team/${next}`)
  }

  const enabledCount = ssoProviders.filter((p) => p.enabled).length

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="team-heading">Team</h1>
          <p className="page-desc">
            Manage organization accounts{canManageOrgSettings ? ', shared sync connections, Single Sign-On providers, and outbound SMTP email alerts' : ''}. Owners hold full control over all projects and roles; admins access all projects; members access projects they are explicitly assigned to.
          </p>
        </div>
        {tab === 'users' && (
          <div className="page-actions">
            <button
              className="btn desktop-only-action"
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
              className="btn btn-primary page-action-primary"
              onClick={() => {
                setInvErr('')
                setInvRole('member')
                setInvSendEmail(smtpActive)
                setShowInvite(true)
              }}
            >
              <Link2 size={14} /> Invite user
            </button>
            <ActionMenu
              className="mobile-only-action"
              ariaLabel="More team actions"
              groups={[
                {
                  label: 'Users',
                  items: [
                    {
                      id: 'create-manual',
                      label: 'Create user manually',
                      icon: <Plus size={14} />,
                      onClick: () => {
                        setCreateErr('')
                        setRole('member')
                        setSendWelcomeEmail(smtpActive)
                        setShowCreate(true)
                      },
                    },
                  ],
                },
              ]}
            />
          </div>
        )}
      </div>

      {canManageOrgSettings && (
        <div className="seg-tabs">
          <button data-testid="team-tab-users" className={`seg-tab ${tab === 'users' ? 'active' : ''}`} onClick={() => switchTab('users')}>
            Users <span className="tab-count">{users.length}</span>
          </button>
          <button data-testid="team-tab-connections" className={`seg-tab ${tab === 'connections' ? 'active' : ''}`} onClick={() => switchTab('connections')}>
            Connections <span className="tab-count">{orgConns.length}</span>
          </button>
          <button data-testid="team-tab-sso" className={`seg-tab ${tab === 'sso' ? 'active' : ''}`} onClick={() => switchTab('sso')}>
            SSO Providers <span className="tab-count">{enabledCount}</span>
          </button>
          <button data-testid="team-tab-email" className={`seg-tab ${tab === 'email' ? 'active' : ''}`} onClick={() => switchTab('email')}>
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
                              <select className="select-clean" value={u.role} onChange={(e) => handleRoleChange(u, e.target.value)}>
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

      {tab === 'connections' && canManageOrgSettings && (
        <OrgConnectionsPanel connections={orgConns} providers={syncProviders} onReload={load} onNotice={setNotice} />
      )}

      {tab === 'sso' && canManageOrgSettings && (
        <SSOProvidersPanel providers={ssoProviders} onReload={load} onNotice={setNotice} />
      )}

      {tab === 'email' && canManageOrgSettings && (
        <SMTPAlertsPanel
          settings={smtpCfg}
          currentUserEmail={currentUserEmail}
          onSaved={applySMTPState}
          onRemoved={load}
          onNotice={setNotice}
        />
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
                {!smtpActive && canManageOrgSettings && (
                  <p className="hint" style={{ marginTop: -8 }}>
                    SMTP is not configured yet.{' '}
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => {
                        setShowInvite(false)
                        switchTab('email')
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
    </div>
  )
}
