import React, { useEffect, useState } from 'react'
import { Check, Copy, Link2, Plus, Settings, Trash2, Users, X } from 'lucide-react'
import { api, SSOProviderConfig, UserAccount, UserInvite } from '../api'
import { ProviderIcon } from '../components/ProviderIcon'

interface Props {
  currentUserId: string
  currentUserRole: string
  initialTab?: 'users' | 'sso'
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

export function TeamView({ currentUserId, currentUserRole, initialTab = 'users' }: Props) {
  const isOrgOwner = currentUserRole === 'owner'
  const canManageSSO = currentUserRole === 'owner' || currentUserRole === 'admin'
  const [tab, setTab] = useState<'users' | 'sso'>(canManageSSO ? initialTab : 'users')
  const [users, setUsers] = useState<UserAccount[]>([])
  const [invites, setInvites] = useState<UserInvite[]>([])
  const [ssoProviders, setSsoProviders] = useState<SSOProviderConfig[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Invite drawer
  const [showInvite, setShowInvite] = useState(false)
  const [invEmail, setInvEmail] = useState('')
  const [invName, setInvName] = useState('')
  const [invRole, setInvRole] = useState('member')
  const [invTTL, setInvTTL] = useState(48)
  const [invErr, setInvErr] = useState('')
  const [createdInviteURL, setCreatedInviteURL] = useState('')

  // Direct create user drawer
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('member')
  const [createErr, setCreateErr] = useState('')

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

  const load = async () => {
    setError('')
    try {
      const [u, inv] = await Promise.all([api.listUsers(), api.listInvites()])
      setUsers(u)
      setInvites(inv)
      if (canManageSSO) {
        setSsoProviders(await api.listSSOProviders())
      }
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    load()
  }, [canManageSSO])

  const handleCreateInvite = async (e: React.FormEvent) => {
    e.preventDefault()
    setInvErr('')
    setNotice('')
    try {
      const res = await api.createInvite({
        email: invEmail,
        name: invName,
        role: isOrgOwner ? invRole : 'member',
        ttl_hours: invTTL,
      })
      setShowInvite(false)
      setInvEmail('')
      setInvName('')
      setInvRole('member')
      setCreatedInviteURL(res.invite_url)
      await load()
    } catch (err) {
      setInvErr((err as Error).message)
    }
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreateErr('')
    setNotice('')
    try {
      await api.createUser({ email, name, password, role: isOrgOwner ? role : 'member' })
      setShowCreate(false)
      setName('')
      setEmail('')
      setPassword('')
      setRole('member')
      setNotice('User account created.')
      await load()
    } catch (err) {
      setCreateErr((err as Error).message)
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
            Manage organization accounts{canManageSSO ? ' and Single Sign-On providers' : ''}. Owners hold full control over all projects and roles; admins access all projects; members access projects they are explicitly assigned to.
          </p>
        </div>
        {tab === 'users' && (
          <div className="row">
            <button className="btn" onClick={() => { setCreateErr(''); setRole('member'); setShowCreate(true) }}>
              <Plus size={14} /> Create manually
            </button>
            <button className="btn btn-primary" onClick={() => { setInvErr(''); setInvRole('member'); setShowInvite(true) }}>
              <Link2 size={14} /> Invite user
            </button>
          </div>
        )}
      </div>

      {canManageSSO && (
        <div className="seg-tabs">
          <button className={`seg-tab ${tab === 'users' ? 'active' : ''}`} onClick={() => setTab('users')}>
            Users <span className="tab-count">{users.length}</span>
          </button>
          <button className={`seg-tab ${tab === 'sso' ? 'active' : ''}`} onClick={() => setTab('sso')}>
            SSO Providers <span className="tab-count">{enabledCount}</span>
          </button>
        </div>
      )}

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      {createdInviteURL && (
        <div className="alert ok">
          <div className="row-between">
            <span style={{ fontWeight: 500 }}>One-time invite link created — share it with the user (shown once):</span>
            <div className="row">
              <button className="btn btn-sm" onClick={() => copyText('invite-url', createdInviteURL)}>
                {copiedId === 'invite-url' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'invite-url' ? 'Copied' : 'Copy link'}
              </button>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setCreatedInviteURL('')}>
                <X size={14} />
              </button>
            </div>
          </div>
          <div className="code-box">{createdInviteURL}</div>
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
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowInvite(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create invite link</button>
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
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create user</button>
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
