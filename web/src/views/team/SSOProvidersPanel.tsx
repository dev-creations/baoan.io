import React, { useState } from 'react'
import { Check, Copy, Settings, X } from 'lucide-react'
import { api, SSOProviderConfig } from '../../api'
import { ProviderIcon } from '../../components/ProviderIcon'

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

interface Props {
  providers: SSOProviderConfig[]
  onReload: () => Promise<void>
  onNotice: (msg: string) => void
}

export function SSOProvidersPanel({ providers, onReload, onNotice }: Props) {
  const [editingProvider, setEditingProvider] = useState<SSOProviderConfig | null>(null)
  const [ssoEnabled, setSsoEnabled] = useState(true)
  const [ssoDisplayName, setSsoDisplayName] = useState('')
  const [ssoIssuerURL, setSsoIssuerURL] = useState('')
  const [ssoClientID, setSsoClientID] = useState('')
  const [ssoClientSecret, setSsoClientSecret] = useState('')
  const [ssoErr, setSsoErr] = useState('')
  const [ssoBusy, setSsoBusy] = useState(false)
  const [copiedId, setCopiedId] = useState('')

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedId(id)
    setTimeout(() => setCopiedId(''), 1500)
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
    onNotice('')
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
      onNotice(`${editingProvider.display_name} SSO settings saved.`)
      await onReload()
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
      onNotice(`${editingProvider.display_name} SSO configuration removed.`)
      await onReload()
    } catch (err) {
      setSsoErr((err as Error).message)
    } finally {
      setSsoBusy(false)
    }
  }

  return (
    <>
      <div className="card">
        <div className="card-header">
          <span className="card-title">Login providers</span>
          <span className="hint">Client secrets are encrypted at rest with AES-256-GCM.</span>
        </div>
        <div className="card-body">
          <div className="sso-list">
            {providers.map((cfg) => {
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
    </>
  )
}
