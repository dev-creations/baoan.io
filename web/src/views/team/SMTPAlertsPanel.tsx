import React, { useEffect, useState } from 'react'
import { Mail, Send } from 'lucide-react'
import { api, SMTPSettings } from '../../api'

interface Props {
  settings: SMTPSettings | null
  currentUserEmail: string
  onSaved: (cfg: SMTPSettings) => void
  onRemoved: () => Promise<void>
  onNotice: (msg: string) => void
}

export function SMTPAlertsPanel({ settings, currentUserEmail, onSaved, onRemoved, onNotice }: Props) {
  const [enabled, setEnabled] = useState(false)
  const [host, setHost] = useState('')
  const [port, setPort] = useState(587)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [clearPassword, setClearPassword] = useState(false)
  const [fromEmail, setFromEmail] = useState('')
  const [fromName, setFromName] = useState('Baoan')
  const [tlsMode, setTLSMode] = useState<'starttls' | 'tls' | 'none'>('starttls')
  const [skipVerify, setSkipVerify] = useState(false)
  const [alertRadar, setAlertRadar] = useState(true)
  const [alertSync, setAlertSync] = useState(true)
  const [alertExtra, setAlertExtra] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const [testTo, setTestTo] = useState(currentUserEmail)
  const [testBusy, setTestBusy] = useState(false)
  const [testErr, setTestErr] = useState('')
  const [testOk, setTestOk] = useState('')

  useEffect(() => {
    if (!settings) return
    setEnabled(settings.enabled)
    setHost(settings.host || '')
    setPort(settings.port || 587)
    setUsername(settings.username || '')
    setPassword('')
    setClearPassword(false)
    setFromEmail(settings.from_email || '')
    setFromName(settings.from_name || 'Baoan')
    setTLSMode(settings.tls_mode || 'starttls')
    setSkipVerify(!!settings.skip_tls_verify)
    setAlertRadar(settings.alert_radar_findings)
    setAlertSync(settings.alert_sync_failures)
    setAlertExtra(settings.alert_extra_recipients || '')
  }, [settings])

  useEffect(() => {
    if (currentUserEmail && !testTo) {
      setTestTo(currentUserEmail)
    }
  }, [currentUserEmail])

  const smtpActive = !!(settings?.enabled && settings.host && settings.from_email)
  const isEnv = settings?.source === 'env'

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    onNotice('')
    setTestOk('')
    setTestErr('')
    setBusy(true)
    try {
      const saved = await api.updateSMTPSettings({
        enabled,
        host,
        port: Number(port) || 587,
        username,
        password,
        clear_password: clearPassword,
        from_email: fromEmail,
        from_name: fromName,
        tls_mode: tlsMode,
        skip_tls_verify: skipVerify,
        alert_radar_findings: alertRadar,
        alert_sync_failures: alertSync,
        alert_extra_recipients: alertExtra,
      })
      onSaved(saved)
      onNotice('SMTP & email alert settings saved.')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const handleRemove = async () => {
    if (!confirm('Remove stored SMTP settings? Outbound emails (invitations, password resets, and security alerts) will be disabled.')) return
    setErr('')
    onNotice('')
    setBusy(true)
    try {
      await api.deleteSMTPSettings()
      onNotice('SMTP settings removed.')
      await onRemoved()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const handleTest = async (e: React.FormEvent) => {
    e.preventDefault()
    setTestErr('')
    setTestOk('')
    setTestBusy(true)
    try {
      const res = await api.testSMTPSettings(testTo.trim() || undefined)
      setTestOk(`Test email sent to ${res.to}.`)
    } catch (e) {
      setTestErr((e as Error).message)
    } finally {
      setTestBusy(false)
    }
  }

  return (
    <div className="form-stack" style={{ gap: 20 }}>
      <div className="card">
        <div className="card-header">
          <div className="row" style={{ gap: 8 }}>
            <Mail size={15} />
            <span className="card-title">SMTP &amp; Notification Alerts</span>
            {smtpActive ? <span className="status-dot ok">Enabled</span> : <span className="status-dot">Not configured</span>}
            {isEnv && <span className="tag">Env</span>}
          </div>
          <span className="hint">SMTP passwords are encrypted at rest with AES-256-GCM.</span>
        </div>
        <form onSubmit={handleSave}>
          <div className="card-body form-stack">
            {err && <div className="alert err" style={{ marginBottom: 0 }}>{err}</div>}
            {isEnv && (
              <div className="alert info" style={{ marginBottom: 0 }}>
                SMTP configuration is managed via <code className="mono">BAOAN_SMTP_*</code> environment variables. Update your deployment environment to change these settings.
              </div>
            )}

            <label className="checkbox-row">
              <input type="checkbox" checked={enabled} disabled={isEnv} onChange={(e) => setEnabled(e.target.checked)} />
              <span>Enable outbound SMTP email delivery (invitations, password resets, and security alerts)</span>
            </label>

            <div className="form-grid-2">
              <div className="field">
                <label className="label">SMTP host</label>
                <input
                  className="input mono"
                  required={enabled}
                  disabled={isEnv}
                  placeholder="smtp.postmarkapp.com or smtp.gmail.com"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="label">Port</label>
                <input
                  className="input mono"
                  type="number"
                  min={1}
                  max={65535}
                  required={enabled}
                  disabled={isEnv}
                  value={port}
                  onChange={(e) => setPort(Number(e.target.value))}
                />
              </div>
            </div>

            <div className="form-grid-2">
              <div className="field">
                <label className="label">Encryption (TLS mode)</label>
                <select
                  className="select-clean"
                  disabled={isEnv}
                  value={tlsMode}
                  onChange={(e) => {
                    const mode = e.target.value as 'starttls' | 'tls' | 'none'
                    setTLSMode(mode)
                    if (mode === 'tls' && port === 587) setPort(465)
                    if (mode === 'starttls' && port === 465) setPort(587)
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
                  disabled={isEnv}
                  placeholder="apikey or user@domain.com"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label className="label">
                Password <span className="hint">{settings?.has_password ? '(stored encrypted)' : '(optional for open relays)'}</span>
              </label>
              <input
                className="input mono"
                type="password"
                disabled={isEnv || clearPassword}
                placeholder={settings?.has_password ? 'Leave blank to keep existing password' : 'SMTP password or app token'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              {settings?.has_password && !isEnv && (
                <label className="checkbox-row" style={{ marginTop: 4 }}>
                  <input
                    type="checkbox"
                    checked={clearPassword}
                    onChange={(e) => {
                      setClearPassword(e.target.checked)
                      if (e.target.checked) setPassword('')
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
                  required={enabled}
                  disabled={isEnv}
                  placeholder="baoan@company.com"
                  value={fromEmail}
                  onChange={(e) => setFromEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="label">From display name</label>
                <input
                  className="input"
                  disabled={isEnv}
                  placeholder="Baoan"
                  value={fromName}
                  onChange={(e) => setFromName(e.target.value)}
                />
              </div>
            </div>

            {tlsMode !== 'none' && (
              <label className="checkbox-row">
                <input type="checkbox" checked={skipVerify} disabled={isEnv} onChange={(e) => setSkipVerify(e.target.checked)} />
                <span className="hint">Skip TLS certificate verification (self-signed internal relay only)</span>
              </label>
            )}

            <div className="divider" />

            <div style={{ fontWeight: 500, fontSize: 13 }}>Security &amp; operational alerts</div>
            <p className="hint" style={{ margin: '-6px 0 2px' }}>
              Alerts are sent to all organization owners &amp; admins as well as the affected project’s owners &amp; admins. Secret values are always redacted.
            </p>

            <label className="checkbox-row">
              <input type="checkbox" checked={alertRadar} disabled={isEnv} onChange={(e) => setAlertRadar(e.target.checked)} />
              <span>Secret Scanning findings — notify admins &amp; owners when new exposed credentials are detected</span>
            </label>

            <label className="checkbox-row">
              <input type="checkbox" checked={alertSync} disabled={isEnv} onChange={(e) => setAlertSync(e.target.checked)} />
              <span>Secret Sync failures — notify admins &amp; owners when a sync fails</span>
            </label>

            <div className="field">
              <label className="label">Additional alert recipients <span className="hint">(optional, comma-separated)</span></label>
              <input
                className="input mono"
                disabled={isEnv}
                placeholder="security@company.com, oncall@company.com"
                value={alertExtra}
                onChange={(e) => setAlertExtra(e.target.value)}
              />
            </div>
          </div>

          {!isEnv && (
            <div className="drawer-foot" style={{ justifyContent: 'space-between' }}>
              <div>
                {settings?.source === 'database' && (
                  <button type="button" className="btn btn-danger" disabled={busy} onClick={handleRemove}>
                    Remove
                  </button>
                )}
              </div>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Saving…' : 'Save settings'}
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
          <form className="card-body form-stack" onSubmit={handleTest}>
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
  )
}
