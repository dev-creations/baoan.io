import React, { useEffect, useState } from 'react'
import { Key, Plus, ScrollText } from 'lucide-react'
import { api, AuditLog, Project, ServiceToken } from '../api'

interface Props {
  project: Project
}

export function TokensAuditView({ project }: Props) {
  const [tokens, setTokens] = useState<ServiceToken[]>([])
  const [logs, setLogs] = useState<AuditLog[]>([])
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState('secrets:read, secrets:write, syncs:manage, radar:manage')
  const [ttlDays, setTtlDays] = useState(90)
  const [createdToken, setCreatedToken] = useState('')

  const loadAll = async () => {
    const [t, l] = await Promise.all([api.listServiceTokens(project.id), api.listAuditLogs(project.id)])
    setTokens(t)
    setLogs(l)
  }

  useEffect(() => {
    loadAll()
  }, [project.id])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    const res = await api.createServiceToken(project.id, {
      name,
      scopes: scopes.split(',').map((s) => s.trim()).filter(Boolean),
      environment_slugs: ['*'],
      ttl_days: ttlDays,
    })
    setCreatedToken(res.plaintext_token)
    setShowCreate(false)
    setName('')
    await loadAll()
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Service Tokens &amp; Audit Log</h1>
          <div className="page-sub">
            Mint scoped machine tokens (<span className="mono">bn_live_...</span>) for CLI &amp; CI/CD and inspect every immutable cryptographic &amp; policy action.
          </div>
        </div>
        <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
          <Plus size={14} /> New Service Token
        </button>
      </div>

      {createdToken && (
        <div className="banner jade">
          <div style={{ fontWeight: 600 }}>Service Token Created — copy now (never stored in plaintext):</div>
          <div className="code-block">
            {`export BAOAN_URL=${window.location.origin}\nexport BAOAN_TOKEN=${createdToken}\nbaoan run --project ${project.slug} --env development -- env`}
          </div>
        </div>
      )}

      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div className="panel-title"><Key size={15} /> Project Service Tokens ({tokens.length})</div>
        </div>
        <div className="table-wrap">
          {tokens.length === 0 ? (
            <div className="empty-state">No service tokens yet. Mint one to authenticate the Baoan CLI or CI/CD pipelines.</div>
          ) : (
            <table>
              <thead><tr><th>Name</th><th>Prefix</th><th>Scopes</th><th>Status</th><th></th></tr></thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td style={{ fontWeight: 600 }}>{t.name}</td>
                    <td className="mono">{t.token_prefix}…</td>
                    <td className="mono" style={{ fontSize: 12 }}>{(t.scopes || []).join(', ')}</td>
                    <td><span className={`badge ${t.revoked_at ? 'crimson' : 'jade'}`}>{t.revoked_at ? 'revoked' : 'active'}</span></td>
                    <td style={{ textAlign: 'right' }}>
                      {!t.revoked_at && (
                        <button className="btn btn-sm btn-danger" onClick={async () => { await api.revokeServiceToken(project.id, t.id); await loadAll() }}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title"><ScrollText size={15} /> Immutable Audit Log</div>
          <button className="btn btn-sm" onClick={loadAll}>Refresh</button>
        </div>
        <div className="table-wrap">
          {logs.length === 0 ? (
            <div className="empty-state">No audit events recorded for this project yet.</div>
          ) : (
            <table>
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Metadata</th></tr></thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td style={{ fontSize: 12, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{new Date(l.created_at).toLocaleString()}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{l.actor_label}</td>
                    <td><span className="badge sky">{l.action}</span></td>
                    <td className="mono" style={{ fontSize: 12 }}>{l.resource_type}</td>
                    <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{JSON.stringify(l.metadata || {})}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showCreate && (
        <div className="modal-backdrop" onClick={() => setShowCreate(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Mint Scoped Service Token</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreate}>
              <div>
                <label className="field-label">Token Name</label>
                <input className="input" required placeholder="github-actions-ci" value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Scopes (comma-separated or *)</label>
                  <input className="input mono" value={scopes} onChange={(e) => setScopes(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Expiry (Days, 0 = never)</label>
                  <input className="input mono" type="number" min={0} value={ttlDays} onChange={(e) => setTtlDays(Number(e.target.value))} />
                </div>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Mint Token</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
