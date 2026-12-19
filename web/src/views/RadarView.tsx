import React, { useEffect, useState } from 'react'
import { CheckCircle2, EyeOff, Plus, Radar, RefreshCw, SearchCode, Trash2 } from 'lucide-react'
import { api, Project, RadarFinding, RadarRule, RadarSource } from '../api'

interface Props {
  project: Project
  onRefreshOverview: () => void
}

export function RadarView({ project, onRefreshOverview }: Props) {
  const [tab, setTab] = useState<'findings' | 'scanner' | 'sources' | 'rules'>('findings')
  const [findings, setFindings] = useState<RadarFinding[]>([])
  const [sources, setSources] = useState<RadarSource[]>([])
  const [rules, setRules] = useState<RadarRule[]>([])
  const [statusFilter, setStatusFilter] = useState('open')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // Quick scan
  const [scanFile, setScanFile] = useState('app.env')
  const [scanContent, setScanContent] = useState('')
  const [scanPersist, setScanPersist] = useState(true)
  const [scanMatches, setScanMatches] = useState<RadarFinding[] | null>(null)

  // New source modal
  const [showSource, setShowSource] = useState(false)
  const [srcName, setSrcName] = useState('')
  const [srcProvider, setSrcProvider] = useState('github')
  const [srcRepoURL, setSrcRepoURL] = useState('')
  const [srcBranch, setSrcBranch] = useState('main')
  const [createdWebhook, setCreatedWebhook] = useState<{ path: string; secret: string } | null>(null)

  // New rule modal
  const [showRule, setShowRule] = useState(false)
  const [ruleId, setRuleId] = useState('')
  const [ruleName, setRuleName] = useState('')
  const [rulePattern, setRulePattern] = useState('')
  const [ruleSeverity, setRuleSeverity] = useState('high')
  const [ruleEntropy, setRuleEntropy] = useState(0)

  const loadAll = async () => {
    setError('')
    try {
      const [f, s, r] = await Promise.all([
        api.listRadarFindings(project.id, statusFilter),
        api.listRadarSources(project.id),
        api.listRadarRules(project.id),
      ])
      setFindings(f)
      setSources(s)
      setRules(r)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    loadAll()
  }, [project.id, statusFilter])

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      const res = await api.inlineRadarScan(project.id, {
        content: scanContent,
        file_path: scanFile,
        persist: scanPersist,
      })
      setScanMatches(res.matches)
      setNotice(`Scan finished: ${res.findings_count} potential leak(s) detected.`)
      await loadAll()
      onRefreshOverview()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleCreateSource = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      const res = await api.createRadarSource(project.id, {
        name: srcName,
        provider: srcProvider,
        repo_url: srcRepoURL,
        branch: srcBranch,
      })
      setCreatedWebhook({ path: res.webhook_path, secret: res.webhook_secret })
      setShowSource(false)
      setSrcName('')
      setSrcRepoURL('')
      await loadAll()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.createRadarRule(project.id, {
        rule_id: ruleId,
        name: ruleName,
        pattern: rulePattern,
        severity: ruleSeverity,
        entropy_threshold: ruleEntropy,
      })
      setShowRule(false)
      setRuleId('')
      setRuleName('')
      setRulePattern('')
      await loadAll()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const sevBadge = (sev: string) => (sev === 'critical' ? 'crimson' : sev === 'high' ? 'amber' : 'sky')

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Radar — Secret Scanning</h1>
          <div className="page-sub">
            Detect leaked credentials across GitHub/GitLab webhooks, full Git history, CI pipelines (<span className="mono">baoan scan --git</span>), and instant inline scans.
          </div>
        </div>
        <div className="actions-row">
          <button className="btn" onClick={() => setShowRule(true)}>
            <Plus size={14} /> Custom Rule
          </button>
          <button className="btn btn-primary" onClick={() => setShowSource(true)}>
            <Plus size={14} /> Connect Repository
          </button>
        </div>
      </div>

      {error && <div className="banner crimson">{error}</div>}
      {notice && <div className="banner jade">{notice}</div>}

      {createdWebhook && (
        <div className="banner jade">
          <div style={{ fontWeight: 600 }}>Radar Webhook Ready — configure in GitHub/GitLab:</div>
          <div className="code-block">
            {`Webhook URL: ${window.location.origin}${createdWebhook.path}\nWebhook Token / Secret: ${createdWebhook.secret}`}
          </div>
        </div>
      )}

      <div className="tabs">
        <button className={`tab-btn ${tab === 'findings' ? 'active' : ''}`} onClick={() => setTab('findings')}>
          Findings ({findings.length})
        </button>
        <button className={`tab-btn ${tab === 'scanner' ? 'active' : ''}`} onClick={() => setTab('scanner')}>
          Interactive Quick-Scan
        </button>
        <button className={`tab-btn ${tab === 'sources' ? 'active' : ''}`} onClick={() => setTab('sources')}>
          Git Sources ({sources.length})
        </button>
        <button className={`tab-btn ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
          Detection Rules ({rules.length})
        </button>
      </div>

      {tab === 'findings' && (
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><Radar size={15} /> Detected Leaks</div>
            <div className="actions-row">
              {['open', 'resolved', 'ignored', 'all'].map((st) => (
                <button key={st} className={`tab-btn ${statusFilter === st ? 'active' : ''}`} onClick={() => setStatusFilter(st)}>
                  {st}
                </button>
              ))}
            </div>
          </div>
          <div className="table-wrap">
            {findings.length === 0 ? (
              <div className="empty-state">No findings with status "{statusFilter}". Try the Interactive Quick-Scan tab or run <code>baoan scan --report -p {project.slug}</code>.</div>
            ) : (
              <table>
                <thead>
                  <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Redacted Preview</th><th>Status</th><th style={{ textAlign: 'right' }}>Triage</th></tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td><span className={`badge ${sevBadge(f.severity)}`}>{f.severity}</span></td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{f.rule_name || f.rule_id}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{f.rule_id}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {f.file_path}:{f.line_number}
                        {f.commit_sha && <div style={{ color: 'var(--text-muted)' }}>{f.commit_sha.slice(0, 8)} {f.author}</div>}
                      </td>
                      <td><code>{f.match_preview_redacted}</code></td>
                      <td><span className={`badge ${f.status === 'open' ? 'crimson' : f.status === 'resolved' ? 'jade' : ''}`}>{f.status}</span></td>
                      <td>
                        <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                          {f.status !== 'resolved' && (
                            <button
                              className="btn btn-sm"
                              onClick={async () => {
                                await api.updateRadarFinding(project.id, f.id, 'resolved')
                                await loadAll()
                                onRefreshOverview()
                              }}
                            >
                              <CheckCircle2 size={13} /> Resolve
                            </button>
                          )}
                          {f.status !== 'ignored' && (
                            <button
                              className="btn btn-sm"
                              onClick={async () => {
                                await api.updateRadarFinding(project.id, f.id, 'ignored')
                                await loadAll()
                                onRefreshOverview()
                              }}
                            >
                              <EyeOff size={13} /> Ignore
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'scanner' && (
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><SearchCode size={15} /> Instant Leak Scanner</div>
            <button
              className="btn btn-sm"
              onClick={() =>
                setScanContent(
                  `# Example leak payload\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY\nSTRIPE_KEY=sk_live_51Nx98abCdEfGhIjKlMnOpQr\nDATABASE_URL=postgres://admin:S3cr3tP4ssw0rd!@db.prod.local:5432/app\n`,
                )
              }
            >
              Load Sample Leak
            </button>
          </div>
          <form className="panel-body form-grid" onSubmit={handleQuickScan}>
            <div className="form-row">
              <div>
                <label className="field-label">Virtual File Path</label>
                <input className="input mono" value={scanFile} onChange={(e) => setScanFile(e.target.value)} />
              </div>
              <div style={{ display: 'flex', alignItems: 'center', paddingTop: 20 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={scanPersist} onChange={(e) => setScanPersist(e.target.checked)} /> Save matches into Findings table
                </label>
              </div>
            </div>
            <div>
              <label className="field-label">Code / Diff / Config Snippet</label>
              <textarea
                className="textarea"
                rows={7}
                required
                placeholder="Paste any config, git diff, or source file to test Baoan Radar rules + Shannon entropy detection..."
                value={scanContent}
                onChange={(e) => setScanContent(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary"><Radar size={14} /> Run Radar Scan</button>
            </div>
            {scanMatches && (
              <div className="code-block">
                {scanMatches.length === 0 ? 'Clean — zero secret leaks detected.' : JSON.stringify(scanMatches, null, 2)}
              </div>
            )}
          </form>
        </div>
      )}

      {tab === 'sources' && (
        <div className="panel">
          <div className="table-wrap">
            {sources.length === 0 ? (
              <div className="empty-state">No Git repositories connected yet. Click "Connect Repository" to register a repo &amp; webhook.</div>
            ) : (
              <table>
                <thead><tr><th>Name</th><th>Provider</th><th>Repository</th><th>Last Scan</th><th style={{ textAlign: 'right' }}>Actions</th></tr></thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.id}>
                      <td style={{ fontWeight: 600 }}>{s.name}</td>
                      <td><span className="badge sky">{s.provider}</span></td>
                      <td className="mono" style={{ fontSize: 12 }}>{s.repo_url || 'webhook-only'} ({s.branch})</td>
                      <td style={{ fontSize: 12, color: 'var(--text-muted)' }}>{s.last_scanned_at ? new Date(s.last_scanned_at).toLocaleString() : 'Never'}</td>
                      <td>
                        <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                          {s.repo_url && (
                            <button
                              className="btn btn-sm btn-primary"
                              onClick={async () => {
                                setNotice('Cloning & scanning repository...')
                                try {
                                  const res = await api.scanRadarSource(project.id, s.id)
                                  setNotice(`Scanned "${s.name}": ${res.findings_count} finding(s).`)
                                  await loadAll()
                                  onRefreshOverview()
                                } catch (e) {
                                  setError((e as Error).message)
                                }
                              }}
                            >
                              <RefreshCw size={12} /> Scan Now
                            </button>
                          )}
                          <button className="btn btn-sm btn-danger" onClick={async () => { await api.deleteRadarSource(project.id, s.id); await loadAll() }}>
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'rules' && (
        <div className="panel">
          <div className="table-wrap">
            <table>
              <thead><tr><th>Rule ID</th><th>Name</th><th>Severity</th><th>Entropy</th><th>Type</th><th></th></tr></thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id || r.rule_id}>
                    <td className="mono">{r.rule_id}</td>
                    <td>{r.name}</td>
                    <td><span className={`badge ${sevBadge(r.severity)}`}>{r.severity}</span></td>
                    <td className="mono">{r.entropy_threshold > 0 ? `≥ ${r.entropy_threshold}` : '—'}</td>
                    <td><span className="badge">{r.builtin ? 'built-in' : 'custom'}</span></td>
                    <td style={{ textAlign: 'right' }}>
                      {!r.builtin && r.id && (
                        <button className="btn btn-sm btn-danger" onClick={async () => { await api.deleteRadarRule(project.id, r.id!); await loadAll() }}>
                          <Trash2 size={13} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {showSource && (
        <div className="modal-backdrop" onClick={() => setShowSource(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Connect Git Source to Radar</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateSource}>
              <div className="form-row">
                <div>
                  <label className="field-label">Source Name</label>
                  <input className="input" required placeholder="backend-monorepo" value={srcName} onChange={(e) => setSrcName(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Provider</label>
                  <select className="select" value={srcProvider} onChange={(e) => setSrcProvider(e.target.value)}>
                    <option value="github">GitHub</option>
                    <option value="gitlab">GitLab</option>
                    <option value="git_url">Generic Git URL</option>
                  </select>
                </div>
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Git Clone URL (HTTPS)</label>
                  <input className="input mono" placeholder="https://github.com/org/repo.git" value={srcRepoURL} onChange={(e) => setSrcRepoURL(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Branch</label>
                  <input className="input mono" value={srcBranch} onChange={(e) => setSrcBranch(e.target.value)} />
                </div>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowSource(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Connect &amp; Generate Webhook</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showRule && (
        <div className="modal-backdrop" onClick={() => setShowRule(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header"><div className="panel-title">Add Custom Radar Detection Rule</div></div>
            <form className="panel-body form-grid" onSubmit={handleCreateRule}>
              <div className="form-row">
                <div>
                  <label className="field-label">Rule ID</label>
                  <input className="input mono" required placeholder="acme-internal-token" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Display Name</label>
                  <input className="input" required placeholder="ACME Internal API Key" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
                </div>
              </div>
              <div>
                <label className="field-label">Regex Pattern (RE2)</label>
                <input className="input mono" required placeholder="\b(acme_live_[A-Za-z0-9]{24})\b" value={rulePattern} onChange={(e) => setRulePattern(e.target.value)} />
              </div>
              <div className="form-row">
                <div>
                  <label className="field-label">Severity</label>
                  <select className="select" value={ruleSeverity} onChange={(e) => setRuleSeverity(e.target.value)}>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="field-label">Min Shannon Entropy (0 = off)</label>
                  <input className="input mono" type="number" step="0.1" min={0} max={6} value={ruleEntropy} onChange={(e) => setRuleEntropy(Number(e.target.value))} />
                </div>
              </div>
              <div className="actions-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn" onClick={() => setShowRule(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Save Rule</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
