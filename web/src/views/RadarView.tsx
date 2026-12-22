import React, { useEffect, useState } from 'react'
import { Check, CheckCircle2, Copy, EyeOff, Lock, Pencil, Plus, Radar, RefreshCw, SearchCode, Trash2, X } from 'lucide-react'
import { api, Project, RadarFinding, RadarRule, RadarSource } from '../api'
import { hasProjectRole } from '../utils/format'
import { ActionMenu } from '../components/ActionMenu'

interface Props {
  project: Project
  onRefreshOverview: () => void
}

const RADAR_PROVIDER_META: Record<
  string,
  {
    repoPlaceholder: string
    repoHint: string
    tokenPlaceholder: string
    tokenRequirements: string
    webhookSupported: boolean
    webhookRequirements: string
  }
> = {
  github: {
    repoPlaceholder: 'https://github.com/org/repo.git',
    repoHint: 'Use an https:// or http:// clone URL (SSH git@ URLs are not supported). Leave blank to scan GitHub push webhook commit messages only.',
    tokenPlaceholder: 'github_pat_... or ghp_... (Contents: Read-only)',
    tokenRequirements:
      'Minimum permissions: Fine-grained PAT with Contents: Read-only (Metadata: Read-only is added automatically) on this repository — or Classic PAT with repo scope for private repos.',
    webhookSupported: true,
    webhookRequirements:
      'No token scopes needed (repository Admin permission to create). Set Payload URL, Content type: application/json, Secret (verified via X-Hub-Signature-256), and Events: Just the push event. Optional if Baoan is behind Tailscale/VPN — trigger scans manually with Scan or via API/CLI.',
  },
  gitlab: {
    repoPlaceholder: 'https://gitlab.com/group/project.git',
    repoHint: 'Use an https:// or http:// clone URL (SSH git@ URLs are not supported). Required for manual scans and GitLab push webhooks.',
    tokenPlaceholder: 'glpat-... (read_repository scope)',
    tokenRequirements:
      'Minimum permissions: Project, Group, or Personal Access Token (glpat-...) with read_repository scope and at least the Reporter role (Guest cannot clone; read_api is insufficient; full api is unnecessary). Deploy tokens are not supported (Git auth uses oauth2).',
    webhookSupported: true,
    webhookRequirements:
      'No token scopes needed (Maintainer role in GitLab to create). Set URL, Secret token (verified via X-Gitlab-Token), and Trigger: Push events only. Optional if Baoan is behind Tailscale/VPN — trigger scans manually with Scan or via API/CLI.',
  },
  git_url: {
    repoPlaceholder: 'https://git.example.com/org/repo.git',
    repoHint: 'Use an https:// or http:// clone URL (SSH git@ URLs are not supported).',
    tokenPlaceholder: 'Read-only HTTPS clone token',
    tokenRequirements:
      'Minimum permissions: Read-only HTTPS repository pull/clone token (sent as HTTP Basic auth oauth2:<token> during shallow git clone).',
    webhookSupported: false,
    webhookRequirements:
      'Generic Git sources do not use provider webhooks. Trigger scans manually with Scan, via the scan API endpoint, or with the baoan scan CLI.',
  },
}

export function RadarView({ project, onRefreshOverview }: Props) {
  const canEdit = hasProjectRole(project.project_role, 'editor')
  const canAdmin = hasProjectRole(project.project_role, 'admin')

  const [tab, setTab] = useState<'findings' | 'sources' | 'scanner' | 'rules'>('findings')
  const [findings, setFindings] = useState<RadarFinding[]>([])
  const [sources, setSources] = useState<RadarSource[]>([])
  const [rules, setRules] = useState<RadarRule[]>([])
  const [statusFilter, setStatusFilter] = useState('open')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [copiedWh, setCopiedWh] = useState(false)

  // Quick scan
  const [scanFile, setScanFile] = useState('snippet.txt')
  const [scanContent, setScanContent] = useState('')
  const [scanPersist, setScanPersist] = useState(true)
  const [scanMatches, setScanMatches] = useState<RadarFinding[] | null>(null)

  // Connect / Edit repo drawer
  const [showSource, setShowSource] = useState(false)
  const [editingSource, setEditingSource] = useState<RadarSource | null>(null)
  const [srcName, setSrcName] = useState('')
  const [srcProvider, setSrcProvider] = useState('github')
  const [srcRepoURL, setSrcRepoURL] = useState('')
  const [srcBranch, setSrcBranch] = useState('main')
  const [srcToken, setSrcToken] = useState('')
  const [clearToken, setClearToken] = useState(false)
  const [sourceErr, setSourceErr] = useState('')
  const [createdWebhook, setCreatedWebhook] = useState<{ provider: string; path: string; secret: string } | null>(null)

  // Custom rule drawer
  const [showRule, setShowRule] = useState(false)
  const [ruleId, setRuleId] = useState('')
  const [ruleName, setRuleName] = useState('')
  const [rulePattern, setRulePattern] = useState('')
  const [ruleSeverity, setRuleSeverity] = useState('high')
  const [ruleEntropy, setRuleEntropy] = useState(0)
  const [ruleErr, setRuleErr] = useState('')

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

  const openConnectSource = () => {
    setEditingSource(null)
    setSrcName('')
    setSrcProvider('github')
    setSrcRepoURL('')
    setSrcBranch('main')
    setSrcToken('')
    setClearToken(false)
    setSourceErr('')
    setShowSource(true)
  }

  const openEditSource = (s: RadarSource) => {
    setEditingSource(s)
    setSrcName(s.name)
    setSrcProvider(s.provider)
    setSrcRepoURL(s.repo_url || '')
    setSrcBranch(s.branch || 'main')
    setSrcToken('')
    setClearToken(false)
    setSourceErr('')
    setShowSource(true)
  }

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
      setNotice(`Scan complete: ${res.findings_count} finding(s) detected.`)
      await loadAll()
      onRefreshOverview()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleSaveSource = async (e: React.FormEvent) => {
    e.preventDefault()
    setSourceErr('')
    try {
      if (editingSource) {
        await api.updateRadarSource(project.id, editingSource.id, {
          name: srcName,
          repo_url: srcRepoURL,
          branch: srcBranch,
          access_token: srcToken || undefined,
          clear_access_token: clearToken,
        })
        setShowSource(false)
        setNotice(`Repository "${srcName}" updated.`)
      } else {
        const res = await api.createRadarSource(project.id, {
          name: srcName,
          provider: srcProvider,
          repo_url: srcRepoURL,
          branch: srcBranch,
          access_token: srcToken || undefined,
        })
        if (RADAR_PROVIDER_META[srcProvider]?.webhookSupported) {
          setCreatedWebhook({ provider: srcProvider, path: res.webhook_path, secret: res.webhook_secret })
        } else {
          setCreatedWebhook(null)
          setNotice(`Repository "${srcName}" connected. Trigger scans on demand with Scan or via the API.`)
        }
        setShowSource(false)
        setTab('sources')
      }
      await loadAll()
    } catch (err) {
      setSourceErr((err as Error).message)
    }
  }

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault()
    setRuleErr('')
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
      setRuleErr((err as Error).message)
    }
  }

  const sevTone = (sev: string) => (sev === 'critical' ? 'err' : sev === 'high' ? 'warn' : '')

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="radar-heading">Secret Scanning</h1>
          <p className="page-desc">Monitor public or private repositories and code snippets for exposed credentials.</p>
        </div>
        {canAdmin && (
          <div className="page-actions">
            <button className="btn desktop-only-action" onClick={() => { setRuleErr(''); setShowRule(true) }}>
              <Plus size={14} /> Custom rule
            </button>
            <button className="btn btn-primary page-action-primary" onClick={openConnectSource}>
              <Plus size={14} /> Connect repository
            </button>
            <ActionMenu
              className="mobile-only-action"
              ariaLabel="More secret scanning actions"
              groups={[
                {
                  label: 'Detection',
                  items: [
                    {
                      id: 'custom-rule',
                      label: 'New custom rule',
                      icon: <Plus size={14} />,
                      onClick: () => {
                        setRuleErr('')
                        setShowRule(true)
                      },
                    },
                  ],
                },
              ]}
            />
          </div>
        )}
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      {createdWebhook && (
        <div className="alert ok">
          <div className="row-between">
            <span style={{ fontWeight: 500 }}>Repository connected — add this optional webhook in your Git provider:</span>
            <div className="row">
              <button
                className="btn btn-sm"
                onClick={() => {
                  navigator.clipboard.writeText(`${window.location.origin}${createdWebhook.path}`)
                  setCopiedWh(true)
                  setTimeout(() => setCopiedWh(false), 1500)
                }}
              >
                {copiedWh ? <Check size={12} /> : <Copy size={12} />} Copy URL
              </button>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setCreatedWebhook(null)}><X size={14} /></button>
            </div>
          </div>
          <div className="code-box">
            {`URL: ${window.location.origin}${createdWebhook.path}\nSecret: ${createdWebhook.secret}`}
          </div>
          {RADAR_PROVIDER_META[createdWebhook.provider] && (
            <span className="hint" style={{ color: 'inherit', opacity: 0.9, lineHeight: 1.5 }}>
              {RADAR_PROVIDER_META[createdWebhook.provider].webhookRequirements}
            </span>
          )}
        </div>
      )}

      <div className="seg-tabs">
        <button data-testid="radar-tab-findings" className={`seg-tab ${tab === 'findings' ? 'active' : ''}`} onClick={() => setTab('findings')}>
          Findings <span className="tab-count">{findings.length}</span>
        </button>
        <button data-testid="radar-tab-sources" className={`seg-tab ${tab === 'sources' ? 'active' : ''}`} onClick={() => setTab('sources')}>
          Repositories <span className="tab-count">{sources.length}</span>
        </button>
        {canEdit && (
          <button data-testid="radar-tab-scanner" className={`seg-tab ${tab === 'scanner' ? 'active' : ''}`} onClick={() => setTab('scanner')}>
            Scan snippet
          </button>
        )}
        <button data-testid="radar-tab-rules" className={`seg-tab ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
          Rules <span className="tab-count">{rules.length}</span>
        </button>
      </div>

      {tab === 'findings' && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">Detected credentials</span>
            <div className="row" style={{ gap: 4 }}>
              {['open', 'resolved', 'ignored', 'all'].map((st) => (
                <button
                  key={st}
                  className={`btn btn-sm ${statusFilter === st ? '' : 'btn-ghost'}`}
                  onClick={() => setStatusFilter(st)}
                >
                  {st[0].toUpperCase() + st.slice(1)}
                </button>
              ))}
            </div>
          </div>
          <div className="table-scroll">
            {findings.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Radar size={18} /></div>
                <div className="empty-title">No {statusFilter === 'all' ? '' : statusFilter} findings</div>
                <p className="empty-desc">
                  Connect a repository or run the CLI scanner in CI to detect accidental credential commits.
                </p>
              </div>
            ) : (
              <table>
                <thead>
                  <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Preview</th><th>Status</th>{canEdit && <th style={{ textAlign: 'right' }}>Actions</th>}</tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td><span className={`tag ${sevTone(f.severity)}`}>{f.severity}</span></td>
                      <td>
                        <div style={{ fontWeight: 500 }}>{f.rule_name || f.rule_id}</div>
                        <div className="mono hint">{f.rule_id}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {f.file_path}:{f.line_number}
                        {f.commit_sha && <div className="hint">{f.commit_sha.slice(0, 8)}</div>}
                      </td>
                      <td className="mono hint">{f.match_preview_redacted}</td>
                      <td>
                        <span className={`status-dot ${f.status === 'open' ? 'err' : f.status === 'resolved' ? 'ok' : ''}`}>
                          {f.status}
                        </span>
                      </td>
                      {canEdit && (
                        <td>
                          <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                            {f.status !== 'resolved' && (
                              <button
                                className="btn btn-sm"
                                onClick={async () => {
                                  await api.updateRadarFinding(project.id, f.id, 'resolved')
                                  await loadAll()
                                  onRefreshOverview()
                                }}
                              >
                                <CheckCircle2 size={12} /> Resolve
                              </button>
                            )}
                            {f.status !== 'ignored' && (
                              <button
                                className="btn btn-ghost btn-sm"
                                onClick={async () => {
                                  await api.updateRadarFinding(project.id, f.id, 'ignored')
                                  await loadAll()
                                  onRefreshOverview()
                                }}
                              >
                                <EyeOff size={12} /> Ignore
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'sources' && (
        <div className="card">
          <div className="table-scroll">
            {sources.length === 0 ? (
              <div className="empty">
                <div className="empty-icon"><Radar size={18} /></div>
                <div className="empty-title">No repositories connected</div>
                <p className="empty-desc">Connect a public or private Git repository to scan commits on demand or automatically via webhooks.</p>
                {canAdmin && (
                  <button className="btn btn-primary" style={{ marginTop: 6 }} onClick={openConnectSource}>
                    <Plus size={14} /> Connect repository
                  </button>
                )}
              </div>
            ) : (
              <table>
                <thead><tr><th>Name</th><th>Provider</th><th>Repository</th><th>Last scan</th>{(canEdit || canAdmin) && <th style={{ textAlign: 'right' }}>Actions</th>}</tr></thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span style={{ fontWeight: 500 }}>{s.name}</span>
                          {s.has_access_token && (
                            <span className="tag" title="Authenticated with encrypted access token">
                              <Lock size={10} /> Private
                            </span>
                          )}
                        </div>
                      </td>
                      <td><span className="tag">{s.provider}</span></td>
                      <td className="mono hint">{s.repo_url || 'Webhook only'} ({s.branch})</td>
                      <td className="hint">{s.last_scanned_at ? new Date(s.last_scanned_at).toLocaleString() : 'Never'}</td>
                      {(canEdit || canAdmin) && (
                        <td>
                          <div className="row" style={{ justifyContent: 'flex-end', gap: 4 }}>
                            {canEdit && s.repo_url && (
                              <button
                                className="btn btn-sm"
                                onClick={async () => {
                                  setError('')
                                  setNotice('Scanning repository…')
                                  try {
                                    const res = await api.scanRadarSource(project.id, s.id)
                                    setNotice(`Scan finished: ${res.findings_count} finding(s).`)
                                    await loadAll()
                                    onRefreshOverview()
                                  } catch (e) {
                                    setNotice('')
                                    setError((e as Error).message)
                                  }
                                }}
                              >
                                <RefreshCw size={12} /> Scan
                              </button>
                            )}
                            {canAdmin && (
                              <>
                                <button className="btn btn-ghost btn-icon-sm" title="Edit repository" onClick={() => openEditSource(s)}>
                                  <Pencil size={14} />
                                </button>
                                <button
                                  className="btn btn-ghost btn-icon-sm"
                                  title="Delete repository"
                                  onClick={async () => {
                                    if (!confirm(`Disconnect repository "${s.name}"?`)) return
                                    await api.deleteRadarSource(project.id, s.id)
                                    await loadAll()
                                  }}
                                >
                                  <Trash2 size={14} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'scanner' && canEdit && (
        <div className="card">
          <form className="card-body form-stack" onSubmit={handleQuickScan}>
            <div className="form-grid-2">
              <div className="field">
                <label className="label">File name</label>
                <input className="input mono" value={scanFile} onChange={(e) => setScanFile(e.target.value)} />
              </div>
              <div style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: 8 }}>
                <label className="checkbox-row">
                  <input type="checkbox" checked={scanPersist} onChange={(e) => setScanPersist(e.target.checked)} />
                  Record matches in Findings
                </label>
              </div>
            </div>
            <div className="field">
              <label className="label">Content to scan</label>
              <textarea
                data-testid="radar-scan-content"
                className="textarea"
                rows={8}
                required
                placeholder="Paste a configuration file, diff, or code snippet to check for exposed secrets…"
                value={scanContent}
                onChange={(e) => setScanContent(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" data-testid="radar-scan-submit" className="btn btn-primary"><SearchCode size={14} /> Scan content</button>
            </div>
            {scanMatches && (
              <div className="code-box">
                {scanMatches.length === 0 ? 'No exposed secrets detected.' : JSON.stringify(scanMatches, null, 2)}
              </div>
            )}
          </form>
        </div>
      )}

      {tab === 'rules' && (
        <div className="card">
          <div className="table-scroll">
            <table>
              <thead><tr><th>Rule</th><th>Severity</th><th>Entropy</th><th>Source</th>{canAdmin && <th></th>}</tr></thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id || r.rule_id}>
                    <td>
                      <div style={{ fontWeight: 500 }}>{r.name}</div>
                      <div className="mono hint">{r.rule_id}</div>
                    </td>
                    <td><span className={`tag ${sevTone(r.severity)}`}>{r.severity}</span></td>
                    <td className="mono hint">{r.entropy_threshold > 0 ? `≥ ${r.entropy_threshold}` : '—'}</td>
                    <td className="hint">{r.builtin ? 'Built-in' : 'Custom'}</td>
                    {canAdmin && (
                      <td style={{ textAlign: 'right' }}>
                        {!r.builtin && r.id && (
                          <button
                            className="btn btn-ghost btn-icon-sm"
                            onClick={async () => {
                              await api.deleteRadarRule(project.id, r.id!)
                              await loadAll()
                            }}
                          >
                            <Trash2 size={14} />
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Connect / Edit Repository Drawer */}
      {showSource && (() => {
        const providerMeta = RADAR_PROVIDER_META[srcProvider] || RADAR_PROVIDER_META.git_url
        return (
        <div className="overlay" onClick={() => setShowSource(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">{editingSource ? `Edit ${editingSource.name}` : 'Connect repository'}</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowSource(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleSaveSource}>
              <div className="drawer-body form-stack">
                {sourceErr && <div className="alert err" style={{ marginBottom: 0 }}>{sourceErr}</div>}
                <div className="field">
                  <label className="label">Name</label>
                  <input className="input" required autoFocus placeholder="e.g. backend-api" value={srcName} onChange={(e) => setSrcName(e.target.value)} />
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Provider</label>
                    <select className="select-clean" disabled={!!editingSource} value={srcProvider} onChange={(e) => setSrcProvider(e.target.value)}>
                      <option value="github">GitHub</option>
                      <option value="gitlab">GitLab</option>
                      <option value="git_url">Generic Git</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Branch</label>
                    <input className="input mono" value={srcBranch} onChange={(e) => setSrcBranch(e.target.value)} />
                  </div>
                </div>
                <div className="field">
                  <label className="label">
                    Repository HTTPS URL
                    {srcProvider === 'github' && <span className="hint"> (optional for webhook-only)</span>}
                  </label>
                  <input
                    className="input mono"
                    placeholder={providerMeta.repoPlaceholder}
                    value={srcRepoURL}
                    onChange={(e) => { setSrcRepoURL(e.target.value); if (sourceErr) setSourceErr('') }}
                  />
                  <span className="hint">{providerMeta.repoHint}</span>
                </div>
                <div className="field">
                  <label className="label">
                    Access token <span className="hint">(optional, for private repositories)</span>
                  </label>
                  <input
                    className="input mono"
                    type="password"
                    disabled={clearToken}
                    placeholder={
                      editingSource?.has_access_token
                        ? 'Leave blank to keep stored token'
                        : providerMeta.tokenPlaceholder
                    }
                    value={srcToken}
                    onChange={(e) => setSrcToken(e.target.value)}
                  />
                  <span className="hint" style={{ lineHeight: 1.5 }}>
                    {providerMeta.tokenRequirements}
                  </span>
                  <span className="hint">
                    Encrypted at rest with AES-256-GCM and passed only via ephemeral Git auth headers during scans.
                  </span>
                  {editingSource?.has_access_token && (
                    <label className="checkbox-row" style={{ marginTop: 4 }}>
                      <input type="checkbox" checked={clearToken} onChange={(e) => setClearToken(e.target.checked)} />
                      Remove stored access token (switch to public clone)
                    </label>
                  )}
                </div>
                <div className="rule-box" style={{ gap: 6, padding: '10px 12px' }}>
                  <div style={{ fontWeight: 500, fontSize: 12.5 }}>
                    Webhook permissions &amp; setup{' '}
                    {providerMeta.webhookSupported && <span className="hint">(optional)</span>}
                  </div>
                  <span className="hint" style={{ lineHeight: 1.5 }}>
                    {providerMeta.webhookRequirements}
                  </span>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowSource(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">{editingSource ? 'Save changes' : 'Connect'}</button>
              </div>
            </form>
          </div>
        </div>
        )
      })()}

      {/* Custom Rule Drawer */}
      {showRule && (
        <div className="overlay" onClick={() => setShowRule(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">New detection rule</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowRule(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreateRule}>
              <div className="drawer-body form-stack">
                {ruleErr && <div className="alert err" style={{ marginBottom: 0 }}>{ruleErr}</div>}
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Rule ID</label>
                    <input className="input mono" required autoFocus placeholder="internal-api-key" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="label">Display name</label>
                    <input className="input" required placeholder="Internal API Key" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
                  </div>
                </div>
                <div className="field">
                  <label className="label">Regular expression (RE2)</label>
                  <input className="input mono" required placeholder="\b(org_live_[A-Za-z0-9]{24})\b" value={rulePattern} onChange={(e) => setRulePattern(e.target.value)} />
                </div>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="label">Severity</label>
                    <select className="select-clean" value={ruleSeverity} onChange={(e) => setRuleSeverity(e.target.value)}>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="label">Minimum entropy <span className="hint">(0 = off)</span></label>
                    <input className="input mono" type="number" step="0.1" min={0} max={6} value={ruleEntropy} onChange={(e) => setRuleEntropy(Number(e.target.value))} />
                  </div>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowRule(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Save rule</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
