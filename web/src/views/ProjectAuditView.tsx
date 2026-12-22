import React, { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, RefreshCw, Search, X } from 'lucide-react'
import { api, AuditLog, Project } from '../api'
import { extractAuditEnv, formatAuditAction, formatAuditDetails } from '../utils/format'

interface Props {
  project: Project
}

const ACTION_FILTERS = [
  { value: '', label: 'All actions' },
  { value: 'secret.read', label: 'Secret revealed / read' },
  { value: 'secret.read.bulk', label: 'Secrets read (bulk)' },
  { value: 'secret.upsert', label: 'Secret saved' },
  { value: 'secret.delete', label: 'Secret deleted' },
  { value: 'secret.rollback', label: 'Secret rolled back' },
  { value: 'secret.versions.read', label: 'Version history viewed' },
  { value: 'secret.export', label: 'Secrets exported' },
  { value: 'secret.import', label: 'Secrets imported' },
  { value: 'secret.copy', label: 'Secrets copied' },
  { value: 'secret.', label: 'All secret events' },
  { value: 'token.', label: 'Service tokens' },
  { value: 'project.member.', label: 'Project members' },
  { value: 'sync.', label: 'Syncs' },
  { value: 'agent.', label: 'Agent Vault' },
  { value: 'radar.', label: 'Secret scanning' },
]

export function ProjectAuditView({ project }: Props) {
  const [logs, setLogs] = useState<AuditLog[]>([])
  const [total, setTotal] = useState(0)
  const [totalPages, setTotalPages] = useState(1)
  const [page, setPage] = useState(1)
  const [limit, setLimit] = useState(25)

  const [searchInput, setSearchInput] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [envFilter, setEnvFilter] = useState('')
  const [actorFilter, setActorFilter] = useState('')

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedQuery(searchInput.trim())
      setPage(1)
    }, 220)
    return () => clearTimeout(t)
  }, [searchInput])

  useEffect(() => {
    setPage(1)
    setEnvFilter('')
  }, [project.id])

  const loadLogs = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await api.listAuditLogs({
        projectId: project.id,
        q: debouncedQuery || undefined,
        action: actionFilter || undefined,
        env: envFilter || undefined,
        actorType: actorFilter || undefined,
        page,
        limit,
      })
      setLogs(res.items || [])
      setTotal(res.total)
      setTotalPages(res.total_pages || 1)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadLogs()
  }, [project.id, debouncedQuery, actionFilter, envFilter, actorFilter, page, limit])

  const hasFilters = Boolean(searchInput.trim() || actionFilter || envFilter || actorFilter)

  const clearFilters = () => {
    setSearchInput('')
    setDebouncedQuery('')
    setActionFilter('')
    setEnvFilter('')
    setActorFilter('')
    setPage(1)
  }

  const startItem = total === 0 ? 0 : (page - 1) * limit + 1
  const endItem = Math.min(page * limit, total)

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="audit-heading">Audit</h1>
          <p className="page-desc">Inspect secret access and configuration events recorded for {project.name}.</p>
        </div>
        <button data-testid="audit-refresh-btn" className="btn" onClick={loadLogs} disabled={loading}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {error && <div className="alert err">{error}</div>}

      <div className="toolbar">
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', flex: 1 }}>
          <div className="search-wrap" style={{ width: 260 }}>
            <Search size={14} className="search-icon" />
            <input
              data-testid="audit-search-input"
              className="input"
              style={{ paddingLeft: 32, height: 34 }}
              placeholder="Search actor, secret, or event…"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
            />
          </div>

          <select
            data-testid="audit-action-filter"
            className="select-clean"
            aria-label="Filter by action"
            style={{ width: 'auto', minWidth: 175, height: 34 }}
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value)
              setPage(1)
            }}
          >
            {ACTION_FILTERS.map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>

          <select
            data-testid="audit-env-filter"
            className="select-clean"
            aria-label="Filter by environment"
            style={{ width: 'auto', minWidth: 155, height: 34 }}
            value={envFilter}
            onChange={(e) => {
              setEnvFilter(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All environments</option>
            {(project.environments || []).map((env) => (
              <option key={env.id} value={env.slug}>{env.name}</option>
            ))}
          </select>

          <select
            data-testid="audit-actor-filter"
            className="select-clean"
            aria-label="Filter by actor type"
            style={{ width: 'auto', minWidth: 140, height: 34 }}
            value={actorFilter}
            onChange={(e) => {
              setActorFilter(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All actors</option>
            <option value="user">Users</option>
            <option value="service_token">Service tokens</option>
            <option value="mcp_token">MCP tokens</option>
          </select>

          {hasFilters && (
            <button data-testid="audit-clear-filters-btn" className="btn btn-ghost btn-sm" onClick={clearFilters}>
              <X size={13} /> Clear
            </button>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Events</span>
          <span className="tab-count">{total}</span>
        </div>
        <div className="table-scroll">
          {loading && logs.length === 0 ? (
            <div className="empty"><span className="hint">Loading audit events…</span></div>
          ) : logs.length === 0 ? (
            <div className="empty">
              <span className="hint">
                {hasFilters ? 'No audit events match the current filters.' : 'No activity recorded for this project yet.'}
              </span>
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Environment</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => {
                  const isToken = l.actor_type === 'service_token'
                  const actorText = isToken ? l.actor_label.replace(/^token:/, '') : l.actor_label
                  const envLabel = extractAuditEnv(l.metadata)
                  const actionLabel = formatAuditAction(l.action, l.metadata)
                  return (
                    <tr key={l.id}>
                      <td className="hint" style={{ whiteSpace: 'nowrap' }}>{new Date(l.created_at).toLocaleString()}</td>
                      <td className="mono" style={{ fontSize: 12.5 }}>
                        {isToken && <span className="tag" style={{ marginRight: 6 }}>Token</span>}
                        {actorText}
                      </td>
                      <td>
                        <span className="tag" title={l.action}>{actionLabel}</span>
                      </td>
                      <td>
                        {envLabel ? (
                          <span className="tag mono">{envLabel}</span>
                        ) : (
                          <span className="hint">—</span>
                        )}
                      </td>
                      <td className="mono hint" style={{ fontSize: 12.5 }}>
                        {formatAuditDetails(l.action, l.resource_type, l.metadata)}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="card-footer">
          <span className="hint" style={{ fontSize: 12.5 }}>
            {total === 0 ? '0 events' : `Showing ${startItem}–${endItem} of ${total}`}
          </span>
          <div className="row" style={{ gap: 8 }}>
            <select
              data-testid="audit-page-size"
              className="select-clean"
              aria-label="Events per page"
              style={{ width: 'auto', height: 30, fontSize: 12, paddingTop: 2, paddingBottom: 2 }}
              value={limit}
              onChange={(e) => {
                setLimit(Number(e.target.value))
                setPage(1)
              }}
            >
              <option value={25}>25 / page</option>
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
            <button
              data-testid="audit-prev-page"
              className="btn btn-sm"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              <ChevronLeft size={13} /> Prev
            </button>
            <span className="hint mono" style={{ fontSize: 12, minWidth: 64, textAlign: 'center' }}>
              {page} / {totalPages}
            </span>
            <button
              data-testid="audit-next-page"
              className="btn btn-sm"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next <ChevronRight size={13} />
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
