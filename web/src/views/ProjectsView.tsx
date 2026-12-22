import React, { useMemo, useState } from 'react'
import { AlertTriangle, FolderPlus, KeyRound, Plus, RefreshCw, Search, Star } from 'lucide-react'
import { Project } from '../api'
import { buildPath } from '../router'
import { formatRole } from '../utils/format'
import { filterProjects, ProjectFilterMode, ProjectSortBy, sortProjects } from '../utils/projects'

interface Props {
  projects: Project[]
  activeProjectId: string
  onSelectProject: (projectId: string) => void
  onToggleFavorite: (projectId: string, favorite: boolean) => void
  onNewProject: () => void
}

export function ProjectsView({
  projects,
  activeProjectId,
  onSelectProject,
  onToggleFavorite,
  onNewProject,
}: Props) {
  const [filterMode, setFilterMode] = useState<ProjectFilterMode>('all')
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState<ProjectSortBy>('favorites')

  const favoritesCount = useMemo(() => projects.filter((p) => p.is_favorite).length, [projects])
  const alertsCount = useMemo(() => projects.filter((p) => (p.open_finding_count || 0) > 0).length, [projects])

  const visibleProjects = useMemo(() => {
    const filtered = filterProjects(projects, search, filterMode)
    return sortProjects(filtered, sortBy)
  }, [projects, search, filterMode, sortBy])

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title" data-testid="projects-heading">Projects</h1>
          <p className="page-desc">
            {projects.length === 0
              ? 'Organize secrets, syncs, agent policies, and repository scanning by project.'
              : `${projects.length} project${projects.length === 1 ? '' : 's'}${favoritesCount > 0 ? ` · ${favoritesCount} pinned` : ''}${alertsCount > 0 ? ` · ${alertsCount} with open alerts` : ''}`}
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={onNewProject}>
          <Plus size={14} /> New project
        </button>
      </div>

      {projects.length === 0 ? (
        <div className="card">
          <div className="empty" style={{ padding: '72px 24px' }}>
            <div className="empty-icon"><FolderPlus size={18} /></div>
            <div className="empty-title">Create your first project</div>
            <p className="empty-desc">
              Projects isolate secrets, sync destinations, Agent Vault policies, and secret scanning per service or application.
            </p>
            <button type="button" className="btn btn-primary" style={{ marginTop: 8 }} onClick={onNewProject}>
              <Plus size={14} /> Create project
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="toolbar">
            <div className="seg-tabs" style={{ marginBottom: 0 }}>
              <button
                type="button"
                data-testid="projects-tab-all"
                className={`seg-tab ${filterMode === 'all' ? 'active' : ''}`}
                onClick={() => setFilterMode('all')}
              >
                All <span className="tab-count">{projects.length}</span>
              </button>
              <button
                type="button"
                data-testid="projects-tab-favorites"
                className={`seg-tab ${filterMode === 'favorites' ? 'active' : ''}`}
                onClick={() => setFilterMode('favorites')}
              >
                Favorites <span className="tab-count">{favoritesCount}</span>
              </button>
              <button
                type="button"
                data-testid="projects-tab-alerts"
                className={`seg-tab ${filterMode === 'alerts' ? 'active' : ''}`}
                onClick={() => setFilterMode('alerts')}
              >
                Alerts <span className="tab-count">{alertsCount}</span>
              </button>
            </div>

            <div className="row" style={{ gap: 8 }}>
              <select
                data-testid="projects-sort-select"
                aria-label="Sort projects"
                className="select-clean"
                style={{ width: 'auto', minWidth: 155, height: 34, fontSize: 12.5 }}
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as ProjectSortBy)}
              >
                <option value="favorites">Favorites first</option>
                <option value="name">Name (A–Z)</option>
                <option value="secrets">Most secrets</option>
                <option value="findings">Open findings</option>
              </select>
              <div className="search-wrap">
                <Search size={14} className="search-icon" />
                <input
                  data-testid="projects-search-input"
                  className="input"
                  style={{ paddingLeft: 32, height: 34 }}
                  placeholder="Search projects…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="card">
            <div className="table-scroll">
              {visibleProjects.length === 0 ? (
                <div className="empty">
                  <div className="empty-title">No matching projects</div>
                  <p className="empty-desc">
                    {filterMode === 'favorites' && !search
                      ? 'Pin projects with the star icon to keep your daily workspaces at the top.'
                      : filterMode === 'alerts' && !search
                        ? 'No projects currently have open Secret Scanning findings.'
                        : 'Try adjusting your search query or filter.'}
                  </p>
                </div>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th style={{ width: 38 }} aria-label="Favorite"></th>
                      <th>Project</th>
                      <th>Environments</th>
                      <th>Secrets</th>
                      <th>Syncs</th>
                      <th>Findings</th>
                      <th style={{ textAlign: 'right' }}>Role</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleProjects.map((p) => {
                      const isActive = p.id === activeProjectId
                      return (
                        <tr key={p.id} className="project-table-row" onClick={() => onSelectProject(p.id)}>
                          <td onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              data-testid={`project-fav-${p.slug}`}
                              className={`star-btn ${p.is_favorite ? 'active' : ''}`}
                              title={p.is_favorite ? 'Remove from favorites' : 'Pin to favorites'}
                              aria-label={p.is_favorite ? `Unpin ${p.name}` : `Pin ${p.name}`}
                              onClick={() => onToggleFavorite(p.id, !p.is_favorite)}
                            >
                              <Star size={14} fill={p.is_favorite ? 'currentColor' : 'none'} />
                            </button>
                          </td>
                          <td>
                            <div className="row" style={{ gap: 8 }}>
                              <a
                                href={buildPath('vault', p.slug)}
                                className="project-row-link"
                                onClick={(e) => {
                                  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
                                    e.stopPropagation()
                                    return
                                  }
                                  e.preventDefault()
                                  e.stopPropagation()
                                  onSelectProject(p.id)
                                }}
                              >
                                {p.name}
                              </a>
                              <span className="hint mono" style={{ fontSize: 11.5 }}>{p.slug}</span>
                              {isActive && <span className="tag ok">Active</span>}
                            </div>
                            {p.description && (
                              <div className="hint" style={{ marginTop: 2, maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {p.description}
                              </div>
                            )}
                          </td>
                          <td>
                            <span className="tag mono">{p.environments?.length || 0} env{(p.environments?.length || 0) === 1 ? '' : 's'}</span>
                          </td>
                          <td>
                            <span className="row hint mono" style={{ gap: 5 }}>
                              <KeyRound size={12} /> {p.secret_count || 0}
                            </span>
                          </td>
                          <td>
                            <span className="row hint mono" style={{ gap: 5 }}>
                              <RefreshCw size={12} /> {p.sync_count || 0}
                            </span>
                          </td>
                          <td>
                            {(p.open_finding_count || 0) > 0 ? (
                              <span className="tag err mono">
                                <AlertTriangle size={11} /> {p.open_finding_count}
                              </span>
                            ) : (
                              <span className="hint mono">0</span>
                            )}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <span className="tag">{formatRole(p.project_role)}</span>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  )
}
