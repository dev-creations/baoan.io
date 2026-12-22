import React, { useEffect, useMemo, useRef, useState } from 'react'
import { Check, ChevronsUpDown, Clock, Folder, LayoutGrid, Plus, Search, Star } from 'lucide-react'
import { Project } from '../api'
import { groupProjectsForSwitcher } from '../utils/projects'

interface Props {
  projects: Project[]
  activeProject: Project | null
  isProjectsOverview: boolean
  isGlobalSection: boolean
  recentProjectIds: string[]
  onSelectProject: (projectId: string) => void
  onToggleFavorite: (projectId: string, favorite: boolean) => void
  onOpenAllProjects: () => void
  onNewProject: () => void
}

export function ProjectSwitcher({
  projects,
  activeProject,
  isProjectsOverview,
  isGlobalSection,
  recentProjectIds,
  onSelectProject,
  onToggleFavorite,
  onOpenAllProjects,
  onNewProject,
}: Props) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [highlightIdx, setHighlightIdx] = useState(0)

  const containerRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)

  const groups = useMemo(
    () => groupProjectsForSwitcher(projects, recentProjectIds, query),
    [projects, recentProjectIds, query],
  )

  const flatItems = useMemo(() => {
    if (groups.isSearching) return groups.matches
    return [...groups.favorites, ...groups.recent, ...groups.others]
  }, [groups])

  useEffect(() => {
    setHighlightIdx(0)
  }, [query, open])

  // Global Cmd+K / Ctrl+K shortcut to jump between projects from anywhere
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setOpen((prev) => {
          if (!prev) setQuery('')
          return !prev
        })
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  // Focus search input when opening & close on outside click or Escape
  useEffect(() => {
    if (!open) return
    const timer = window.setTimeout(() => inputRef.current?.focus(), 0)
    const onMouseDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onMouseDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('mousedown', onMouseDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  // Keep highlighted row scrolled into view during arrow-key navigation
  useEffect(() => {
    if (!open || !listRef.current) return
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-highlighted="true"]')
    if (activeEl) {
      activeEl.scrollIntoView({ block: 'nearest' })
    }
  }, [highlightIdx, open])

  const handleSelect = (projectId: string) => {
    setOpen(false)
    setQuery('')
    onSelectProject(projectId)
  }

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault()
      setOpen(false)
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (flatItems.length > 0) {
        setHighlightIdx((i) => (i + 1) % flatItems.length)
      }
      return
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (flatItems.length > 0) {
        setHighlightIdx((i) => (i - 1 + flatItems.length) % flatItems.length)
      }
      return
    }
    if (e.key === 'Enter' && flatItems[highlightIdx]) {
      e.preventDefault()
      handleSelect(flatItems[highlightIdx].id)
    }
  }

  const isMac = typeof navigator !== 'undefined' && /mac/i.test(navigator.platform || navigator.userAgent)
  const shortcutLabel = isMac ? '⌘K' : 'Ctrl K'

  const renderRow = (p: Project, index: number) => {
    const isActive = !isProjectsOverview && !isGlobalSection && activeProject?.id === p.id
    const isHighlighted = index === highlightIdx
    return (
      <div
        key={p.id}
        role="option"
        aria-selected={isActive}
        data-highlighted={isHighlighted ? 'true' : 'false'}
        data-testid={`switcher-project-${p.slug}`}
        className={`switcher-item ${isHighlighted ? 'highlighted' : ''} ${isActive ? 'selected' : ''}`}
        onMouseEnter={() => setHighlightIdx(index)}
        onClick={() => handleSelect(p.id)}
      >
        <span className="switcher-item-check" aria-hidden="true">
          {isActive ? <Check size={13} /> : <Folder size={13} style={{ opacity: 0.55 }} />}
        </span>
        <div className="switcher-item-main">
          <div className="switcher-item-name">{p.name}</div>
          <div className="switcher-item-meta mono">
            {p.slug}
            {p.secret_count > 0 ? ` · ${p.secret_count} secrets` : ''}
          </div>
        </div>
        <div className="switcher-item-right">
          {p.open_finding_count > 0 && (
            <span className="switcher-alert-pill" title={`${p.open_finding_count} open scanning findings`}>
              {p.open_finding_count}
            </span>
          )}
          <button
            type="button"
            data-testid={`switcher-fav-${p.slug}`}
            className={`star-btn ${p.is_favorite ? 'active' : ''}`}
            title={p.is_favorite ? 'Remove from favorites' : 'Pin to favorites'}
            aria-label={p.is_favorite ? `Unpin ${p.name}` : `Pin ${p.name}`}
            onClick={(e) => {
              e.stopPropagation()
              onToggleFavorite(p.id, !p.is_favorite)
            }}
          >
            <Star size={13} fill={p.is_favorite ? 'currentColor' : 'none'} />
          </button>
        </div>
      </div>
    )
  }

  let runningIndex = 0

  return (
    <div className="project-switcher" ref={containerRef}>
      <button
        type="button"
        data-testid="project-switcher-trigger"
        className={`switcher-trigger ${open ? 'open' : ''} ${isGlobalSection ? 'muted' : ''}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => {
          setOpen((v) => {
            if (!v) setQuery('')
            return !v
          })
        }}
      >
        <span className="switcher-trigger-left">
          {isProjectsOverview ? (
            <LayoutGrid size={14} style={{ color: 'var(--accent-text)', flexShrink: 0 }} />
          ) : (
            <Folder size={14} style={{ color: isGlobalSection ? 'var(--text-muted)' : 'var(--accent-text)', flexShrink: 0 }} />
          )}
          <span className="switcher-trigger-label">
            {isProjectsOverview
              ? `All projects (${projects.length})`
              : activeProject
                ? activeProject.name
                : 'Select project'}
          </span>
          {!isProjectsOverview && activeProject?.is_favorite && (
            <Star size={11} fill="currentColor" style={{ color: 'var(--status-warn)', flexShrink: 0 }} />
          )}
          {!isProjectsOverview && (activeProject?.open_finding_count || 0) > 0 && (
            <span className="switcher-dot-alert" title={`${activeProject!.open_finding_count} open findings`} />
          )}
        </span>
        <span className="switcher-trigger-right">
          <kbd className="kbd-hint">{shortcutLabel}</kbd>
          <ChevronsUpDown size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
        </span>
      </button>

      {open && (
        <>
          <div className="switcher-backdrop" aria-hidden="true" onClick={() => setOpen(false)} />
          <div className="switcher-popover" data-testid="project-switcher-panel" role="listbox" aria-label="Switch project">
          <div className="switcher-search-bar">
            <Search size={14} className="switcher-search-icon" />
            <input
              ref={inputRef}
              data-testid="project-switcher-search"
              className="switcher-search-input"
              placeholder="Find project by name or slug…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleInputKeyDown}
            />
            {projects.length > 0 && (
              <span className="switcher-count mono">
                {query.trim() ? `${flatItems.length}/${projects.length}` : projects.length}
              </span>
            )}
          </div>

          <div className="switcher-list" ref={listRef}>
            {projects.length === 0 ? (
              <div className="switcher-empty">No projects yet. Create your first project below.</div>
            ) : flatItems.length === 0 ? (
              <div className="switcher-empty">No projects match “{query.trim()}”.</div>
            ) : groups.isSearching ? (
              groups.matches.map((p) => renderRow(p, runningIndex++))
            ) : (
              <>
                {groups.favorites.length > 0 && (
                  <div className="switcher-group">
                    <div className="switcher-group-head">
                      <Star size={11} /> Favorites
                    </div>
                    {groups.favorites.map((p) => renderRow(p, runningIndex++))}
                  </div>
                )}
                {groups.recent.length > 0 && (
                  <div className="switcher-group">
                    <div className="switcher-group-head">
                      <Clock size={11} /> Recent
                    </div>
                    {groups.recent.map((p) => renderRow(p, runningIndex++))}
                  </div>
                )}
                {groups.others.length > 0 && (
                  <div className="switcher-group">
                    <div className="switcher-group-head">
                      <Folder size={11} /> {groups.favorites.length > 0 || groups.recent.length > 0 ? 'Other projects' : 'All projects'}
                    </div>
                    {groups.others.map((p) => renderRow(p, runningIndex++))}
                  </div>
                )}
              </>
            )}
          </div>

          <div className="switcher-foot">
            <button
              type="button"
              data-testid="switcher-all-projects-btn"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setOpen(false)
                onOpenAllProjects()
              }}
            >
              <LayoutGrid size={13} /> All projects ({projects.length})
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setOpen(false)
                onNewProject()
              }}
            >
              <Plus size={13} /> New project
            </button>
          </div>
        </div>
        </>
      )}
    </div>
  )
}
