export interface ProjectSummary {
  id: string
  slug: string
  name: string
  description: string
  is_favorite?: boolean
  secret_count: number
  sync_count: number
  open_finding_count: number
}

export type ProjectFilterMode = 'all' | 'favorites' | 'alerts'
export type ProjectSortBy = 'favorites' | 'name' | 'secrets' | 'findings'

/**
 * Prepends a visited project ID to a bounded recent-projects list without duplicates.
 *
 * @case prepend_new_id: (["p1","p2"], "p3", 5) => ["p3","p1","p2"]
 * @case move_existing_to_front: (["p1","p2","p3"], "p2", 5) => ["p2","p1","p3"]
 * @case cap_at_max: (["p1","p2","p3"], "p4", 3) => ["p4","p1","p2"]
 * @case ignore_empty_id: (["p1"], "", 5) => ["p1"]
 */
export function pushRecentProjectId(existing: string[], projectId: string, max = 5): string[] {
  const id = (projectId || '').trim()
  if (!id) return existing
  const deduped = [id, ...existing.filter((x) => x !== id)]
  return deduped.slice(0, Math.max(1, max))
}

function matchesProjectQuery(p: ProjectSummary, q: string): boolean {
  if (!q) return true
  return (
    p.name.toLowerCase().includes(q) ||
    p.slug.toLowerCase().includes(q) ||
    (p.description || '').toLowerCase().includes(q)
  )
}

function matchRank(p: ProjectSummary, q: string): number {
  const name = p.name.toLowerCase()
  const slug = p.slug.toLowerCase()
  if (name === q || slug === q) return 0
  if (name.startsWith(q) || slug.startsWith(q)) return 1
  if (name.includes(q) || slug.includes(q)) return 2
  return 3
}

/**
 * Filters projects by search query (name, slug, description) and tab mode.
 *
 * @case filter_favorites_only: ([{"id":"1","slug":"a","name":"Alpha","description":"","is_favorite":true,"secret_count":1,"sync_count":0,"open_finding_count":0},{"id":"2","slug":"b","name":"Beta","description":"","is_favorite":false,"secret_count":2,"sync_count":0,"open_finding_count":1}], "", "favorites") => [{"id":"1","slug":"a","name":"Alpha","description":"","is_favorite":true,"secret_count":1,"sync_count":0,"open_finding_count":0}]
 * @case filter_alerts_only: ([{"id":"1","slug":"a","name":"Alpha","description":"","is_favorite":true,"secret_count":1,"sync_count":0,"open_finding_count":0},{"id":"2","slug":"b","name":"Beta","description":"","is_favorite":false,"secret_count":2,"sync_count":0,"open_finding_count":1}], "", "alerts") => [{"id":"2","slug":"b","name":"Beta","description":"","is_favorite":false,"secret_count":2,"sync_count":0,"open_finding_count":1}]
 */
export function filterProjects<T extends ProjectSummary>(
  projects: T[],
  query: string,
  mode: ProjectFilterMode = 'all',
): T[] {
  const q = (query || '').trim().toLowerCase()
  return projects.filter((p) => {
    if (mode === 'favorites' && !p.is_favorite) return false
    if (mode === 'alerts' && (p.open_finding_count || 0) <= 0) return false
    return matchesProjectQuery(p, q)
  })
}

/**
 * Sorts projects according to the selected overview sort mode.
 */
export function sortProjects<T extends ProjectSummary>(projects: T[], sortBy: ProjectSortBy = 'favorites'): T[] {
  const copy = [...projects]
  copy.sort((a, b) => {
    if (sortBy === 'favorites') {
      const favDiff = Number(!!b.is_favorite) - Number(!!a.is_favorite)
      if (favDiff !== 0) return favDiff
      return a.name.localeCompare(b.name)
    }
    if (sortBy === 'secrets') {
      const diff = (b.secret_count || 0) - (a.secret_count || 0)
      if (diff !== 0) return diff
      return a.name.localeCompare(b.name)
    }
    if (sortBy === 'findings') {
      const diff = (b.open_finding_count || 0) - (a.open_finding_count || 0)
      if (diff !== 0) return diff
      return a.name.localeCompare(b.name)
    }
    return a.name.localeCompare(b.name)
  })
  return copy
}

export interface SwitcherProjectGroups<T extends ProjectSummary> {
  isSearching: boolean
  matches: T[]
  favorites: T[]
  recent: T[]
  others: T[]
}

/**
 * Organizes projects for the command-palette switcher into Favorites, Recent,
 * and All projects (or relevance-ranked flat search matches when querying).
 */
export function groupProjectsForSwitcher<T extends ProjectSummary>(
  projects: T[],
  recentIds: string[],
  query: string,
): SwitcherProjectGroups<T> {
  const q = (query || '').trim().toLowerCase()
  if (q) {
    const matches = projects
      .filter((p) => matchesProjectQuery(p, q))
      .sort((a, b) => {
        const rankDiff = matchRank(a, q) - matchRank(b, q)
        if (rankDiff !== 0) return rankDiff
        const favDiff = Number(!!b.is_favorite) - Number(!!a.is_favorite)
        if (favDiff !== 0) return favDiff
        return a.name.localeCompare(b.name)
      })
    return { isSearching: true, matches, favorites: [], recent: [], others: [] }
  }

  const byId = new Map<string, T>(projects.map((p) => [p.id, p]))
  const favorites = projects.filter((p) => !!p.is_favorite).sort((a, b) => a.name.localeCompare(b.name))
  const favIds = new Set(favorites.map((p) => p.id))

  const recent: T[] = []
  const recentSet = new Set<string>()
  for (const id of recentIds) {
    if (favIds.has(id) || recentSet.has(id)) continue
    const proj = byId.get(id)
    if (proj) {
      recent.push(proj)
      recentSet.add(id)
      if (recent.length >= 5) break
    }
  }

  const others = projects
    .filter((p) => !favIds.has(p.id) && !recentSet.has(p.id))
    .sort((a, b) => a.name.localeCompare(b.name))

  return { isSearching: false, matches: [], favorites, recent, others }
}

/**
 * Checks whether a project has at least one configured sync using the given provider
 * (used to show provider-specific UI sections like Coolify targets only when relevant).
 *
 * @case matches_configured_provider: ({"sync_providers":["coolify","gitlab_ci"]}, "coolify") => true
 * @case case_insensitive_match: ({"sync_providers":["Coolify"]}, "coolify") => true
 * @case false_when_missing: ({"sync_providers":["gitlab_ci"]}, "coolify") => false
 * @case false_when_empty: ({"sync_providers":[]}, "coolify") => false
 * @case false_when_null: (null, "coolify") => false
 */
export function projectHasSyncProvider(
  project: { sync_providers?: string[] } | null | undefined,
  provider: string,
): boolean {
  const target = (provider || '').trim().toLowerCase()
  if (!target || !project?.sync_providers?.length) return false
  return project.sync_providers.some((p) => (p || '').trim().toLowerCase() === target)
}
