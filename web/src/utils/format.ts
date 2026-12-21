const ROLE_RANK: Record<string, number> = {
  viewer: 1,
  editor: 2,
  admin: 3,
  owner: 4,
}

/**
 * Returns the numeric privilege level for a project role.
 *
 * @case viewer_rank: ("viewer") => 1
 * @case editor_rank: ("editor") => 2
 * @case admin_rank: ("admin") => 3
 * @case owner_rank: ("owner") => 4
 * @case unknown_rank: ("guest") => 0
 */
export function roleRank(role?: string | null): number {
  return ROLE_RANK[(role || '').trim().toLowerCase()] || 0
}

/**
 * Checks whether a user's project role satisfies the required minimum role.
 *
 * @case owner_satisfies_admin: ("owner", "admin") => true
 * @case admin_satisfies_editor: ("admin", "editor") => true
 * @case editor_cannot_admin: ("editor", "admin") => false
 * @case viewer_cannot_edit: ("viewer", "editor") => false
 * @case missing_role_denied: ("", "viewer") => false
 */
export function hasProjectRole(projectRole: string | undefined | null, requiredRole: 'viewer' | 'editor' | 'admin' | 'owner'): boolean {
  return roleRank(projectRole) >= roleRank(requiredRole)
}

/**
 * Formats an organization or project role slug for display.
 *
 * @case owner_label: ("owner") => "Owner"
 * @case admin_label: ("admin") => "Admin"
 * @case empty_fallback: ("") => "Member"
 */
export function formatRole(role?: string | null): string {
  const clean = (role || '').trim()
  if (!clean) return 'Member'
  return clean.charAt(0).toUpperCase() + clean.slice(1).toLowerCase()
}

/**
 * Computes two-letter avatar initials from a user's full name or email address.
 *
 * @case two_words: ("Alex Morgan", "alex@example.com") => "AM"
 * @case single_word: ("Jordan", "jordan@example.com") => "JO"
 * @case email_fallback: ("", "ops@example.com") => "OP"
 */
export function getInitials(name: string, email: string): string {
  const src = (name || email || '?').trim()
  const parts = src.split(/\s+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
  }
  return src.slice(0, 2).toUpperCase()
}

/**
 * Produces a concise human-readable browser and platform label from an HTTP User-Agent string.
 *
 * @case chrome_windows: ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36") => "Chrome · Windows"
 * @case firefox_linux: ("Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0") => "Firefox · Linux"
 * @case cli_client: ("curl/8.7.1") => "API / CLI client"
 * @case empty_ua: ("") => "Browser session"
 */
export function summarizeUserAgent(ua: string): string {
  if (!ua) return 'Browser session'
  const lower = ua.toLowerCase()
  let browser = 'Browser'
  if (lower.includes('edg/')) browser = 'Edge'
  else if (lower.includes('firefox/')) browser = 'Firefox'
  else if (lower.includes('chrome/') && !lower.includes('edg/')) browser = 'Chrome'
  else if (lower.includes('safari/') && !lower.includes('chrome/')) browser = 'Safari'
  else if (lower.includes('curl') || lower.includes('go-http-client')) browser = 'API / CLI client'

  let os = ''
  if (lower.includes('windows')) os = 'Windows'
  else if (lower.includes('mac os') || lower.includes('macintosh')) os = 'macOS'
  else if (lower.includes('linux')) os = 'Linux'
  else if (lower.includes('iphone') || lower.includes('ipad')) os = 'iOS'
  else if (lower.includes('android')) os = 'Android'

  return os ? `${browser} · ${os}` : browser
}
