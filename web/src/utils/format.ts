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

const AUDIT_ACTION_LABELS: Record<string, string> = {
  'secret.read': 'Secret read',
  'secret.read.bulk': 'Secrets read (bulk)',
  'secret.upsert': 'Secret saved',
  'secret.delete': 'Secret deleted',
  'secret.rollback': 'Secret rolled back',
  'secret.versions.read': 'Version history viewed',
  'secret.import': 'Secrets imported',
  'secret.export': 'Secrets exported',
  'secret.copy': 'Secrets copied',
  'token.create': 'Service token created',
  'token.revoke': 'Service token revoked',
  'mcp.token.create': 'MCP token created',
  'mcp.token.revoke': 'MCP token revoked',
  'project.create': 'Project created',
  'project.update': 'Project updated',
  'project.delete': 'Project deleted',
  'project.member.upsert': 'Member updated',
  'project.member.remove': 'Member removed',
  'environment.create': 'Environment created',
  'environment.update': 'Environment renamed',
  'environment.delete': 'Environment deleted',
  'sync.connection.create': 'Sync connection created',
  'sync.connection.update': 'Sync connection updated',
  'sync.connection.delete': 'Sync connection deleted',
  'sync.create': 'Sync created',
  'sync.update': 'Sync updated',
  'sync.delete': 'Sync deleted',
  'sync.run': 'Sync ran',
  'agent.bundle.create': 'Agent policy created',
  'agent.bundle.update': 'Agent policy updated',
  'agent.bundle.delete': 'Agent policy deleted',
  'agent.session.create': 'Agent session created',
  'agent.session.revoke': 'Agent session revoked',
  'radar.source.create': 'Repository connected',
  'radar.source.update': 'Repository updated',
  'radar.source.delete': 'Repository removed',
  'radar.source.scan': 'Repository scanned',
  'radar.rule.create': 'Scan rule created',
  'radar.rule.delete': 'Scan rule deleted',
  'radar.finding.update': 'Finding updated',
  'radar.cli.report': 'CLI scan reported',
}

/**
 * Returns a concise human-readable action label for an audit event.
 *
 * @case secret_revealed: ("secret.read", {"reason":"reveal"}) => "Secret revealed"
 * @case secret_copied: ("secret.read", {"reason":"copy"}) => "Secret copied"
 * @case secret_edit_opened: ("secret.read", {"reason":"edit"}) => "Secret opened to edit"
 * @case secret_api_read: ("secret.read", {"reason":"api"}) => "Secret read"
 * @case token_created: ("token.create", {}) => "Service token created"
 * @case unknown_action_fallback: ("custom.event_fired", {}) => "Custom event fired"
 */
export function formatAuditAction(action: string, metadata?: Record<string, unknown> | null): string {
  if (action === 'secret.read') {
    const reason = typeof metadata?.reason === 'string' ? metadata.reason.trim().toLowerCase() : ''
    if (reason === 'reveal') return 'Secret revealed'
    if (reason === 'copy') return 'Secret copied'
    if (reason === 'edit') return 'Secret opened to edit'
    return 'Secret read'
  }
  if (AUDIT_ACTION_LABELS[action]) {
    return AUDIT_ACTION_LABELS[action]
  }
  const clean = action.replace(/[._]+/g, ' ').trim()
  if (!clean) return 'Event'
  return clean.charAt(0).toUpperCase() + clean.slice(1)
}

/**
 * Extracts the environment label for the dedicated Environment column in the Audit table.
 *
 * @case direct_env: ({"env":"production"}) => "production"
 * @case copy_envs: ({"source_env":"development","target_env":"staging"}) => "development → staging"
 * @case no_env: ({"name":"CI Token"}) => ""
 */
export function extractAuditEnv(metadata?: Record<string, unknown> | null): string {
  const m = metadata || {}
  const str = (k: string) => (typeof m[k] === 'string' ? (m[k] as string).trim() : '')
  const env = str('env')
  if (env) return env
  const src = str('source_env')
  const dst = str('target_env')
  if (src && dst) return `${src} → ${dst}`
  return ''
}

/**
 * Formats an audit log entry's metadata into a concise detail summary.
 * Environment and read reason are excluded because they have dedicated columns.
 *
 * @case secret_read_key_only: ("secret.read", "secret", {"key":"DATABASE_URL","env":"production","reason":"reveal"}) => "DATABASE_URL"
 * @case secret_read_bulk: ("secret.read.bulk", "environment", {"env":"production","count":12}) => "12 secrets"
 * @case secret_upsert_v2: ("secret.upsert", "secret", {"key":"API_KEY","env":"staging","version":2}) => "API_KEY · v2"
 * @case secret_versions_read: ("secret.versions.read", "secret", {"key":"API_KEY","env":"staging","count":3}) => "API_KEY · 3 versions"
 * @case secret_copy_count: ("secret.copy", "environment", {"source_env":"development","target_env":"staging","copied":4}) => "4 copied"
 * @case fallback_resource: ("agent.session.revoke", "agent_session", {}) => "agent_session"
 */
export function formatAuditDetails(
  action: string,
  resourceType: string,
  metadata?: Record<string, unknown> | null,
): string {
  const m = metadata || {}
  const str = (k: string) => (typeof m[k] === 'string' ? (m[k] as string).trim() : '')
  const num = (k: string) => (typeof m[k] === 'number' ? (m[k] as number) : null)

  const key = str('key')
  const count = num('count')

  if (action === 'secret.read' && key) {
    return key
  }
  if (action === 'secret.read.bulk') {
    return count !== null ? `${count} secret${count === 1 ? '' : 's'}` : 'secrets'
  }
  if (action === 'secret.versions.read' && key) {
    return count !== null ? `${key} · ${count} version${count === 1 ? '' : 's'}` : key
  }
  if (action === 'secret.upsert' && key) {
    const ver = num('version')
    return ver !== null ? `${key} · v${ver}` : key
  }
  if (action === 'secret.delete' && key) {
    return key
  }
  if (action === 'secret.rollback' && key) {
    const tv = num('target_version')
    return tv !== null ? `${key} · to v${tv}` : key
  }
  if (action === 'secret.export' || action === 'secret.import') {
    const fmt = str('format')
    const parts: string[] = []
    if (count !== null) parts.push(`${count} secret${count === 1 ? '' : 's'}`)
    if (fmt) parts.push(fmt)
    if (parts.length > 0) return parts.join(' · ')
  }
  if (action === 'secret.copy') {
    const copied = num('copied')
    if (copied !== null) return `${copied} copied`
  }
  if (str('email') && str('role')) {
    return `${str('email')} · ${str('role')}`
  }
  if (str('name')) {
    return str('name')
  }
  if (str('slug')) {
    return str('slug')
  }
  if (key) {
    return key
  }
  return resourceType
}

/**
 * Formats a secret's build/runtime usage scope for UI display.
 *
 * @case runtime_scope: ("runtime") => "Runtime"
 * @case build_scope: ("build") => "Build"
 * @case both_scope: ("both") => "Build & Runtime"
 * @case empty_scope_fallback: ("") => "Runtime"
 */
export function formatSecretUsageScope(scope?: string | null): string {
  switch ((scope || '').trim().toLowerCase()) {
    case 'build':
      return 'Build'
    case 'both':
      return 'Build & Runtime'
    default:
      return 'Runtime'
  }
}

/**
 * Formats a sync's secret scope filter for UI display.
 *
 * @case all_secrets: ("all") => "All secrets"
 * @case runtime_only: ("runtime") => "Runtime only"
 * @case build_only: ("build") => "Build only"
 * @case empty_sync_scope: ("") => "All secrets"
 */
export function formatSyncSecretScope(scope?: string | null): string {
  switch ((scope || '').trim().toLowerCase()) {
    case 'runtime':
      return 'Runtime only'
    case 'build':
      return 'Build only'
    default:
      return 'All secrets'
  }
}
