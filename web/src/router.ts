export type Section =
  | 'projects'
  | 'vault'
  | 'syncs'
  | 'agent'
  | 'radar'
  | 'access'
  | 'audit'
  | 'settings'
  | 'team'
  | 'global-settings'
  | 'profile'

const SECTION_TO_SEGMENT: Record<Exclude<Section, 'projects' | 'team' | 'global-settings' | 'profile'>, string> = {
  vault: 'secrets',
  syncs: 'syncs',
  agent: 'agent-vault',
  radar: 'secret-scanning',
  access: 'access',
  audit: 'audit',
  settings: 'settings',
}

const SEGMENT_TO_SECTION: Record<string, Section> = {
  secrets: 'vault',
  vault: 'vault',
  syncs: 'syncs',
  'agent-vault': 'agent',
  agent: 'agent',
  'secret-scanning': 'radar',
  radar: 'radar',
  access: 'access',
  tokens: 'access',
  audit: 'audit',
  settings: 'settings',
}

export const SECTION_TITLES: Record<Section, string> = {
  projects: 'Projects',
  vault: 'Secrets',
  syncs: 'Syncs',
  agent: 'Agent Vault',
  radar: 'Secret Scanning',
  access: 'Access',
  audit: 'Audit',
  settings: 'Settings',
  team: 'Team',
  'global-settings': 'Global Settings',
  profile: 'Profile',
}

export type TeamTab = 'users' | 'connections' | 'sso' | 'email'

export interface ParsedRoute {
  projectSlug: string | null
  section: Section
  inviteToken?: string | null
  resetToken?: string | null
  forgotPassword?: boolean
  teamTab?: TeamTab
}

/**
 * Parses a Baoan SPA URL pathname into its active section, project slug, or public auth token.
 *
 * @case root_route: ("/") => {"projectSlug":null,"section":"vault"}
 * @case projects_index_route: ("/projects") => {"projectSlug":null,"section":"projects"}
 * @case team_connections_route: ("/team/connections") => {"projectSlug":null,"section":"team","teamTab":"connections"}
 * @case team_email_route: ("/team/email") => {"projectSlug":null,"section":"team","teamTab":"email"}
 * @case team_sso_route: ("/team/sso") => {"projectSlug":null,"section":"team","teamTab":"sso"}
 * @case global_settings_route: ("/settings") => {"projectSlug":null,"section":"global-settings"}
 * @case profile_route: ("/profile") => {"projectSlug":null,"section":"profile"}
 * @case project_radar_route: ("/projects/core-api/secret-scanning") => {"projectSlug":"core-api","section":"radar"}
 * @case project_access_route: ("/projects/core-api/access") => {"projectSlug":"core-api","section":"access"}
 * @case project_audit_route: ("/projects/core-api/audit") => {"projectSlug":"core-api","section":"audit"}
 * @case project_settings_route: ("/projects/core-api/settings") => {"projectSlug":"core-api","section":"settings"}
 * @case invite_route: ("/invite/bn_inv_abc") => {"projectSlug":null,"section":"vault","inviteToken":"bn_inv_abc"}
 * @case forgot_password_route: ("/forgot-password") => {"projectSlug":null,"section":"vault","forgotPassword":true}
 * @case reset_password_route: ("/reset-password/bn_rst_xyz") => {"projectSlug":null,"section":"vault","resetToken":"bn_rst_xyz"}
 */
export function parseLocation(pathname: string): ParsedRoute {
  const parts = pathname.split('/').filter(Boolean)
  if (parts.length === 0) {
    return { projectSlug: null, section: 'vault' }
  }
  if (parts[0] === 'invite' && parts[1]) {
    let tok = parts[1]
    try {
      tok = decodeURIComponent(parts[1])
    } catch {
      // keep raw
    }
    return { projectSlug: null, section: 'vault', inviteToken: tok }
  }
  if (parts[0] === 'forgot-password') {
    return { projectSlug: null, section: 'vault', forgotPassword: true }
  }
  if (parts[0] === 'reset-password' && parts[1]) {
    let tok = parts[1]
    try {
      tok = decodeURIComponent(parts[1])
    } catch {
      // keep raw
    }
    return { projectSlug: null, section: 'vault', resetToken: tok }
  }
  if (parts[0] === 'team') {
    const sub = parts[1]?.toLowerCase()
    const teamTab: TeamTab =
      sub === 'connections' ? 'connections' : sub === 'sso' ? 'sso' : sub === 'email' ? 'email' : 'users'
    return { projectSlug: null, section: 'team', teamTab }
  }
  if (parts[0] === 'settings') {
    return { projectSlug: null, section: 'global-settings' }
  }
  if (parts[0] === 'profile') {
    return { projectSlug: null, section: 'profile' }
  }
  if (parts[0] === 'projects') {
    if (!parts[1]) {
      return { projectSlug: null, section: 'projects' }
    }
    let slug = parts[1]
    try {
      slug = decodeURIComponent(parts[1])
    } catch {
      // keep raw segment
    }
    const section = parts[2] ? SEGMENT_TO_SECTION[parts[2].toLowerCase()] || 'vault' : 'vault'
    return { projectSlug: slug, section }
  }
  return { projectSlug: null, section: 'vault' }
}

/**
 * Builds the canonical permalink path for a Baoan workspace section and optional project slug.
 *
 * @case build_projects_index: ("projects") => "/projects"
 * @case build_team: ("team") => "/team"
 * @case build_global_settings: ("global-settings") => "/settings"
 * @case build_profile: ("profile") => "/profile"
 * @case build_project_secrets: ("vault", "core-api") => "/projects/core-api/secrets"
 * @case build_project_radar: ("radar", "core-api") => "/projects/core-api/secret-scanning"
 * @case build_project_audit: ("audit", "core-api") => "/projects/core-api/audit"
 * @case build_project_settings: ("settings", "core-api") => "/projects/core-api/settings"
 * @case build_no_project: ("vault", null) => "/"
 */
export function buildPath(section: Section, projectSlug?: string | null): string {
  if (section === 'projects') {
    return '/projects'
  }
  if (section === 'team') {
    return '/team'
  }
  if (section === 'global-settings') {
    return '/settings'
  }
  if (section === 'profile') {
    return '/profile'
  }
  if (!projectSlug) {
    return '/'
  }
  return `/projects/${encodeURIComponent(projectSlug)}/${SECTION_TO_SEGMENT[section]}`
}
