export type Section = 'vault' | 'syncs' | 'agent' | 'radar' | 'access' | 'team' | 'profile'

const SECTION_TO_SEGMENT: Record<Exclude<Section, 'team' | 'profile'>, string> = {
  vault: 'secrets',
  syncs: 'syncs',
  agent: 'agent-vault',
  radar: 'secret-scanning',
  access: 'access',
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
  audit: 'access',
}

export const SECTION_TITLES: Record<Section, string> = {
  vault: 'Secrets',
  syncs: 'Syncs',
  agent: 'Agent Vault',
  radar: 'Secret Scanning',
  access: 'Access & Audit',
  team: 'Team',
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
 * @case team_connections_route: ("/team/connections") => {"projectSlug":null,"section":"team","teamTab":"connections"}
 * @case team_email_route: ("/team/email") => {"projectSlug":null,"section":"team","teamTab":"email"}
 * @case team_sso_route: ("/team/sso") => {"projectSlug":null,"section":"team","teamTab":"sso"}
 * @case profile_route: ("/profile") => {"projectSlug":null,"section":"profile"}
 * @case project_radar_route: ("/projects/core-api/secret-scanning") => {"projectSlug":"core-api","section":"radar"}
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
  if (parts[0] === 'profile') {
    return { projectSlug: null, section: 'profile' }
  }
  if (parts[0] === 'projects' && parts[1]) {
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
 * @case build_team: ("team") => "/team"
 * @case build_profile: ("profile") => "/profile"
 * @case build_project_secrets: ("vault", "core-api") => "/projects/core-api/secrets"
 * @case build_project_radar: ("radar", "core-api") => "/projects/core-api/secret-scanning"
 * @case build_no_project: ("vault", null) => "/"
 */
export function buildPath(section: Section, projectSlug?: string | null): string {
  if (section === 'team') {
    return '/team'
  }
  if (section === 'profile') {
    return '/profile'
  }
  if (!projectSlug) {
    return '/'
  }
  return `/projects/${encodeURIComponent(projectSlug)}/${SECTION_TO_SEGMENT[section]}`
}
