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

export type TeamTab = 'users' | 'sso' | 'email'

export interface ParsedRoute {
  projectSlug: string | null
  section: Section
  inviteToken?: string | null
  resetToken?: string | null
  forgotPassword?: boolean
  teamTab?: TeamTab
}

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
    const teamTab: TeamTab = sub === 'sso' ? 'sso' : sub === 'email' ? 'email' : 'users'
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
