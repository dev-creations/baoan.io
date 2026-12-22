export interface OverviewStats {
  projects: number
  secrets: number
  syncs: number
  agent_bundles: number
  active_agent_sessions: number
  open_findings: number
  encryption_algo: string
  agent_proxy_port: string
  sync_limit: string
}

export interface CoolifyEnvTarget {
  label?: string
  resource_type: 'application' | 'service'
  resource_uuid: string
  is_preview?: boolean
}

export interface Environment {
  id: string
  project_id: string
  slug: string
  name: string
  position: number
  coolify_targets?: CoolifyEnvTarget[]
}

export interface Project {
  id: string
  slug: string
  name: string
  description: string
  key_version: number
  project_role?: string
  environments: Environment[]
  secret_count: number
  sync_count: number
  sync_providers?: string[]
  open_finding_count: number
  is_favorite?: boolean
  created_at: string
}

export interface UserAccount {
  id: string
  email: string
  name: string
  role: string
  created_at: string
}

export interface PublicSSOProvider {
  id: string
  name: string
}

export interface UserIdentity {
  id: string
  user_id: string
  provider: string
  provider_email: string
  provider_username: string
  created_at: string
}

export interface UserProfile {
  id: string
  email: string
  name: string
  role: string
  has_password: boolean
  totp_enabled: boolean
  recovery_codes_remaining: number
  created_at: string
  identities: UserIdentity[]
  available_providers: PublicSSOProvider[]
}

export interface UserInvite {
  id: string
  email: string
  name: string
  role: string
  expires_at: string
  created_at: string
}

export interface PublicInviteInfo {
  email: string
  name: string
  role: string
  expires_at: string
  sso_providers?: PublicSSOProvider[]
  local_registration_disabled?: boolean
}

export interface UserSession {
  id: string
  ip_address: string
  user_agent: string
  current: boolean
  created_at: string
  last_seen_at: string
  expires_at: string
}

export interface TOTPSetupResponse {
  secret: string
  otpauth_uri: string
  qr_svg: string
}

export interface SSOProviderConfig {
  provider: string
  display_name: string
  enabled: boolean
  issuer_url: string
  client_id: string
  has_client_secret: boolean
  source: 'env' | 'database' | 'unconfigured'
  callback_url: string
  updated_at?: string
}

export interface SMTPSettings {
  enabled: boolean
  host: string
  port: number
  username: string
  has_password: boolean
  from_email: string
  from_name: string
  tls_mode: 'starttls' | 'tls' | 'none'
  skip_tls_verify: boolean
  alert_radar_findings: boolean
  alert_sync_failures: boolean
  alert_extra_recipients: string
  source: 'env' | 'database' | 'unconfigured'
  updated_at?: string
}

export interface DefaultEnvironmentSpec {
  slug: string
  name: string
}

export interface SSORoleMapping {
  claim_value: string
  role: 'owner' | 'admin' | 'member'
}

export interface SSOPolicyLocks {
  disable_local_registration_env: boolean
  enforce_sso_env: boolean
}

export interface SSOPolicy {
  disable_local_registration: boolean
  enforce_sso: boolean
  enforce_sso_allow_owner: boolean
  sso_auto_provision: boolean
  sso_allowed_domains: string[]
  sso_role_mappings: SSORoleMapping[]
  locks: SSOPolicyLocks
  updated_at?: string
}

export interface GlobalSettings {
  default_environments: DefaultEnvironmentSpec[]
  updated_at?: string
}

export interface ProjectMember {
  project_id: string
  user_id: string
  email: string
  name: string
  global_role: string
  role: string
  created_at: string
}

export type SecretUsageScope = 'runtime' | 'build' | 'both'
export type SyncSecretScope = 'all' | 'runtime' | 'build'

export interface SecretItem {
  id: string
  project_id: string
  environment_id: string
  folder_path: string
  key: string
  value?: string
  value_hash?: string
  description: string
  usage_scope: SecretUsageScope
  current_version: number
  updated_at: string
}

export interface SecretVersion {
  id: string
  version: number
  value: string
  comment: string
  created_by: string
  created_at: string
}

export interface SyncFieldSpec {
  name: string
  label: string
  type: string
  required: boolean
  placeholder?: string
  secret?: boolean
  default?: string
  options?: { value: string; label: string }[]
}

export interface SyncProviderMeta {
  id: string
  name: string
  description: string
  connection_fields: SyncFieldSpec[]
  target_fields: SyncFieldSpec[]
  supports_fetch: boolean
}

export interface SyncConnection {
  id: string
  project_id?: string
  scope: 'organization' | 'project'
  name: string
  provider: string
  config_preview?: Record<string, unknown>
  created_at: string
}

export interface SecretSync {
  id: string
  name: string
  environment_id?: string
  environment_slug: string
  folder_path: string
  connection_id: string
  connection_name: string
  connection_scope?: 'organization' | 'project'
  provider: string
  target_config: Record<string, unknown>
  secret_scope?: SyncSecretScope
  auto_sync: boolean
  delete_removed: boolean
  enabled: boolean
  last_synced_at?: string
  last_status: string
  last_error: string
}

export interface SyncRun {
  id: string
  trigger: string
  status: string
  added_count: number
  updated_count: number
  deleted_count: number
  error_message: string
  started_at: string
  finished_at?: string
}

export interface AgentInjectionRule {
  secret_key: string
  allowed_hosts: string[]
  allowed_path_prefixes?: string[]
  allowed_methods?: string[]
  inject_as: string
  header_name?: string
  header_prefix?: string
  query_param?: string
  basic_username?: string
}

export interface MCPPolicy {
  enabled: boolean
  allow_tools?: string[]
  deny_tools?: string[]
}

export interface AgentBundle {
  id: string
  name: string
  description: string
  environment_slug: string
  folder_path: string
  default_action: string
  rules: AgentInjectionRule[]
  mcp_policy: MCPPolicy
}

export interface AgentSession {
  id: string
  bundle_id: string
  bundle_name: string
  label: string
  token_prefix: string
  ttl_minutes?: number
  sliding_window?: boolean
  expires_at: string
  max_expires_at?: string
  last_used_at?: string
  revoked_at?: string
  created_at: string
}

export interface AgentAuditEvent {
  id: string
  protocol: string
  method: string
  target_host: string
  target_path: string
  mcp_tool: string
  decision: string
  status_code: number
  injected_secrets: string[]
  redacted_response_count: number
  latency_ms: number
  created_at: string
}

export interface RadarSource {
  id: string
  name: string
  provider: string
  repo_url: string
  branch: string
  has_access_token?: boolean
  enabled: boolean
  last_scanned_at?: string
}

export interface RadarRule {
  id?: string
  rule_id: string
  name: string
  pattern: string
  entropy_threshold: number
  severity: string
  enabled: boolean
  builtin: boolean
}

export interface RadarFinding {
  id: string
  rule_id: string
  rule_name: string
  severity: string
  file_path: string
  line_number: number
  commit_sha: string
  author: string
  match_preview_redacted: string
  status: string
  resolved_by: string
  created_at: string
}

export interface ServiceToken {
  id: string
  name: string
  token_prefix: string
  scopes: string[]
  environment_slugs: string[]
  expires_at?: string
  revoked_at?: string
  last_used_at?: string
  created_at: string
}

export interface MCPToken {
  id: string
  user_id: string
  name: string
  token_prefix: string
  scopes: string[]
  project_ids: string[]
  allowed_hosts: string[]
  ttl_days?: number
  sliding_window?: boolean
  expires_at?: string
  max_expires_at?: string
  revoked_at?: string
  last_used_at?: string
  created_at: string
}

export interface AuditLog {
  id: string
  actor_type: string
  actor_label: string
  action: string
  resource_type: string
  resource_id: string
  metadata: Record<string, unknown>
  created_at: string
}

export interface AuditLogPage {
  items: AuditLog[]
  total: number
  page: number
  limit: number
  total_pages: number
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers || {}),
    },
    ...init,
  })
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const msg = typeof data === 'object' && data && 'error' in data ? String((data as { error: unknown }).error) : `HTTP ${res.status}`
    throw new Error(msg)
  }
  return data as T
}

export const api = {
  authStatus: () =>
    req<{
      needs_setup: boolean
      authenticated: boolean
      oidc_enabled: boolean
      sso_providers?: PublicSSOProvider[]
      smtp_enabled?: boolean
      local_registration_disabled?: boolean
      sso_enforced?: boolean
      sso_enforced_allow_owner?: boolean
    }>('/api/v1/auth/status'),
  setup: (body: { email: string; name: string; password: string }) =>
    req<{ user: { email: string; name: string } }>('/api/v1/auth/setup', { method: 'POST', body: JSON.stringify(body) }),
  login: (body: { email: string; password: string }) =>
    req<{ user?: { email: string; name: string }; mfa_required?: boolean; challenge_token?: string }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  loginTOTP: (body: { challenge_token: string; code: string }) =>
    req<{ user: { email: string; name: string }; used_recovery?: boolean }>('/api/v1/auth/login/totp', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getPublicInvite: (token: string) => req<PublicInviteInfo>(`/api/v1/auth/invite/${encodeURIComponent(token)}`),
  acceptInvite: (token: string, body: { name: string; password: string }) =>
    req<{ user: { email: string; name: string } }>(`/api/v1/auth/invite/${encodeURIComponent(token)}/accept`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  forgotPassword: (email: string) =>
    req<{ ok: boolean; message: string }>('/api/v1/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  getPasswordReset: (token: string) =>
    req<{ email: string; expires_at: string }>(`/api/v1/auth/reset-password/${encodeURIComponent(token)}`),
  completePasswordReset: (token: string, password: string) =>
    req<{ ok: boolean; message: string }>(`/api/v1/auth/reset-password/${encodeURIComponent(token)}`, {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  logout: () => req('/api/v1/auth/logout', { method: 'POST' }),
  me: () => req<{ UserID: string; Email: string; Name: string; Role: string }>('/api/v1/auth/me'),
  getProfile: () => req<UserProfile>('/api/v1/auth/profile'),
  updateProfile: (body: { name: string }) =>
    req<UserAccount>('/api/v1/auth/profile', { method: 'PATCH', body: JSON.stringify(body) }),
  unlinkSSOIdentity: (provider: string) =>
    req<{ unlinked: boolean }>(`/api/v1/auth/identities/${encodeURIComponent(provider)}`, { method: 'DELETE' }),
  changePassword: (body: { current_password: string; new_password: string }) =>
    req<{ ok: boolean }>('/api/v1/auth/change-password', { method: 'POST', body: JSON.stringify(body) }),
  beginTOTPSetup: () => req<TOTPSetupResponse>('/api/v1/auth/totp/setup', { method: 'POST' }),
  enableTOTP: (code: string) =>
    req<{ enabled: boolean; recovery_codes: string[] }>('/api/v1/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  disableTOTP: (body: { password: string; code: string }) =>
    req<{ disabled: boolean }>('/api/v1/auth/totp/disable', { method: 'POST', body: JSON.stringify(body) }),
  regenerateRecoveryCodes: (code: string) =>
    req<{ recovery_codes: string[] }>('/api/v1/auth/totp/recovery-codes', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  listSessions: () => req<UserSession[]>('/api/v1/auth/sessions'),
  revokeSession: (sessionId: string) =>
    req<{ revoked: boolean; was_current: boolean }>(`/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    }),
  revokeOtherSessions: () => req<{ revoked_count: number }>('/api/v1/auth/sessions', { method: 'DELETE' }),
  listMCPTokens: () => req<MCPToken[]>('/api/v1/auth/mcp-tokens'),
  createMCPToken: (body: {
    name: string
    scopes: string[]
    project_ids?: string[]
    allowed_hosts?: string[]
    ttl_days: number
    sliding_window?: boolean
    max_ttl_days?: number
  }) =>
    req<{ token_meta: MCPToken; plaintext_token: string }>('/api/v1/auth/mcp-tokens', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  revokeMCPToken: (tokenId: string) =>
    req<{ revoked: boolean }>(`/api/v1/auth/mcp-tokens/${encodeURIComponent(tokenId)}`, { method: 'DELETE' }),
  listSSOProviders: () => req<SSOProviderConfig[]>('/api/v1/sso/providers'),
  upsertSSOProvider: (
    provider: string,
    body: { enabled: boolean; display_name?: string; issuer_url?: string; client_id: string; client_secret?: string },
  ) => req<SSOProviderConfig>(`/api/v1/sso/providers/${encodeURIComponent(provider)}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteSSOProvider: (provider: string) =>
    req<{ deleted: boolean }>(`/api/v1/sso/providers/${encodeURIComponent(provider)}`, { method: 'DELETE' }),
  getSMTPSettings: () => req<SMTPSettings>('/api/v1/settings/smtp'),
  updateSMTPSettings: (body: {
    enabled: boolean
    host: string
    port: number
    username: string
    password?: string
    clear_password?: boolean
    from_email: string
    from_name: string
    tls_mode: string
    skip_tls_verify: boolean
    alert_radar_findings: boolean
    alert_sync_failures: boolean
    alert_extra_recipients: string
  }) => req<SMTPSettings>('/api/v1/settings/smtp', { method: 'PUT', body: JSON.stringify(body) }),
  deleteSMTPSettings: () => req<{ deleted: boolean }>('/api/v1/settings/smtp', { method: 'DELETE' }),
  testSMTPSettings: (to?: string) =>
    req<{ sent: boolean; to: string }>('/api/v1/settings/smtp/test', {
      method: 'POST',
      body: JSON.stringify({ to }),
    }),
  getGlobalSettings: () => req<GlobalSettings>('/api/v1/settings/global'),
  updateGlobalSettings: (body: { default_environments: DefaultEnvironmentSpec[] }) =>
    req<GlobalSettings>('/api/v1/settings/global', { method: 'PUT', body: JSON.stringify(body) }),
  getSSOPolicy: () => req<SSOPolicy>('/api/v1/settings/sso-policy'),
  updateSSOPolicy: (body: {
    disable_local_registration: boolean
    enforce_sso: boolean
    enforce_sso_allow_owner: boolean
    sso_auto_provision: boolean
    sso_allowed_domains: string[]
    sso_role_mappings: SSORoleMapping[]
  }) => req<SSOPolicy>('/api/v1/settings/sso-policy', { method: 'PUT', body: JSON.stringify(body) }),
  overview: () => req<OverviewStats>('/api/v1/overview'),

  listUsers: () => req<UserAccount[]>('/api/v1/users'),
  createUser: (body: { email: string; name: string; password: string; role: string; send_welcome_email?: boolean }) =>
    req<UserAccount & { email_sent?: boolean; email_error?: string }>('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateUserRole: (userId: string, role: string) =>
    req<{ role: string }>(`/api/v1/users/${userId}`, { method: 'PATCH', body: JSON.stringify({ role }) }),
  deleteUser: (userId: string) => req(`/api/v1/users/${userId}`, { method: 'DELETE' }),
  listInvites: () => req<UserInvite[]>('/api/v1/invites'),
  createInvite: (body: { email: string; name?: string; role: string; ttl_hours?: number; send_email?: boolean }) =>
    req<{ invite: UserInvite; invite_token: string; invite_url: string; email_sent?: boolean; email_error?: string }>(
      '/api/v1/invites',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),
  revokeInvite: (inviteId: string) => req(`/api/v1/invites/${encodeURIComponent(inviteId)}`, { method: 'DELETE' }),

  listProjectMembers: (projectId: string) => req<ProjectMember[]>(`/api/v1/projects/${projectId}/members`),
  upsertProjectMember: (projectId: string, body: { email?: string; user_id?: string; role: string }) =>
    req<ProjectMember>(`/api/v1/projects/${projectId}/members`, { method: 'POST', body: JSON.stringify(body) }),
  removeProjectMember: (projectId: string, userId: string) =>
    req(`/api/v1/projects/${projectId}/members/${userId}`, { method: 'DELETE' }),

  listProjects: () => req<Project[]>('/api/v1/projects'),
  createProject: (body: { name: string; slug?: string; description?: string }) =>
    req<Project>('/api/v1/projects', { method: 'POST', body: JSON.stringify(body) }),
  updateProject: (id: string, body: { name: string; description?: string }) =>
    req<Project>(`/api/v1/projects/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteProject: (id: string) => req(`/api/v1/projects/${id}`, { method: 'DELETE' }),
  setProjectFavorite: (id: string, favorite: boolean) =>
    req<{ project_id: string; is_favorite: boolean }>(`/api/v1/projects/${id}/favorite`, {
      method: favorite ? 'PUT' : 'DELETE',
    }),
  createEnvironment: (projectId: string, body: { name: string; slug?: string; coolify_targets?: CoolifyEnvTarget[] }) =>
    req<Environment>(`/api/v1/projects/${projectId}/environments`, { method: 'POST', body: JSON.stringify(body) }),
  updateEnvironment: (projectId: string, envId: string, body: { name?: string; coolify_targets?: CoolifyEnvTarget[] }) =>
    req<Environment>(`/api/v1/projects/${projectId}/environments/${envId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteEnvironment: (projectId: string, envId: string) =>
    req(`/api/v1/projects/${projectId}/environments/${envId}`, { method: 'DELETE' }),

  listSecrets: (projectId: string, env: string, folder = '*') =>
    req<SecretItem[]>(
      `/api/v1/projects/${projectId}/secrets?env=${encodeURIComponent(env)}&folder=${encodeURIComponent(folder)}&include_values=false`,
    ),
  getSecret: (projectId: string, secretId: string, reason: 'reveal' | 'copy' | 'edit' = 'reveal') =>
    req<SecretItem>(`/api/v1/projects/${projectId}/secrets/${secretId}?reason=${encodeURIComponent(reason)}`),
  upsertSecret: (
    projectId: string,
    body: { env: string; folder_path: string; key: string; value: string; description?: string; usage_scope?: SecretUsageScope; comment?: string },
  ) =>
    req<SecretItem>(`/api/v1/projects/${projectId}/secrets`, { method: 'POST', body: JSON.stringify(body) }),
  deleteSecret: (projectId: string, secretId: string) =>
    req(`/api/v1/projects/${projectId}/secrets/${secretId}`, { method: 'DELETE' }),
  listSecretVersions: (projectId: string, secretId: string) =>
    req<SecretVersion[]>(`/api/v1/projects/${projectId}/secrets/${secretId}/versions`),
  rollbackSecret: (projectId: string, secretId: string, version: number) =>
    req<SecretItem>(`/api/v1/projects/${projectId}/secrets/${secretId}/rollback`, { method: 'POST', body: JSON.stringify({ version }) }),
  importSecrets: (
    projectId: string,
    body: { env: string; folder_path: string; format: string; content: string; usage_scope?: SecretUsageScope },
  ) =>
    req<{ imported: number }>(`/api/v1/projects/${projectId}/secrets/import`, { method: 'POST', body: JSON.stringify(body) }),
  copySecrets: (projectId: string, body: { source_env: string; target_env: string; folder_path?: string; keys?: string[]; overwrite?: boolean }) =>
    req<{ copied: number; skipped: number }>(`/api/v1/projects/${projectId}/secrets/copy`, { method: 'POST', body: JSON.stringify(body) }),

  listSyncProviders: () => req<SyncProviderMeta[]>('/api/v1/sync/providers'),
  listOrgSyncConnections: () => req<SyncConnection[]>('/api/v1/sync/connections'),
  createOrgSyncConnection: (body: { name: string; provider: string; config: Record<string, unknown> }) =>
    req<SyncConnection>('/api/v1/sync/connections', { method: 'POST', body: JSON.stringify(body) }),
  updateOrgSyncConnection: (connId: string, body: { name?: string; config?: Record<string, unknown> }) =>
    req<SyncConnection>(`/api/v1/sync/connections/${connId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteOrgSyncConnection: (connId: string) =>
    req(`/api/v1/sync/connections/${connId}`, { method: 'DELETE' }),
  listSyncConnections: (projectId: string) => req<SyncConnection[]>(`/api/v1/projects/${projectId}/sync/connections`),
  createSyncConnection: (projectId: string, body: { name: string; provider: string; scope?: 'project' | 'organization'; config: Record<string, unknown> }) =>
    req<SyncConnection>(`/api/v1/projects/${projectId}/sync/connections`, { method: 'POST', body: JSON.stringify(body) }),
  updateSyncConnection: (projectId: string, connId: string, body: { name?: string; config?: Record<string, unknown> }) =>
    req<SyncConnection>(`/api/v1/projects/${projectId}/sync/connections/${connId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteSyncConnection: (projectId: string, connId: string) =>
    req(`/api/v1/projects/${projectId}/sync/connections/${connId}`, { method: 'DELETE' }),
  listSyncs: (projectId: string) => req<SecretSync[]>(`/api/v1/projects/${projectId}/syncs`),
  createSync: (projectId: string, body: Record<string, unknown>) =>
    req<SecretSync>(`/api/v1/projects/${projectId}/syncs`, { method: 'POST', body: JSON.stringify(body) }),
  updateSync: (projectId: string, syncId: string, body: Record<string, unknown>) =>
    req<SecretSync>(`/api/v1/projects/${projectId}/syncs/${syncId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteSync: (projectId: string, syncId: string) =>
    req(`/api/v1/projects/${projectId}/syncs/${syncId}`, { method: 'DELETE' }),
  diffSync: (projectId: string, syncId: string) =>
    req<{ diff: { added: string[]; updated: string[]; deleted: string[]; unchanged: string[] }; remote_known: boolean }>(`/api/v1/projects/${projectId}/syncs/${syncId}/diff`),
  runSync: (projectId: string, syncId: string) =>
    req<SyncRun>(`/api/v1/projects/${projectId}/syncs/${syncId}/run`, { method: 'POST' }),
  listSyncRuns: (projectId: string, syncId: string) =>
    req<SyncRun[]>(`/api/v1/projects/${projectId}/syncs/${syncId}/runs`),

  listAgentBundles: (projectId: string) => req<AgentBundle[]>(`/api/v1/projects/${projectId}/agent/bundles`),
  createAgentBundle: (projectId: string, body: Record<string, unknown>) =>
    req<AgentBundle>(`/api/v1/projects/${projectId}/agent/bundles`, { method: 'POST', body: JSON.stringify(body) }),
  updateAgentBundle: (projectId: string, bundleId: string, body: Record<string, unknown>) =>
    req<AgentBundle>(`/api/v1/projects/${projectId}/agent/bundles/${bundleId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteAgentBundle: (projectId: string, bundleId: string) =>
    req(`/api/v1/projects/${projectId}/agent/bundles/${bundleId}`, { method: 'DELETE' }),
  listAgentSessions: (projectId: string) => req<AgentSession[]>(`/api/v1/projects/${projectId}/agent/sessions`),
  createAgentSession: (
    projectId: string,
    body: { bundle_id: string; label: string; ttl_minutes: number; sliding_window?: boolean; max_ttl_minutes?: number },
  ) =>
    req<{ session: AgentSession; session_token: string; proxy_url: string }>(`/api/v1/projects/${projectId}/agent/sessions`, { method: 'POST', body: JSON.stringify(body) }),
  revokeAgentSession: (projectId: string, sessionId: string) =>
    req(`/api/v1/projects/${projectId}/agent/sessions/${sessionId}`, { method: 'DELETE' }),
  listAgentEvents: (projectId: string) => req<AgentAuditEvent[]>(`/api/v1/projects/${projectId}/agent/events`),
  testAgentProxy: (projectId: string, body: { session_token: string; method: string; target_url: string; body?: string }) =>
    req<{ ok: boolean; status_code?: number; redacted_count?: string; body?: string; error?: string; latency_ms: number }>(
      `/api/v1/projects/${projectId}/agent/test`,
      { method: 'POST', body: JSON.stringify(body) },
    ),

  listRadarSources: (projectId: string) => req<RadarSource[]>(`/api/v1/projects/${projectId}/radar/sources`),
  createRadarSource: (projectId: string, body: { name: string; provider: string; repo_url: string; branch: string; access_token?: string }) =>
    req<{ source: RadarSource; webhook_secret: string; webhook_path: string }>(`/api/v1/projects/${projectId}/radar/sources`, { method: 'POST', body: JSON.stringify(body) }),
  updateRadarSource: (projectId: string, sourceId: string, body: { name?: string; repo_url?: string; branch?: string; enabled?: boolean; access_token?: string; clear_access_token?: boolean }) =>
    req<RadarSource>(`/api/v1/projects/${projectId}/radar/sources/${sourceId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteRadarSource: (projectId: string, sourceId: string) =>
    req(`/api/v1/projects/${projectId}/radar/sources/${sourceId}`, { method: 'DELETE' }),
  scanRadarSource: (projectId: string, sourceId: string) =>
    req<{ findings_count: number }>(`/api/v1/projects/${projectId}/radar/sources/${sourceId}/scan`, { method: 'POST' }),
  listRadarRules: (projectId: string) => req<RadarRule[]>(`/api/v1/projects/${projectId}/radar/rules`),
  createRadarRule: (projectId: string, body: { rule_id: string; name: string; pattern: string; severity: string; entropy_threshold: number }) =>
    req<RadarRule>(`/api/v1/projects/${projectId}/radar/rules`, { method: 'POST', body: JSON.stringify(body) }),
  deleteRadarRule: (projectId: string, ruleId: string) =>
    req(`/api/v1/projects/${projectId}/radar/rules/${ruleId}`, { method: 'DELETE' }),
  inlineRadarScan: (projectId: string, body: { content: string; file_path: string; persist: boolean }) =>
    req<{ findings_count: number; matches: RadarFinding[] }>(`/api/v1/projects/${projectId}/radar/scan`, { method: 'POST', body: JSON.stringify(body) }),
  listRadarFindings: (projectId: string, status = 'all') =>
    req<RadarFinding[]>(`/api/v1/projects/${projectId}/radar/findings?status=${encodeURIComponent(status)}`),
  updateRadarFinding: (projectId: string, findingId: string, status: string) =>
    req(`/api/v1/projects/${projectId}/radar/findings/${findingId}`, { method: 'PATCH', body: JSON.stringify({ status }) }),

  listServiceTokens: (projectId: string) => req<ServiceToken[]>(`/api/v1/projects/${projectId}/tokens`),
  createServiceToken: (projectId: string, body: { name: string; scopes: string[]; environment_slugs: string[]; ttl_days: number }) =>
    req<{ token_meta: ServiceToken; plaintext_token: string }>(`/api/v1/projects/${projectId}/tokens`, { method: 'POST', body: JSON.stringify(body) }),
  revokeServiceToken: (projectId: string, tokenId: string) =>
    req(`/api/v1/projects/${projectId}/tokens/${tokenId}`, { method: 'DELETE' }),

  listAuditLogs: (opts?: {
    projectId?: string
    q?: string
    action?: string
    actorType?: string
    env?: string
    page?: number
    limit?: number
  }) => {
    const params = new URLSearchParams()
    params.set('paginated', 'true')
    if (opts?.projectId) params.set('project_id', opts.projectId)
    if (opts?.q) params.set('q', opts.q)
    if (opts?.action) params.set('action', opts.action)
    if (opts?.actorType) params.set('actor_type', opts.actorType)
    if (opts?.env) params.set('env', opts.env)
    if (opts?.page) params.set('page', String(opts.page))
    if (opts?.limit) params.set('limit', String(opts.limit))
    return req<AuditLogPage>(`/api/v1/audit?${params.toString()}`)
  },
}
