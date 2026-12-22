/**
 * Yanluo v1.2 verification contracts for Baoan (Go HTTP API + Embedded React SPA).
 *
 * Covers:
 * - Public health, auth status, Agent Vault Root CA, logout, SSO/webhook/reset guards (@http)
 * - Unauthenticated 401 security guards across ALL 59 protected API routes (@http)
 * - Real browser E2E user journeys with automatic @cleanup (@story)
 *
 * Additional co-located contracts:
 * - Formal Go state invariants (@state / @always) in internal/sandbox/sandbox.go,
 *   internal/auth/password_reset.go, and internal/mailer/service.go
 * - Pure deterministic TypeScript logic rules (@case) in web/src/router.ts and web/src/utils/format.ts
 */

// ---------------------------------------------------------------------------
// 1. Public Health, Auth Bootstrap, SSO, Webhook & Reset Endpoints (@http)
// ---------------------------------------------------------------------------

/**
 * @http GET /api/v1/health within 2s
 *   healthy: status 200, fields { status, service, encryption, agent_proxy_port }, contains "ok"
 */
export const baoanHealthContract = "/api/v1/health";

/**
 * @http GET /api/v1/auth/status within 2s
 *   status: status 200, fields { needs_setup, authenticated, oidc_enabled, smtp_enabled }
 */
export const baoanAuthStatusContract = "/api/v1/auth/status";

/**
 * @http GET /api/v1/agent/ca.crt within 2s
 *   certificate: status 200, contains "BEGIN CERTIFICATE"
 */
export const baoanAgentCaContract = "/api/v1/agent/ca.crt";

/**
 * @http POST /api/v1/auth/logout within 2s
 *   logout_ok: status 200, fields { ok }
 */
export const baoanLogoutContract = "/api/v1/auth/logout";

/**
 * @http POST /api/v1/auth/login within 2s
 *   invalid_credentials: status 401, body { "email": "nobody@example.com", "password": "wrong-password-123" }, fields { error }
 */
export const baoanLoginGuardContract = "/api/v1/auth/login";

/**
 * @http POST /api/v1/auth/login/totp within 2s
 *   invalid_challenge: status 401, body { "challenge_token": "invalid", "code": "000000" }, fields { error }
 */
export const baoanLoginTotpGuardContract = "/api/v1/auth/login/totp";

/**
 * @http POST /api/v1/auth/forgot-password within 2s
 *   invalid_email: status 400, body { "email": "not-an-email" }, fields { error }
 */
export const baoanForgotPasswordGuardContract = "/api/v1/auth/forgot-password";

/**
 * @http GET /api/v1/auth/reset-password/[token] within 2s
 *   unknown_token: status 404, fields { error }
 */
export const baoanResetPasswordGuardContract = "/api/v1/auth/reset-password/[token]";

/**
 * @http GET /api/v1/auth/oidc/callback within 2s
 *   missing_state: status 400, fields { error }
 */
export const baoanOidcCallbackGuardContract = "/api/v1/auth/oidc/callback";

/**
 * @http GET /api/v1/auth/invite/[token] within 2s
 *   unknown_token_not_found: status 404, fields { error }
 */
export const baoanInviteGetGuardContract = "/api/v1/auth/invite/[token]";

/**
 * @http POST /api/v1/auth/invite/[token]/accept within 2s
 *   short_password_rejected: status 400, body { "name": "Test User", "password": "short" }, fields { error }
 */
export const baoanInviteAcceptGuardContract = "/api/v1/auth/invite/[token]/accept";

/**
 * @http GET /api/v1/auth/sso/[provider]/login within 2s
 *   unknown_provider: status 404, fields { error }
 */
export const baoanSsoLoginGuardContract = "/api/v1/auth/sso/[provider]/login";

/**
 * @http GET /api/v1/auth/sso/[provider]/callback within 2s
 *   unknown_provider: status 404, fields { error }
 */
export const baoanSsoCallbackGuardContract = "/api/v1/auth/sso/[provider]/callback";

/**
 * @http POST /api/v1/radar/webhooks/github/[sourceId] within 2s
 *   unknown_source: status 404, body { "commits": [] }, fields { error }
 */
export const baoanGithubWebhookGuardContract = "/api/v1/radar/webhooks/github/[sourceId]";

/**
 * @http POST /api/v1/radar/webhooks/gitlab/[sourceId] within 2s
 *   unknown_source: status 404, body {}, fields { error }
 */
export const baoanGitlabWebhookGuardContract = "/api/v1/radar/webhooks/gitlab/[sourceId]";

// ---------------------------------------------------------------------------
// 2. Protected Account, Profile, 2FA, Session, SSO, SMTP & Team APIs (@http)
// ---------------------------------------------------------------------------

/**
 * @http GET /api/v1/auth/me within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanMeGuardContract = "/api/v1/auth/me";

/**
 * @http GET /api/v1/auth/profile within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProfileGuardContract = "/api/v1/auth/profile";

/**
 * @http POST /api/v1/auth/change-password within 2s
 *   unauthenticated_blocked: status 401, body { "current_password": "old", "new_password": "new-password-123" }, fields { error }
 */
export const baoanChangePasswordGuardContract = "/api/v1/auth/change-password";

/**
 * @http POST /api/v1/auth/totp/setup within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanTotpSetupGuardContract = "/api/v1/auth/totp/setup";

/**
 * @http POST /api/v1/auth/totp/enable within 2s
 *   unauthenticated_blocked: status 401, body { "code": "000000" }, fields { error }
 */
export const baoanTotpEnableGuardContract = "/api/v1/auth/totp/enable";

/**
 * @http POST /api/v1/auth/totp/disable within 2s
 *   unauthenticated_blocked: status 401, body { "password": "x", "code": "000000" }, fields { error }
 */
export const baoanTotpDisableGuardContract = "/api/v1/auth/totp/disable";

/**
 * @http POST /api/v1/auth/totp/recovery-codes within 2s
 *   unauthenticated_blocked: status 401, body { "code": "000000" }, fields { error }
 */
export const baoanTotpRecoveryGuardContract = "/api/v1/auth/totp/recovery-codes";

/**
 * @http GET /api/v1/auth/sessions within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSessionsGuardContract = "/api/v1/auth/sessions";

/**
 * @http DELETE /api/v1/auth/sessions/[sessionId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSessionRevokeGuardContract = "/api/v1/auth/sessions/[sessionId]";

/**
 * @http GET /api/v1/auth/mcp-tokens within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanMcpTokensGuardContract = "/api/v1/auth/mcp-tokens";

/**
 * @http DELETE /api/v1/auth/mcp-tokens/[tokenId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanMcpTokenRevokeGuardContract = "/api/v1/auth/mcp-tokens/[tokenId]";

/**
 * @http POST /mcp within 2s
 *   unauthenticated_blocked: status 401, body { "jsonrpc": "2.0", "id": 1, "method": "initialize" }, fields { error }
 */
export const baoanMcpEndpointGuardContract = "/mcp";

/**
 * @http GET /api/v1/auth/sso/[provider]/link within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSsoLinkGuardContract = "/api/v1/auth/sso/[provider]/link";

/**
 * @http DELETE /api/v1/auth/identities/[provider] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanUnlinkIdentityGuardContract = "/api/v1/auth/identities/[provider]";

/**
 * @http GET /api/v1/sso/providers within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSsoProvidersGuardContract = "/api/v1/sso/providers";

/**
 * @http PUT /api/v1/sso/providers/[provider] within 2s
 *   unauthenticated_blocked: status 401, body { "enabled": false }, fields { error }
 */
export const baoanSsoProviderMutateGuardContract = "/api/v1/sso/providers/[provider]";

/**
 * @http GET /api/v1/settings/smtp within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSmtpSettingsGuardContract = "/api/v1/settings/smtp";

/**
 * @http POST /api/v1/settings/smtp/test within 2s
 *   unauthenticated_blocked: status 401, body { "to": "admin@example.com" }, fields { error }
 */
export const baoanSmtpTestGuardContract = "/api/v1/settings/smtp/test";

/**
 * @http GET /api/v1/settings/global within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanGlobalSettingsGuardContract = "/api/v1/settings/global";

/**
 * @http GET /api/v1/settings/sso-policy within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSSOPolicyGuardContract = "/api/v1/settings/sso-policy";

/**
 * @http PUT /api/v1/settings/sso-policy within 2s
 *   unauthenticated_blocked: status 401, body { "enforce_sso": false }, fields { error }
 */
export const baoanSSOPolicyUpdateGuardContract = "/api/v1/settings/sso-policy";

/**
 * @http GET /api/v1/overview within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanOverviewGuardContract = "/api/v1/overview";

/**
 * @http GET /api/v1/audit within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAuditGuardContract = "/api/v1/audit";

/**
 * @http GET /api/v1/users within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanUsersGuardContract = "/api/v1/users";

/**
 * @http DELETE /api/v1/users/[userId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanUserItemGuardContract = "/api/v1/users/[userId]";

/**
 * @http GET /api/v1/invites within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanInvitesGuardContract = "/api/v1/invites";

/**
 * @http DELETE /api/v1/invites/[inviteId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanInviteItemGuardContract = "/api/v1/invites/[inviteId]";

// ---------------------------------------------------------------------------
// 3. Protected Vault, Sync, Agent Vault & Radar Project APIs (@http)
// ---------------------------------------------------------------------------

/**
 * @http GET /api/v1/projects within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectsGuardContract = "/api/v1/projects";

/**
 * @http GET /api/v1/projects/[projectId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectItemGuardContract = "/api/v1/projects/[projectId]";

/**
 * @http PUT /api/v1/projects/[projectId]/favorite within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectFavoriteGuardContract = "/api/v1/projects/[projectId]/favorite";

/**
 * @http POST /api/v1/projects/[projectId]/environments within 2s
 *   unauthenticated_blocked: status 401, body { "name": "qa" }, fields { error }
 */
export const baoanProjectEnvsGuardContract = "/api/v1/projects/[projectId]/environments";

/**
 * @http PATCH /api/v1/projects/[projectId]/environments/[envId] within 2s
 *   unauthenticated_blocked: status 401, body { "name": "qa" }, fields { error }
 */
export const baoanProjectEnvItemGuardContract = "/api/v1/projects/[projectId]/environments/[envId]";

/**
 * @http GET /api/v1/projects/[projectId]/members within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectMembersGuardContract = "/api/v1/projects/[projectId]/members";

/**
 * @http DELETE /api/v1/projects/[projectId]/members/[userId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectMemberItemGuardContract = "/api/v1/projects/[projectId]/members/[userId]";

/**
 * @http GET /api/v1/projects/[projectId]/secrets within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSecretsGuardContract = "/api/v1/projects/[projectId]/secrets";

/**
 * @http DELETE /api/v1/projects/[projectId]/secrets/[secretId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSecretItemGuardContract = "/api/v1/projects/[projectId]/secrets/[secretId]";

/**
 * @http GET /api/v1/projects/[projectId]/secrets/[secretId]/versions within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSecretVersionsGuardContract = "/api/v1/projects/[projectId]/secrets/[secretId]/versions";

/**
 * @http POST /api/v1/projects/[projectId]/secrets/[secretId]/rollback within 2s
 *   unauthenticated_blocked: status 401, body { "version": 1 }, fields { error }
 */
export const baoanSecretRollbackGuardContract = "/api/v1/projects/[projectId]/secrets/[secretId]/rollback";

/**
 * @http POST /api/v1/projects/[projectId]/secrets/import within 2s
 *   unauthenticated_blocked: status 401, body { "env": "development", "content": "A=1" }, fields { error }
 */
export const baoanSecretsImportGuardContract = "/api/v1/projects/[projectId]/secrets/import";

/**
 * @http GET /api/v1/projects/[projectId]/secrets/export within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSecretsExportGuardContract = "/api/v1/projects/[projectId]/secrets/export";

/**
 * @http POST /api/v1/projects/[projectId]/secrets/copy within 2s
 *   unauthenticated_blocked: status 401, body { "source_env": "development", "target_env": "staging" }, fields { error }
 */
export const baoanSecretsCopyGuardContract = "/api/v1/projects/[projectId]/secrets/copy";

/**
 * @http GET /api/v1/projects/[projectId]/tokens within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanTokensGuardContract = "/api/v1/projects/[projectId]/tokens";

/**
 * @http DELETE /api/v1/projects/[projectId]/tokens/[tokenId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanTokenItemGuardContract = "/api/v1/projects/[projectId]/tokens/[tokenId]";

/**
 * @http GET /api/v1/sync/providers within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncProvidersGuardContract = "/api/v1/sync/providers";

/**
 * @http GET /api/v1/sync/connections within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanOrgSyncConnectionsGuardContract = "/api/v1/sync/connections";

/**
 * @http DELETE /api/v1/sync/connections/[connId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanOrgSyncConnectionItemGuardContract = "/api/v1/sync/connections/[connId]";

/**
 * @http GET /api/v1/projects/[projectId]/sync/connections within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncConnectionsGuardContract = "/api/v1/projects/[projectId]/sync/connections";

/**
 * @http DELETE /api/v1/projects/[projectId]/sync/connections/[connId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncConnItemGuardContract = "/api/v1/projects/[projectId]/sync/connections/[connId]";

/**
 * @http GET /api/v1/projects/[projectId]/syncs within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncsGuardContract = "/api/v1/projects/[projectId]/syncs";

/**
 * @http DELETE /api/v1/projects/[projectId]/syncs/[syncId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncItemGuardContract = "/api/v1/projects/[projectId]/syncs/[syncId]";

/**
 * @http GET /api/v1/projects/[projectId]/syncs/[syncId]/diff within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncDiffGuardContract = "/api/v1/projects/[projectId]/syncs/[syncId]/diff";

/**
 * @http POST /api/v1/projects/[projectId]/syncs/[syncId]/run within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncRunGuardContract = "/api/v1/projects/[projectId]/syncs/[syncId]/run";

/**
 * @http GET /api/v1/projects/[projectId]/syncs/[syncId]/runs within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanSyncRunsGuardContract = "/api/v1/projects/[projectId]/syncs/[syncId]/runs";

/**
 * @http GET /api/v1/projects/[projectId]/agent/bundles within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAgentBundlesGuardContract = "/api/v1/projects/[projectId]/agent/bundles";

/**
 * @http DELETE /api/v1/projects/[projectId]/agent/bundles/[bundleId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAgentBundleItemGuardContract = "/api/v1/projects/[projectId]/agent/bundles/[bundleId]";

/**
 * @http GET /api/v1/projects/[projectId]/agent/sessions within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAgentSessionsGuardContract = "/api/v1/projects/[projectId]/agent/sessions";

/**
 * @http DELETE /api/v1/projects/[projectId]/agent/sessions/[sessionId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAgentSessionItemGuardContract = "/api/v1/projects/[projectId]/agent/sessions/[sessionId]";

/**
 * @http GET /api/v1/projects/[projectId]/agent/events within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanAgentEventsGuardContract = "/api/v1/projects/[projectId]/agent/events";

/**
 * @http POST /api/v1/projects/[projectId]/agent/test within 2s
 *   unauthenticated_blocked: status 401, body { "session_token": "x", "target_url": "https://example.com" }, fields { error }
 */
export const baoanAgentTestGuardContract = "/api/v1/projects/[projectId]/agent/test";

/**
 * @http GET /api/v1/projects/[projectId]/radar/sources within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarSourcesGuardContract = "/api/v1/projects/[projectId]/radar/sources";

/**
 * @http DELETE /api/v1/projects/[projectId]/radar/sources/[sourceId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarSourceItemGuardContract = "/api/v1/projects/[projectId]/radar/sources/[sourceId]";

/**
 * @http POST /api/v1/projects/[projectId]/radar/sources/[sourceId]/scan within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarSourceScanGuardContract = "/api/v1/projects/[projectId]/radar/sources/[sourceId]/scan";

/**
 * @http GET /api/v1/projects/[projectId]/radar/rules within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarRulesGuardContract = "/api/v1/projects/[projectId]/radar/rules";

/**
 * @http DELETE /api/v1/projects/[projectId]/radar/rules/[ruleId] within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarRuleItemGuardContract = "/api/v1/projects/[projectId]/radar/rules/[ruleId]";

/**
 * @http POST /api/v1/projects/[projectId]/radar/scan within 2s
 *   unauthenticated_blocked: status 401, body { "content": "x" }, fields { error }
 */
export const baoanRadarScanGuardContract = "/api/v1/projects/[projectId]/radar/scan";

/**
 * @http POST /api/v1/projects/[projectId]/radar/findings/report within 2s
 *   unauthenticated_blocked: status 401, body { "matches": [] }, fields { error }
 */
export const baoanRadarReportGuardContract = "/api/v1/projects/[projectId]/radar/findings/report";

/**
 * @http GET /api/v1/projects/[projectId]/radar/findings within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanRadarFindingsGuardContract = "/api/v1/projects/[projectId]/radar/findings";

/**
 * @http PATCH /api/v1/projects/[projectId]/radar/findings/[findingId] within 2s
 *   unauthenticated_blocked: status 401, body { "status": "resolved" }, fields { error }
 */
export const baoanRadarFindingItemGuardContract = "/api/v1/projects/[projectId]/radar/findings/[findingId]";

// ---------------------------------------------------------------------------
// 4. Real Browser E2E User Journeys (@story + @cleanup)
// ---------------------------------------------------------------------------

/**
 * @story Guest sees Baoan authentication screen without exposing workspace data
 * @feature Authentication
 * @as guest
 * @target /
 * @step goto "/"
 * @step expect visible "auth-heading"
 * @step expect text "Baoan"
 * @step expect !visible "nav-vault"
 */
export const baoanBootStory = "baoan-boot";

/**
 * @story Guest opens forgot-password flow and navigates back to sign in
 * @feature Authentication
 * @as guest
 * @target /
 * @step goto "/"
 * @step expect visible "forgot-password-btn"
 * @step click "forgot-password-btn"
 * @step expect text "Reset your password"
 * @step click "back-to-signin-btn"
 * @step expect text "Sign in"
 */
export const baoanForgotPasswordStory = "baoan-forgot-password";

/**
 * @story Guest opens forgot-password permalink directly and navigates back to sign in
 * @feature Authentication
 * @as guest
 * @target /
 * @step goto "/forgot-password"
 * @step expect visible "auth-heading"
 * @step expect text "Reset your password"
 * @step expect visible "back-to-signin-btn"
 * @step click "back-to-signin-btn"
 * @step expect text "Sign in"
 */
export const baoanForgotPasswordDeepLinkStory = "baoan-forgot-password-permalink";

/**
 * @story Admin creates a secret using the built-in generator, reveals it, verifies audit trail, and opens cross-env comparison
 * @feature Vault
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Vault {{run_id}}"
 * @step fill "project-desc-input" = "Automated Vault E2E flow"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step expect visible "vault-heading"
 * @step click "vault-add-secret-btn"
 * @step fill "secret-key-input" = "API_KEY_{{run_id}}"
 * @step click "secret-gen-hex-btn"
 * @step select "secret-usage-scope-select" = "build"
 * @step click "drawer-backdrop"
 * @step expect visible "unsaved-confirm-dialog"
 * @step expect text "Discard unsaved changes?"
 * @step click "unsaved-keep-editing-btn"
 * @step expect !visible "unsaved-confirm-dialog"
 * @step expect visible "secret-save-btn"
 * @step click "secret-save-btn"
 * @step expect api POST /api/v1/projects/{{projectId}}/secrets -> 200
 * @step expect visible "vault-scope-filter"
 * @step expect text "API_KEY_{{run_id}}"
 * @step expect text "Build"
 * @step click "secret-reveal-btn"
 * @step click "vault-compare-btn"
 * @step expect text "Compare environments"
 * @step click "vault-compare-close-btn"
 * @step click "nav-audit"
 * @step expect visible "audit-heading"
 * @step expect visible "audit-search-input"
 * @step expect visible "audit-env-filter"
 * @step expect text "Secret revealed"
 * @step expect text "API_KEY_{{run_id}}"
 * @step select "audit-action-filter" = "secret.read"
 * @step expect text "Secret revealed"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanSecretsCrudStory = "baoan-secrets-crud";

/**
 * @story Admin bulk-imports dotenv secrets into a project environment
 * @feature Vault
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Import {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step expect visible "vault-import-btn"
 * @step click "vault-import-btn"
 * @step fill "vault-import-content" = '{"APP_ENV":"staging","SERVICE_PORT":"8080"}'
 * @step click "vault-import-submit"
 * @step expect api POST /api/v1/projects/{{projectId}}/secrets/import -> 200
 * @step expect text "APP_ENV"
 * @step expect text "SERVICE_PORT"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanVaultImportStory = "baoan-vault-import";

/**
 * @story Admin opens the Syncs workflow, launches the destination wizard, and inspects saved connections
 * @feature Syncs
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Syncs {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step click "nav-syncs"
 * @step expect visible "syncs-heading"
 * @step expect visible "syncs-add-btn"
 * @step click "syncs-tab-connections"
 * @step expect text "Saved connections"
 * @step click "syncs-add-btn"
 * @step expect text "Destination"
 * @step expect text "GitLab CI/CD"
 * @step click "sync-provider-gitlab_ci"
 * @step expect visible "sync-secret-scope-select"
 * @step select "sync-secret-scope-select" = "build"
 * @step click "drawer-backdrop"
 * @step expect visible "unsaved-confirm-dialog"
 * @step expect text "Discard unsaved changes?"
 * @step click "unsaved-keep-editing-btn"
 * @step expect !visible "unsaved-confirm-dialog"
 * @step expect visible "sync-secret-scope-select"
 * @step click "drawer-backdrop"
 * @step expect visible "unsaved-confirm-dialog"
 * @step click "unsaved-discard-btn"
 * @step expect !visible "sync-secret-scope-select"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanSyncsWorkflowStory = "baoan-syncs-workflow";

/**
 * @story Admin inspects Agent Vault policies, sessions, activity, and opens the new policy drawer
 * @feature Agent Vault
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Agent {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step click "nav-agent"
 * @step expect visible "agent-heading"
 * @step click "agent-tab-sessions"
 * @step click "agent-tab-activity"
 * @step click "agent-tab-policies"
 * @step click "agent-new-policy-btn"
 * @step expect text "New access policy"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanAgentVaultWorkflowStory = "baoan-agent-vault-workflow";

/**
 * @story Admin scans a code snippet with Secret Scanning and verifies finding detection
 * @feature Secret Scanning
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Radar {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step click "nav-radar"
 * @step expect visible "radar-heading"
 * @step click "radar-tab-scanner"
 * @step fill "radar-scan-content" = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
 * @step click "radar-scan-submit"
 * @step expect api POST /api/v1/projects/{{projectId}}/radar/scan -> 200
 * @step expect text "Scan complete"
 * @step click "radar-tab-rules"
 * @step click "radar-tab-sources"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanRadarScanStory = "baoan-radar-scan";

/**
 * @story Admin creates a scoped service token under Access and navigates Project Audit and Settings
 * @feature Project
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Access {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step click "nav-access"
 * @step expect visible "access-heading"
 * @step click "access-tab-tokens"
 * @step click "access-new-token-btn"
 * @step fill "token-name-input" = "CI Token {{run_id}}"
 * @step click "token-create-submit"
 * @step expect api POST /api/v1/projects/{{projectId}}/tokens -> 201
 * @step expect text "Service token created"
 * @step click "nav-audit"
 * @step expect visible "audit-heading"
 * @step click "nav-settings"
 * @step expect visible "settings-heading"
 * @step click "settings-add-env-btn"
 * @step fill "settings-new-env-name" = "QA"
 * @step click "settings-new-env-submit"
 * @step expect api POST /api/v1/projects/{{projectId}}/environments -> 201
 * @step expect text "QA"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanAccessAuditStory = "baoan-access-audit";

/**
 * @story Admin searches projects in the topbar switcher, pins a favorite server-side, and verifies it persists on the Projects overview
 * @feature Navigation
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Yanluo Nav {{run_id}}"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step expect visible "project-switcher-trigger"
 * @step click "project-switcher-trigger"
 * @step expect visible "project-switcher-panel"
 * @step fill "project-switcher-search" = "Yanluo Nav {{run_id}}"
 * @step expect text "Yanluo Nav {{run_id}}"
 * @step click "switcher-fav-yanluo-nav-{{run_id}}"
 * @step expect api PUT /api/v1/projects/{{projectId}}/favorite -> 200
 * @step click "switcher-all-projects-btn"
 * @step expect visible "projects-heading"
 * @step click "projects-tab-favorites"
 * @step expect text "Yanluo Nav {{run_id}}"
 * @step goto "/projects"
 * @step expect visible "projects-heading"
 * @step click "projects-tab-favorites"
 * @step expect text "Yanluo Nav {{run_id}}"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanProjectSwitcherAndFavoritesStory = "baoan-project-switcher-favorites";

/**
 * @story Admin manages Team tabs (Users, SSO Providers, Email & Alerts) and opens Profile
 * @feature Team & Profile
 * @as admin
 * @target /
 * @step goto "/team"
 * @step expect visible "team-heading"
 * @step expect visible "team-tab-users"
 * @step click "team-tab-sso"
 * @step expect text "Google"
 * @step expect text "Microsoft Entra ID"
 * @step click "team-tab-email"
 * @step expect text "SMTP"
 * @step click "nav-global-settings"
 * @step expect visible "global-settings-heading"
 * @step expect text "Default project environments"
 * @step expect visible "sso-policy-card"
 * @step click "nav-profile"
 * @step expect visible "profile-heading"
 * @step expect text "Two-factor authentication"
 * @step expect visible "mcp-section-title"
 * @step click "mcp-new-token-btn"
 * @step fill "mcp-token-name-input" = "Yanluo MCP {{run_id}}"
 * @step click "mcp-scope-secrets:write"
 * @step fill "mcp-allowed-hosts-input" = "api.github.com"
 * @step click "mcp-token-create-submit"
 * @step expect api POST /api/v1/auth/mcp-tokens -> 201 save mcpTokenId = response.token_meta.id
 * @step expect visible "mcp-token-created-banner"
 * @cleanup api DELETE /api/v1/auth/mcp-tokens/{{mcpTokenId}} -> 200
 */
export const baoanTeamAndProfileStory = "baoan-team-and-profile";
