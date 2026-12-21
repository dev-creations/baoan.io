/**
 * Auon v1.1+ verification contracts for Baoan (Go HTTP API + Embedded React SPA).
 *
 * Covers:
 * - Public health, auth bootstrap status, and Agent Vault Root CA certificate (@http)
 * - Unauthenticated 401 security guards across vault, RBAC user management, password change, overview, and audit endpoints
 * - Real browser E2E user journeys with automatic @cleanup (@story)
 *
 * Formal Go state invariants (@state / @always) are co-located directly in internal/sandbox/sandbox.go.
 */

/**
 * @http GET /api/v1/health within 2s
 *   healthy: status 200, fields { status, service, encryption, agent_proxy_port }, contains "ok"
 */
export const baoanHealthContract = "/api/v1/health";

/**
 * @http GET /api/v1/auth/status within 2s
 *   status: status 200, fields { needs_setup, authenticated, oidc_enabled }
 */
export const baoanAuthStatusContract = "/api/v1/auth/status";

/**
 * @http GET /api/v1/agent/ca.crt within 2s
 *   certificate: status 200, contains "BEGIN CERTIFICATE"
 */
export const baoanAgentCaContract = "/api/v1/agent/ca.crt";

/**
 * @http POST /api/v1/auth/login within 2s
 *   invalid_credentials: status 401, body { "email": "nobody@example.com", "password": "wrong-password-123" }, fields { error }
 */
export const baoanLoginGuardContract = "/api/v1/auth/login";

/**
 * @http GET /api/v1/auth/me within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanMeGuardContract = "/api/v1/auth/me";

/**
 * @http POST /api/v1/auth/change-password within 2s
 *   unauthenticated_blocked: status 401, body { "current_password": "old", "new_password": "new-password-123" }, fields { error }
 */
export const baoanChangePasswordGuardContract = "/api/v1/auth/change-password";

/**
 * @http GET /api/v1/projects within 2s
 *   unauthenticated_blocked: status 401, fields { error }
 */
export const baoanProjectsGuardContract = "/api/v1/projects";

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
 * @story Admin creates a project, navigates core sections, and cleans up automatically
 * @feature Vault
 * @as admin
 * @target /
 * @step goto "/"
 * @step expect visible "new-project-btn"
 * @step click "new-project-btn"
 * @step fill "project-name-input" = "Auon Project {{run_id}}"
 * @step fill "project-desc-input" = "Automated E2E verification"
 * @step click "project-create-submit"
 * @step expect api POST /api/v1/projects -> 201 save projectId = response.id
 * @step expect visible "nav-syncs"
 * @step click "nav-syncs"
 * @step click "nav-agent"
 * @step click "nav-radar"
 * @step click "nav-access"
 * @step click "nav-team"
 * @cleanup api DELETE /api/v1/projects/{{projectId}} -> 200
 */
export const baoanWorkspaceStory = "baoan-workspace";
