/**
 * Auon verification contracts for Baoan (Go HTTP API + Embedded React SPA).
 *
 * Covers:
 * - Public health, auth bootstrap status, and Agent Vault Root CA certificate
 * - Unauthenticated 401 security guards on sensitive vault, overview, and audit endpoints
 * - Embedded SPA boot and workspace smoke journeys
 */

/**
 * @http GET /api/v1/health within 2s
 *   healthy: status 200, fields { status }
 */
export const baoanHealthContract = "/api/v1/health";

/**
 * @http GET /api/v1/auth/status within 2s
 *   status: status 200, fields { needs_setup, authenticated }
 */
export const baoanAuthStatusContract = "/api/v1/auth/status";

/**
 * @http GET /api/v1/agent/ca.crt within 2s
 *   certificate: status 200
 */
export const baoanAgentCaContract = "/api/v1/agent/ca.crt";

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
 * @story Baoan Web UI boots cleanly and presents login or setup
 * @feature Authentication
 * @as guest
 * @target /
 * @step goto "/"
 * @step wait 400ms
 * @step expect text "Baoan"
 */
export const baoanBootStory = "baoan-boot";

/**
 * @story Admin opens Baoan workspace and inspects core Vault navigation
 * @feature Vault
 * @as admin
 * @target /
 * @step goto "/"
 * @step wait 500ms
 * @step expect text "Baoan"
 */
export const baoanWorkspaceStory = "baoan-workspace";
