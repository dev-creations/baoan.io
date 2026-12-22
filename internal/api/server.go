package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/agentvault"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/mailer"
	"github.com/dev-creations/baoan.io/internal/mcp"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/dev-creations/baoan.io/internal/webui"
)

type Server struct {
	cfg        *config.Config
	store      *store.Store
	auth       *auth.Service
	vault      *vault.Service
	sync       *bsync.Service
	agentVault      *agentvault.Service
	radar           *radar.Service
	mailer          *mailer.Service
	mcpServer       *mcp.Server
	authRateLimiter *ipRateLimiter
	mux             *http.ServeMux
}

// SetMailer attaches the optional outbound SMTP & email alerting service.
func (s *Server) SetMailer(m *mailer.Service) {
	s.mailer = m
	if s.mcpServer != nil {
		s.mcpServer.SetMailer(m)
	}
}

func NewServer(
	cfg *config.Config,
	st *store.Store,
	au *auth.Service,
	va *vault.Service,
	sy *bsync.Service,
	av *agentvault.Service,
	rd *radar.Service,
) *Server {
	s := &Server{
		cfg:             cfg,
		store:           st,
		auth:            au,
		vault:           va,
		sync:            sy,
		agentVault:      av,
		radar:           rd,
		mcpServer:       mcp.NewServer(cfg, st, au, va, sy, av, rd),
		authRateLimiter: newIPRateLimiter(25, 5*time.Minute, cfg.TrustedProxies...),
		mux:             http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.securityHeadersMiddleware(s.corsMiddleware(s.mux))
}

func (s *Server) routes() {
	// Health & Public System Status
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.authRateLimiter.Middleware(s.handleSetup))
	s.mux.HandleFunc("POST /api/v1/auth/login", s.authRateLimiter.Middleware(s.handleLogin))
	s.mux.HandleFunc("POST /api/v1/auth/login/totp", s.authRateLimiter.Middleware(s.handleLoginTOTP))
	s.mux.HandleFunc("GET /api/v1/auth/invite/{token}", s.authRateLimiter.Middleware(s.handleGetInvitePublic))
	s.mux.HandleFunc("POST /api/v1/auth/invite/{token}/accept", s.authRateLimiter.Middleware(s.handleAcceptInvite))
	s.mux.HandleFunc("POST /api/v1/auth/forgot-password", s.authRateLimiter.Middleware(s.handleForgotPassword))
	s.mux.HandleFunc("GET /api/v1/auth/reset-password/{token}", s.authRateLimiter.Middleware(s.handleGetPasswordResetPublic))
	s.mux.HandleFunc("POST /api/v1/auth/reset-password/{token}", s.authRateLimiter.Middleware(s.handleCompletePasswordReset))
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("GET /api/v1/auth/sso/{provider}/login", s.handleSSOLogin)
	s.mux.HandleFunc("GET /api/v1/auth/sso/{provider}/callback", s.handleSSOCallback)

	// Public Agent Vault Root CA download (needed by agent sandboxes to trust MITM proxy)
	s.mux.HandleFunc("GET /api/v1/agent/ca.crt", s.handleAgentCACert)

	// Public Radar Webhook Receivers (strictly verified via HMAC-SHA256 / provider token)
	s.mux.HandleFunc("POST /api/v1/radar/webhooks/github/{sourceId}", s.handleGitHubWebhook)
	s.mux.HandleFunc("POST /api/v1/radar/webhooks/gitlab/{sourceId}", s.handleGitLabWebhook)

	// Authenticated API
	authed := http.NewServeMux()
	authed.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	authed.HandleFunc("GET /api/v1/auth/profile", s.handleGetProfile)
	authed.HandleFunc("PATCH /api/v1/auth/profile", s.handleUpdateProfile)
	authed.HandleFunc("POST /api/v1/auth/change-password", s.handleChangePassword)
	authed.HandleFunc("POST /api/v1/auth/totp/setup", s.handleBeginTOTPSetup)
	authed.HandleFunc("POST /api/v1/auth/totp/enable", s.handleEnableTOTP)
	authed.HandleFunc("POST /api/v1/auth/totp/disable", s.handleDisableTOTP)
	authed.HandleFunc("POST /api/v1/auth/totp/recovery-codes", s.handleRegenerateRecoveryCodes)
	authed.HandleFunc("GET /api/v1/auth/sessions", s.handleListSessions)
	authed.HandleFunc("DELETE /api/v1/auth/sessions", s.handleRevokeOtherSessions)
	authed.HandleFunc("DELETE /api/v1/auth/sessions/{sessionId}", s.handleRevokeSession)
	authed.HandleFunc("GET /api/v1/auth/mcp-tokens", s.handleListMCPTokens)
	authed.HandleFunc("POST /api/v1/auth/mcp-tokens", s.handleCreateMCPToken)
	authed.HandleFunc("DELETE /api/v1/auth/mcp-tokens/{tokenId}", s.handleRevokeMCPToken)
	authed.HandleFunc("GET /api/v1/auth/sso/{provider}/link", s.handleSSOLink)
	authed.HandleFunc("DELETE /api/v1/auth/identities/{provider}", s.handleUnlinkSSOIdentity)
	authed.HandleFunc("GET /api/v1/sso/providers", s.handleListSSOProviders)
	authed.HandleFunc("PUT /api/v1/sso/providers/{provider}", s.handleUpsertSSOProvider)
	authed.HandleFunc("DELETE /api/v1/sso/providers/{provider}", s.handleDeleteSSOProvider)
	authed.HandleFunc("GET /api/v1/settings/smtp", s.handleGetSMTPSettings)
	authed.HandleFunc("PUT /api/v1/settings/smtp", s.handleUpdateSMTPSettings)
	authed.HandleFunc("DELETE /api/v1/settings/smtp", s.handleDeleteSMTPSettings)
	authed.HandleFunc("POST /api/v1/settings/smtp/test", s.handleTestSMTPSettings)
	authed.HandleFunc("GET /api/v1/settings/global", s.handleGetGlobalSettings)
	authed.HandleFunc("PUT /api/v1/settings/global", s.handleUpdateGlobalSettings)
	authed.HandleFunc("GET /api/v1/settings/sso-policy", s.handleGetSSOPolicy)
	authed.HandleFunc("PUT /api/v1/settings/sso-policy", s.handleUpdateSSOPolicy)
	authed.HandleFunc("GET /api/v1/overview", s.handleOverview)
	authed.HandleFunc("GET /api/v1/audit", s.handleListAuditLogs)

	// Organization Users & Invites (Account & Team Management)
	authed.HandleFunc("GET /api/v1/users", s.handleListUsers)
	authed.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	authed.HandleFunc("PATCH /api/v1/users/{userId}", s.handleUpdateUser)
	authed.HandleFunc("DELETE /api/v1/users/{userId}", s.handleDeleteUser)
	authed.HandleFunc("GET /api/v1/invites", s.handleListInvites)
	authed.HandleFunc("POST /api/v1/invites", s.handleCreateInvite)
	authed.HandleFunc("DELETE /api/v1/invites/{inviteId}", s.handleRevokeInvite)

	// Projects, Environments & Project Members (RBAC)
	authed.HandleFunc("GET /api/v1/projects", s.handleListProjects)
	authed.HandleFunc("POST /api/v1/projects", s.handleCreateProject)
	authed.HandleFunc("GET /api/v1/projects/{projectId}", s.handleGetProject)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}", s.handleUpdateProject)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}", s.handleDeleteProject)
	authed.HandleFunc("PUT /api/v1/projects/{projectId}/favorite", s.handleFavoriteProject)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/favorite", s.handleUnfavoriteProject)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/environments", s.handleCreateEnvironment)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/environments/{envId}", s.handleUpdateEnvironment)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/environments/{envId}", s.handleDeleteEnvironment)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/members", s.handleListProjectMembers)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/members", s.handleUpsertProjectMember)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/members/{userId}", s.handleRemoveProjectMember)

	// Secrets (CRUD, On-Demand Reveal, Versions, Rollback, Bulk Import/Export, Cross-Env Copy)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets", s.handleListSecrets)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets", s.handleUpsertSecret)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets/{secretId}", s.handleGetSecret)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/secrets/{secretId}", s.handleDeleteSecret)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets/{secretId}/versions", s.handleListSecretVersions)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets/{secretId}/rollback", s.handleRollbackSecret)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets/import", s.handleImportSecrets)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets/export", s.handleExportSecrets)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets/copy", s.handleCopySecrets)

	// Service Tokens
	authed.HandleFunc("GET /api/v1/projects/{projectId}/tokens", s.handleListServiceTokens)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/tokens", s.handleCreateServiceToken)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/tokens/{tokenId}", s.handleRevokeServiceToken)

	// Unlimited Sync Engine
	authed.HandleFunc("GET /api/v1/sync/providers", s.handleListSyncProviders)
	authed.HandleFunc("GET /api/v1/sync/connections", s.handleListOrgSyncConnections)
	authed.HandleFunc("POST /api/v1/sync/connections", s.handleCreateOrgSyncConnection)
	authed.HandleFunc("PATCH /api/v1/sync/connections/{connId}", s.handleUpdateOrgSyncConnection)
	authed.HandleFunc("DELETE /api/v1/sync/connections/{connId}", s.handleDeleteOrgSyncConnection)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/sync/connections", s.handleListSyncConnections)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/sync/connections", s.handleCreateSyncConnection)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/sync/connections/{connId}", s.handleUpdateSyncConnection)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/sync/connections/{connId}", s.handleDeleteSyncConnection)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs", s.handleListSyncs)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/syncs", s.handleCreateSync)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/syncs/{syncId}", s.handleUpdateSync)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/syncs/{syncId}", s.handleDeleteSync)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs/{syncId}/diff", s.handleDiffSync)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/syncs/{syncId}/run", s.handleRunSync)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs/{syncId}/runs", s.handleListSyncRuns)

	// Agent Vault (Phase 2)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/bundles", s.handleListAgentBundles)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/bundles", s.handleCreateAgentBundle)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/agent/bundles/{bundleId}", s.handleUpdateAgentBundle)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/agent/bundles/{bundleId}", s.handleDeleteAgentBundle)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/sessions", s.handleListAgentSessions)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/sessions", s.handleCreateAgentSession)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/agent/sessions/{sessionId}", s.handleRevokeAgentSession)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/events", s.handleListAgentEvents)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/test", s.handleTestAgentProxy)

	// Radar Secret Scanning (Phase 3)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/radar/sources", s.handleListRadarSources)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/sources", s.handleCreateRadarSource)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/radar/sources/{sourceId}", s.handleUpdateRadarSource)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/radar/sources/{sourceId}", s.handleDeleteRadarSource)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/sources/{sourceId}/scan", s.handleTriggerSourceScan)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/radar/rules", s.handleListRadarRules)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/rules", s.handleCreateRadarRule)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/radar/rules/{ruleId}", s.handleDeleteRadarRule)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/scan", s.handleInlineRadarScan)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/findings/report", s.handleReportCLIFindings)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/radar/findings", s.handleListRadarFindings)
	authed.HandleFunc("PATCH /api/v1/projects/{projectId}/radar/findings/{findingId}", s.handleUpdateRadarFinding)

	s.mux.Handle("/api/v1/", s.auth.Middleware(authed))

	// Zero-Secret-Read Streamable HTTP MCP Endpoint (authenticates via Bearer bn_mcp_...)
	s.mux.HandleFunc("POST /mcp", s.mcpServer.ServeHTTP)
	s.mux.HandleFunc("OPTIONS /mcp", s.mcpServer.ServeHTTP)

	// Embedded Web UI
	s.mux.Handle("/", webui.Handler())
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		if s.cfg != nil && s.cfg.CookieSecure {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isOriginAllowed(origin string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return false
	}
	for _, allowed := range s.cfg.AllowedOrigins {
		if strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if s.isOriginAllowed(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			}
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !s.isOriginAllowed(origin) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

const (
	defaultMaxBodyBytes int64 = 2 << 20 // 2 MiB
	largeMaxBodyBytes   int64 = 5 << 20 // 5 MiB for bulk imports & inline scans
)

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONLimit(w, r, dst, defaultMaxBodyBytes)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Pool.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded", "db": "error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"service":          "baoan",
		"license":          "MIT",
		"sync_limit":       "unlimited",
		"encryption":       "AES-256-GCM",
		"agent_proxy_port": s.cfg.AgentProxyPort,
	})
}

func (s *Server) effectiveSSOPolicy(ctx context.Context) store.SSOPolicy {
	if s.auth != nil {
		return s.auth.EffectiveSSOPolicy(ctx)
	}
	envDisableLocal := s.cfg != nil && s.cfg.DisableLocalRegistration
	envEnforceSSO := s.cfg != nil && s.cfg.EnforceSSO
	return store.SSOPolicy{
		DisableLocalRegistration: envDisableLocal,
		EnforceSSO:               envEnforceSSO,
		EnforceSSOAllowOwner:     true,
		AutoProvision:            true,
		AllowedDomains:           []string{},
		RoleMappings:             []store.SSORoleMapping{},
		Locks: store.SSOPolicyLocks{
			DisableLocalRegistrationEnv: envDisableLocal,
			EnforceSSOEnv:               envEnforceSSO,
		},
	}
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, err := s.auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, authErr := s.auth.ResolvePrincipal(r)
	providers, err := s.auth.ListEnabledSSOProviders(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	policy := s.effectiveSSOPolicy(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":                 needsSetup,
		"authenticated":               authErr == nil,
		"oidc_enabled":                len(providers) > 0,
		"sso_providers":               providers,
		"smtp_enabled":                s.mailer != nil && s.mailer.IsEnabled(r.Context()),
		"local_registration_disabled": policy.DisableLocalRegistration || policy.EnforceSSO,
		"sso_enforced":                policy.EnforceSSO,
		"sso_enforced_allow_owner":    policy.EnforceSSOAllowOwner,
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.DisableLocalRegistration || policy.EnforceSSO {
		writeErr(w, http.StatusForbidden, "local registration without SSO is disabled — sign in with a configured SSO provider")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.SetupInitialAdmin(r.Context(), req.Email, req.Name, req.Password)
	if errors.Is(err, auth.ErrSetupCompleted) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, exp, err := s.auth.CreateSessionWithMeta(r.Context(), u.ID, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.setup", "user", u.ID, nil, nil, s.auth.ClientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.EnforceSSO && !policy.EnforceSSOAllowOwner {
		writeErr(w, http.StatusForbidden, "password sign-in is disabled by organization SSO policy — sign in with a configured SSO provider")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.AuthenticatePassword(r.Context(), req.Email, req.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if policy.EnforceSSO && !auth.IsOrgOwner(u.Role) {
		writeErr(w, http.StatusForbidden, "password sign-in is disabled by organization SSO policy — sign in with SSO")
		return
	}
	if u.TOTPEnabled {
		challenge, err := s.auth.SignMFAChallenge(u.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to create MFA challenge")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_required":    true,
			"challenge_token": challenge,
		})
		return
	}
	tok, exp, err := s.auth.CreateSessionWithMeta(r.Context(), u.ID, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.login", "user", u.ID, nil, nil, s.auth.ClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		_ = s.auth.DeleteSession(r.Context(), c.Value)
	}
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	var stats struct {
		Projects           int    `json:"projects"`
		Secrets            int    `json:"secrets"`
		Syncs              int    `json:"syncs"`
		AgentBundles       int    `json:"agent_bundles"`
		ActiveAgentSession int    `json:"active_agent_sessions"`
		OpenFindings       int    `json:"open_findings"`
		EncryptionAlgo     string `json:"encryption_algo"`
		AgentProxyPort     string `json:"agent_proxy_port"`
		SyncLimit          string `json:"sync_limit"`
	}
	stats.EncryptionAlgo = "AES-256-GCM"
	stats.AgentProxyPort = s.cfg.AgentProxyPort
	stats.SyncLimit = "unlimited"

	switch {
	case p.Type == "user" && auth.IsOrgAdmin(p.Role):
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects`).Scan(&stats.Projects)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&stats.Secrets)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secret_syncs`).Scan(&stats.Syncs)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_bundles`).Scan(&stats.AgentBundles)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_sessions WHERE revoked_at IS NULL AND expires_at > NOW()`).Scan(&stats.ActiveAgentSession)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM radar_findings WHERE status = 'open'`).Scan(&stats.OpenFindings)
	case p.Type == "user":
		// Strictly scope counts to projects this user is an explicit member of
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM project_members WHERE user_id = $1`, p.UserID).Scan(&stats.Projects)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secrets sec JOIN project_members pm ON pm.project_id = sec.project_id WHERE pm.user_id = $1`, p.UserID).Scan(&stats.Secrets)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secret_syncs sy JOIN project_members pm ON pm.project_id = sy.project_id WHERE pm.user_id = $1`, p.UserID).Scan(&stats.Syncs)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_bundles ab JOIN project_members pm ON pm.project_id = ab.project_id WHERE pm.user_id = $1`, p.UserID).Scan(&stats.AgentBundles)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_sessions s JOIN agent_bundles ab ON ab.id = s.bundle_id JOIN project_members pm ON pm.project_id = ab.project_id WHERE pm.user_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()`, p.UserID).Scan(&stats.ActiveAgentSession)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM radar_findings rf JOIN project_members pm ON pm.project_id = rf.project_id WHERE pm.user_id = $1 AND rf.status = 'open'`, p.UserID).Scan(&stats.OpenFindings)
	case p.Type == "service_token":
		// Strictly scope counts to the single project bound to this service token
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects WHERE id = $1`, p.TokenProjectID).Scan(&stats.Projects)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secrets WHERE project_id = $1`, p.TokenProjectID).Scan(&stats.Secrets)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secret_syncs WHERE project_id = $1`, p.TokenProjectID).Scan(&stats.Syncs)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_bundles WHERE project_id = $1`, p.TokenProjectID).Scan(&stats.AgentBundles)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_sessions s JOIN agent_bundles ab ON ab.id = s.bundle_id WHERE ab.project_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()`, p.TokenProjectID).Scan(&stats.ActiveAgentSession)
		_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM radar_findings WHERE project_id = $1 AND status = 'open'`, p.TokenProjectID).Scan(&stats.OpenFindings)
	}

	writeJSON(w, http.StatusOK, stats)
}

func escapeILIKE(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	qParams := r.URL.Query()
	paginated := strings.EqualFold(qParams.Get("paginated"), "true") || qParams.Get("paginated") == "1" || qParams.Get("page") != ""

	limit := 100
	maxLimit := 500
	if paginated {
		limit = 25
		maxLimit = 200
	}
	if l := strings.TrimSpace(qParams.Get("limit")); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= maxLimit {
			limit = v
		}
	}
	page := 1
	if pg := strings.TrimSpace(qParams.Get("page")); pg != "" {
		if v, err := strconv.Atoi(pg); err == nil && v > 0 {
			page = v
		}
	}
	offset := (page - 1) * limit

	projectParam := strings.TrimSpace(qParams.Get("project_id"))
	var resolvedProjectID string

	if projectParam != "" {
		proj, err := s.vault.GetProject(r.Context(), projectParam)
		if err != nil {
			writeErr(w, http.StatusForbidden, "project access required")
			return
		}
		if p.Type == "service_token" {
			if !p.CanAccessProject(proj.ID) || !p.HasScope("audit:read") {
				writeErr(w, http.StatusForbidden, "token not authorized to read audit logs for project")
				return
			}
		} else if p.Type == "user" {
			role, err := s.auth.GetProjectRole(r.Context(), proj.ID, p.UserID, p.Role)
			if err != nil || !auth.RoleSatisfies(role, "viewer") {
				writeErr(w, http.StatusForbidden, "project access required")
				return
			}
		} else {
			writeErr(w, http.StatusForbidden, "access denied")
			return
		}
		resolvedProjectID = proj.ID
	} else if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required for global audit logs")
		return
	}

	conds := []string{}
	args := []any{}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if resolvedProjectID != "" {
		conds = append(conds, "project_id = "+addArg(resolvedProjectID))
	}
	if search := strings.TrimSpace(qParams.Get("q")); search != "" {
		ph := addArg("%" + escapeILIKE(search) + "%")
		conds = append(conds, fmt.Sprintf("(actor_label ILIKE %s ESCAPE '\\' OR action ILIKE %s ESCAPE '\\' OR resource_type ILIKE %s ESCAPE '\\' OR metadata::text ILIKE %s ESCAPE '\\')", ph, ph, ph, ph))
	}
	if action := strings.TrimSpace(qParams.Get("action")); action != "" {
		if strings.HasSuffix(action, ".") {
			ph := addArg(escapeILIKE(action) + "%")
			conds = append(conds, fmt.Sprintf("action LIKE %s ESCAPE '\\'", ph))
		} else {
			conds = append(conds, "action = "+addArg(action))
		}
	}
	if actorType := strings.TrimSpace(qParams.Get("actor_type")); actorType == "user" || actorType == "service_token" || actorType == "mcp_token" {
		conds = append(conds, "actor_type = "+addArg(actorType))
	}
	if envSlug := strings.TrimSpace(qParams.Get("env")); envSlug != "" {
		ph := addArg(envSlug)
		conds = append(conds, fmt.Sprintf("(metadata->>'env' = %s OR metadata->>'source_env' = %s OR metadata->>'target_env' = %s)", ph, ph, ph))
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.store.Pool.QueryRow(r.Context(), "SELECT COUNT(*) FROM audit_logs"+whereClause, args...).Scan(&total); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	limitPH := addArg(limit)
	offsetPH := addArg(offset)
	query := `
		SELECT id, actor_type, actor_id, actor_label, action, resource_type, resource_id, project_id, metadata, ip_address, created_at
		FROM audit_logs` + whereClause + `
		ORDER BY created_at DESC, id DESC
		LIMIT ` + limitPH + ` OFFSET ` + offsetPH

	rows, err := s.store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	out := []store.AuditLog{}
	for rows.Next() {
		var a store.AuditLog
		var metaB []byte
		if err := rows.Scan(&a.ID, &a.ActorType, &a.ActorID, &a.ActorLabel, &a.Action, &a.ResourceType, &a.ResourceID, &a.ProjectID, &metaB, &a.IPAddress, &a.CreatedAt); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = json.Unmarshal(metaB, &a.Metadata)
		out = append(out, a)
	}

	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	if paginated {
		totalPages := (total + limit - 1) / limit
		if totalPages < 1 {
			totalPages = 1
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items":       out,
			"total":       total,
			"page":        page,
			"limit":       limit,
			"total_pages": totalPages,
		})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) resolveProjectAccess(ctx context.Context, r *http.Request, scope, requiredRole string) (*store.Project, *auth.Principal, int, error) {
	p := auth.FromContext(ctx)
	if !p.HasScope(scope) {
		return nil, p, http.StatusForbidden, fmt.Errorf("missing required scope: %s", scope)
	}
	proj, err := s.vault.GetProject(ctx, r.PathValue("projectId"))
	if err != nil {
		return nil, p, http.StatusNotFound, err
	}
	if !p.CanAccessProject(proj.ID) {
		return nil, p, http.StatusForbidden, fmt.Errorf("token not authorized for project")
	}
	if p.Type == "user" {
		role, err := s.auth.GetProjectRole(ctx, proj.ID, p.UserID, p.Role)
		if err != nil {
			return nil, p, http.StatusInternalServerError, err
		}
		if !auth.RoleSatisfies(role, requiredRole) {
			return nil, p, http.StatusForbidden, fmt.Errorf("insufficient project permissions (requires %s role)", requiredRole)
		}
		proj.ProjectRole = role
	}
	return proj, p, http.StatusOK, nil
}

func (s *Server) requireUserSession(w http.ResponseWriter, r *http.Request, msg string) (*auth.Principal, bool) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" {
		writeErr(w, http.StatusForbidden, msg)
		return nil, false
	}
	return p, true
}

func (s *Server) requireOrgAdmin(w http.ResponseWriter, r *http.Request, msg string) (*auth.Principal, bool) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, msg)
		return nil, false
	}
	return p, true
}

func (s *Server) resolveEnvAccess(ctx context.Context, w http.ResponseWriter, projID string, p *auth.Principal, envParam, defaultEnv string) (*store.Environment, bool) {
	if envParam == "" {
		envParam = defaultEnv
	}
	env, err := s.vault.ResolveEnvironment(ctx, projID, envParam)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return nil, false
	}
	if !p.CanAccessEnv(env.Slug) {
		writeErr(w, http.StatusForbidden, "token not authorized for environment "+env.Slug)
		return nil, false
	}
	return env, true
}

func (s *Server) resolveSecretEnvAccess(ctx context.Context, w http.ResponseWriter, projID string, p *auth.Principal, secretID string) bool {
	envSlug, err := s.vault.GetSecretEnvSlug(ctx, projID, secretID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return false
	}
	if !p.CanAccessEnv(envSlug) {
		writeErr(w, http.StatusForbidden, "token not authorized for environment "+envSlug)
		return false
	}
	return true
}
