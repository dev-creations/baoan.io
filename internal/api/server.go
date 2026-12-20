package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/agentvault"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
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
	authRateLimiter *ipRateLimiter
	mux             *http.ServeMux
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
		authRateLimiter: newIPRateLimiter(10, 5*time.Minute),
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
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)

	// Public Agent Vault Root CA download (needed by agent sandboxes to trust MITM proxy)
	s.mux.HandleFunc("GET /api/v1/agent/ca.crt", s.handleAgentCACert)

	// Public Radar Webhook Receivers (strictly verified via HMAC-SHA256 / provider token)
	s.mux.HandleFunc("POST /api/v1/radar/webhooks/github/{sourceId}", s.handleGitHubWebhook)
	s.mux.HandleFunc("POST /api/v1/radar/webhooks/gitlab/{sourceId}", s.handleGitLabWebhook)

	// Authenticated API
	authed := http.NewServeMux()
	authed.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	authed.HandleFunc("POST /api/v1/auth/change-password", s.handleChangePassword)
	authed.HandleFunc("GET /api/v1/overview", s.handleOverview)
	authed.HandleFunc("GET /api/v1/audit", s.handleListAuditLogs)

	// Organization Users (Account & Team Management)
	authed.HandleFunc("GET /api/v1/users", s.handleListUsers)
	authed.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	authed.HandleFunc("PATCH /api/v1/users/{userId}", s.handleUpdateUser)
	authed.HandleFunc("DELETE /api/v1/users/{userId}", s.handleDeleteUser)

	// Projects, Environments & Project Members (RBAC)
	authed.HandleFunc("GET /api/v1/projects", s.handleListProjects)
	authed.HandleFunc("POST /api/v1/projects", s.handleCreateProject)
	authed.HandleFunc("GET /api/v1/projects/{projectId}", s.handleGetProject)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}", s.handleDeleteProject)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/environments", s.handleCreateEnvironment)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/members", s.handleListProjectMembers)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/members", s.handleUpsertProjectMember)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/members/{userId}", s.handleRemoveProjectMember)

	// Secrets (CRUD, Versions, Rollback, Bulk Import/Export)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets", s.handleListSecrets)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets", s.handleUpsertSecret)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/secrets/{secretId}", s.handleDeleteSecret)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets/{secretId}/versions", s.handleListSecretVersions)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets/{secretId}/rollback", s.handleRollbackSecret)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/secrets/import", s.handleImportSecrets)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/secrets/export", s.handleExportSecrets)

	// Service Tokens
	authed.HandleFunc("GET /api/v1/projects/{projectId}/tokens", s.handleListServiceTokens)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/tokens", s.handleCreateServiceToken)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/tokens/{tokenId}", s.handleRevokeServiceToken)

	// Unlimited Sync Engine
	authed.HandleFunc("GET /api/v1/sync/providers", s.handleListSyncProviders)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/sync/connections", s.handleListSyncConnections)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/sync/connections", s.handleCreateSyncConnection)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/sync/connections/{connId}", s.handleDeleteSyncConnection)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs", s.handleListSyncs)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/syncs", s.handleCreateSync)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/syncs/{syncId}", s.handleDeleteSync)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs/{syncId}/diff", s.handleDiffSync)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/syncs/{syncId}/run", s.handleRunSync)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/syncs/{syncId}/runs", s.handleListSyncRuns)

	// Agent Vault (Phase 2)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/bundles", s.handleListAgentBundles)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/bundles", s.handleCreateAgentBundle)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/agent/bundles/{bundleId}", s.handleDeleteAgentBundle)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/sessions", s.handleListAgentSessions)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/sessions", s.handleCreateAgentSession)
	authed.HandleFunc("DELETE /api/v1/projects/{projectId}/agent/sessions/{sessionId}", s.handleRevokeAgentSession)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/agent/events", s.handleListAgentEvents)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/agent/test", s.handleTestAgentProxy)

	// Radar Secret Scanning (Phase 3)
	authed.HandleFunc("GET /api/v1/projects/{projectId}/radar/sources", s.handleListRadarSources)
	authed.HandleFunc("POST /api/v1/projects/{projectId}/radar/sources", s.handleCreateRadarSource)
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

func decodeJSON(r *http.Request, dst any) error {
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

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, err := s.auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, authErr := s.auth.ResolvePrincipal(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":   needsSetup,
		"authenticated": authErr == nil,
		"oidc_enabled":  s.cfg.OIDCEnabled(),
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	needs, err := s.auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !needs {
		writeErr(w, http.StatusConflict, "initial setup already completed")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.CreateUser(r.Context(), req.Email, req.Name, req.Password, "admin", nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, exp, err := s.auth.CreateSession(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.setup", "user", u.ID, nil, nil, auth.ClientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "token": tok})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.AuthenticatePassword(r.Context(), req.Email, req.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	tok, exp, err := s.auth.CreateSession(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.login", "user", u.ID, nil, nil, auth.ClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "token": tok})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		_ = s.auth.DeleteSession(r.Context(), c.Value)
	}
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.OIDCEnabled() {
		writeErr(w, http.StatusNotFound, "OIDC is not configured")
		return
	}
	state, _, _, _ := crypto.GeneratePrefixedToken("st_")
	http.SetCookie(w, &http.Cookie{
		Name:     "baoan_oidc_state",
		Value:    state,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})
	authURL, err := s.auth.OIDCAuthURL(r.Context(), state)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("baoan_oidc_state")
	if err != nil || c.Value != r.URL.Query().Get("state") {
		writeErr(w, http.StatusBadRequest, "invalid OIDC state")
		return
	}
	u, err := s.auth.HandleOIDCCallback(r.Context(), r.URL.Query().Get("code"))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	tok, exp, err := s.auth.CreateSession(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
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

	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects`).Scan(&stats.Projects)
	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&stats.Secrets)
	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secret_syncs`).Scan(&stats.Syncs)
	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_bundles`).Scan(&stats.AgentBundles)
	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_sessions WHERE revoked_at IS NULL AND expires_at > NOW()`).Scan(&stats.ActiveAgentSession)
	_ = s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM radar_findings WHERE status = 'open'`).Scan(&stats.OpenFindings)

	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))

	if projectID != "" {
		if p.Type == "service_token" && !p.CanAccessProject(projectID) {
			writeErr(w, http.StatusForbidden, "token not authorized for project")
			return
		}
		if p.Type == "user" {
			role, err := s.auth.GetProjectRole(r.Context(), projectID, p.UserID, p.Role)
			if err != nil || !auth.RoleSatisfies(role, "viewer") {
				writeErr(w, http.StatusForbidden, "project access required")
				return
			}
		}
	} else if p.Type != "user" || p.Role != "admin" {
		writeErr(w, http.StatusForbidden, "organization admin role required for global audit logs")
		return
	}

	query := `
		SELECT id, actor_type, actor_id, actor_label, action, resource_type, resource_id, project_id, metadata, ip_address, created_at
		FROM audit_logs
	`
	args := []any{}
	if projectID != "" {
		query += ` WHERE project_id = $1 ORDER BY created_at DESC LIMIT $2`
		args = append(args, projectID, limit)
	} else {
		query += ` ORDER BY created_at DESC LIMIT $1`
		args = append(args, limit)
	}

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
		return nil, p, http.StatusForbidden, fmt.Errorf("token not authorized for project %s", proj.Slug)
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
