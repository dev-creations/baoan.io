package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) handleAgentCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="baoan-agent-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.agentVault.CA().RootCertPEM())
}

func (s *Server) handleListAgentBundles(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	bundles, err := s.agentVault.ListBundles(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bundles)
}

func (s *Server) handleCreateAgentBundle(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name          string                     `json:"name"`
		Description   string                     `json:"description"`
		Env           string                     `json:"env"`
		FolderPath    string                     `json:"folder_path"`
		DefaultAction string                     `json:"default_action"`
		Rules         []store.AgentInjectionRule `json:"rules"`
		MCPPolicy     store.MCPPolicy            `json:"mcp_policy"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	env, err := s.vault.ResolveEnvironment(r.Context(), proj.ID, req.Env)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if !p.CanAccessEnv(env.Slug) {
		writeErr(w, http.StatusForbidden, "token not authorized for environment "+env.Slug)
		return
	}
	b, err := s.agentVault.CreateBundle(r.Context(), proj.ID, env.ID, req.FolderPath, req.Name, req.Description, req.DefaultAction, req.Rules, req.MCPPolicy)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "agent.bundle.create", "agent_bundle", b.ID, &proj.ID, map[string]any{"name": b.Name}, p.IPAddress)
	writeJSON(w, http.StatusCreated, b)
}

func (s *Server) handleUpdateAgentBundle(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name          string                     `json:"name"`
		Description   string                     `json:"description"`
		Env           string                     `json:"env"`
		FolderPath    string                     `json:"folder_path"`
		DefaultAction string                     `json:"default_action"`
		Rules         []store.AgentInjectionRule `json:"rules"`
		MCPPolicy     store.MCPPolicy            `json:"mcp_policy"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	env, err := s.vault.ResolveEnvironment(r.Context(), proj.ID, req.Env)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if !p.CanAccessEnv(env.Slug) {
		writeErr(w, http.StatusForbidden, "token not authorized for environment "+env.Slug)
		return
	}
	b, err := s.agentVault.UpdateBundle(r.Context(), proj.ID, r.PathValue("bundleId"), env.ID, req.FolderPath, req.Name, req.Description, req.DefaultAction, req.Rules, req.MCPPolicy)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "agent.bundle.update", "agent_bundle", b.ID, &proj.ID, map[string]any{"name": b.Name}, p.IPAddress)
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleDeleteAgentBundle(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	id := r.PathValue("bundleId")
	if err := s.agentVault.DeleteBundle(r.Context(), proj.ID, id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "agent.bundle.delete", "agent_bundle", id, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListAgentSessions(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	sessions, err := s.agentVault.ListSessions(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleCreateAgentSession(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		BundleID   string `json:"bundle_id"`
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sess, plain, err := s.agentVault.CreateSession(r.Context(), proj.ID, req.BundleID, req.Label, req.TTLMinutes, p.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "agent.session.create", "agent_session", sess.ID, &proj.ID, map[string]any{"label": sess.Label, "bundle_id": sess.BundleID}, p.IPAddress)
	writeJSON(w, http.StatusCreated, map[string]any{
		"session":       sess,
		"session_token": plain,
		"proxy_url":     "http://baoan:" + plain + "@localhost:" + s.cfg.AgentProxyPort,
	})
}

func (s *Server) handleRevokeAgentSession(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	sessID := r.PathValue("sessionId")
	if err := s.agentVault.RevokeSession(r.Context(), proj.ID, sessID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "agent.session.revoke", "agent_session", sessID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleListAgentEvents(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	events, err := s.agentVault.ListAuditEvents(r.Context(), proj.ID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// handleTestAgentProxy executes a live request through the running Baoan Agent Vault MITM proxy
// so users can verify secret injection, host-blocking, MCP filtering, and response redaction directly in the UI.
func (s *Server) handleTestAgentProxy(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "agent:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		SessionToken string `json:"session_token"`
		Method       string `json:"method"`
		TargetURL    string `json:"target_url"`
		Body         string `json:"body"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rs, err := s.agentVault.ResolveAgentToken(r.Context(), req.SessionToken)
	if err != nil || rs.Bundle.ProjectID != proj.ID {
		writeErr(w, http.StatusForbidden, "agent session token does not belong to this project or is invalid")
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if !strings.HasPrefix(req.TargetURL, "http://") && !strings.HasPrefix(req.TargetURL, "https://") {
		writeErr(w, http.StatusBadRequest, "target_url must start with http:// or https://")
		return
	}

	proxyURL, err := url.Parse("http://baoan:" + url.QueryEscape(req.SessionToken) + "@127.0.0.1:" + s.cfg.AgentProxyPort)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(s.agentVault.CA().RootCertPEM())

	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = bytes.NewBufferString(req.Body)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), req.Method, req.TargetURL, bodyReader)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Body != "" {
		outReq.Header.Set("Content-Type", "application/json")
	}

	start := time.Now()
	resp, err := client.Do(outReq)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"error":      err.Error(),
			"latency_ms": time.Since(start).Milliseconds(),
		})
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             resp.StatusCode >= 200 && resp.StatusCode < 300,
		"status_code":    resp.StatusCode,
		"redacted_count": resp.Header.Get("X-Baoan-Redacted"),
		"proxy_header":   resp.Header.Get("X-Baoan-Proxy"),
		"body":           string(respBody),
		"latency_ms":     time.Since(start).Milliseconds(),
	})
}
