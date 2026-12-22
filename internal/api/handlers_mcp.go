package api

import (
	"net/http"

	"github.com/dev-creations/baoan.io/internal/auth"
)

func (s *Server) handleListMCPTokens(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "user session required to list MCP tokens")
	if !ok {
		return
	}
	tokens, err := s.auth.ListMCPTokens(r.Context(), p.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateMCPToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "user session required to create MCP tokens")
	if !ok {
		return
	}
	var req struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ProjectIDs    []string `json:"project_ids"`
		AllowedHosts  []string `json:"allowed_hosts"`
		TTLDays       int      `json:"ttl_days"`
		MaxTTLDays    int      `json:"max_ttl_days"`
		SlidingWindow *bool    `json:"sliding_window"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Verify the user actually has access to every explicitly requested project ID.
	for _, pid := range req.ProjectIDs {
		role, err := s.auth.GetProjectRole(r.Context(), pid, p.UserID, p.Role)
		if err != nil || !auth.RoleSatisfies(role, "viewer") {
			writeErr(w, http.StatusForbidden, "cannot bind MCP token to a project you do not have access to")
			return
		}
	}
	sliding := req.TTLDays > 0
	if req.SlidingWindow != nil {
		sliding = *req.SlidingWindow
	}
	tok, plain, err := s.auth.CreateMCPTokenWithOptions(r.Context(), p.UserID, req.Name, req.Scopes, req.ProjectIDs, req.AllowedHosts, req.TTLDays, sliding, req.MaxTTLDays)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "mcp.token.create", "mcp_token", tok.ID, nil, map[string]any{
		"name":           tok.Name,
		"scopes":         tok.Scopes,
		"project_count":  len(tok.ProjectIDs),
		"allowed_hosts":  tok.AllowedHosts,
		"sliding_window": tok.SlidingWindow,
	}, p.IPAddress)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token_meta":      tok,
		"plaintext_token": plain,
	})
}

func (s *Server) handleRevokeMCPToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "user session required to revoke MCP tokens")
	if !ok {
		return
	}
	tokenID := r.PathValue("tokenId")
	if err := s.auth.RevokeMCPToken(r.Context(), p.UserID, tokenID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "mcp.token.revoke", "mcp_token", tokenID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
