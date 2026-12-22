package api

import (
	"net/http"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) handleListSyncProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sync.ListProviders())
}

// Organization-wide sync connections (reusable across all projects, managed by org owners/admins)

func (s *Server) handleListOrgSyncConnections(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to manage organization sync connections"); !ok {
		return
	}
	conns, err := s.sync.ListConnections(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, conns)
}

func (s *Server) handleCreateOrgSyncConnection(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to manage organization sync connections")
	if !ok {
		return
	}
	var req struct {
		Name     string         `json:"name"`
		Provider string         `json:"provider"`
		Config   map[string]any `json:"config"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	conn, err := s.sync.CreateConnection(r.Context(), "", req.Name, req.Provider, req.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.create", "sync_connection", conn.ID, nil, map[string]any{"provider": conn.Provider, "name": conn.Name, "scope": "organization"}, p.IPAddress)
	writeJSON(w, http.StatusCreated, conn)
}

func (s *Server) handleUpdateOrgSyncConnection(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to manage organization sync connections")
	if !ok {
		return
	}
	var req struct {
		Name   string         `json:"name"`
		Config map[string]any `json:"config"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	conn, err := s.sync.UpdateConnection(r.Context(), "", r.PathValue("connId"), req.Name, req.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.update", "sync_connection", conn.ID, nil, map[string]any{"name": conn.Name, "scope": "organization"}, p.IPAddress)
	writeJSON(w, http.StatusOK, conn)
}

func (s *Server) handleDeleteOrgSyncConnection(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to manage organization sync connections")
	if !ok {
		return
	}
	connID := r.PathValue("connId")
	if err := s.sync.DeleteConnection(r.Context(), "", connID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.delete", "sync_connection", connID, nil, map[string]any{"scope": "organization"}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// Project-scoped sync connections (lists both project and org-wide connections; mutates only project connections unless org admin explicitly requests scope="organization" on create)

func (s *Server) handleListSyncConnections(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	conns, err := s.sync.ListConnections(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, conns)
}

func (s *Server) handleCreateSyncConnection(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name     string         `json:"name"`
		Provider string         `json:"provider"`
		Scope    string         `json:"scope"` // "project" (default) | "organization"
		Config   map[string]any `json:"config"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	targetProjectID := proj.ID
	var auditProjectID *string = &proj.ID
	switch scope {
	case "", "project":
		scope = "project"
	case "organization":
		if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
			writeErr(w, http.StatusForbidden, "organization owner or admin role required to create an organization-wide connection")
			return
		}
		targetProjectID = ""
		auditProjectID = nil
	default:
		writeErr(w, http.StatusBadRequest, "invalid connection scope (expected project or organization)")
		return
	}

	conn, err := s.sync.CreateConnection(r.Context(), targetProjectID, req.Name, req.Provider, req.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.create", "sync_connection", conn.ID, auditProjectID, map[string]any{"provider": conn.Provider, "name": conn.Name, "scope": scope}, p.IPAddress)
	writeJSON(w, http.StatusCreated, conn)
}

func (s *Server) handleUpdateSyncConnection(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name   string         `json:"name"`
		Config map[string]any `json:"config"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	conn, err := s.sync.UpdateConnection(r.Context(), proj.ID, r.PathValue("connId"), req.Name, req.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.update", "sync_connection", conn.ID, &proj.ID, map[string]any{"name": conn.Name}, p.IPAddress)
	writeJSON(w, http.StatusOK, conn)
}

func (s *Server) handleDeleteSyncConnection(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	connID := r.PathValue("connId")
	if err := s.sync.DeleteConnection(r.Context(), proj.ID, connID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.delete", "sync_connection", connID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListSyncs(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	syncs, err := s.sync.ListSyncs(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, syncs)
}

func (s *Server) handleCreateSync(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name          string         `json:"name"`
		Env           string         `json:"env"`
		FolderPath    string         `json:"folder_path"`
		ConnectionID  string         `json:"connection_id"`
		TargetConfig  map[string]any `json:"target_config"`
		SecretScope   string         `json:"secret_scope"`
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var envID, envSlug string
	if strings.TrimSpace(req.Env) == "*" {
		if !p.CanAccessEnv("*") {
			writeErr(w, http.StatusForbidden, "environment-restricted tokens cannot create all-environments syncs")
			return
		}
		envSlug = "*"
	} else {
		env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, req.Env, "")
		if !ok {
			return
		}
		envID = env.ID
		envSlug = env.Slug
	}
	sy, err := s.sync.CreateSync(r.Context(), proj.ID, envID, req.FolderPath, req.ConnectionID, req.Name, req.SecretScope, req.TargetConfig, req.AutoSync, req.DeleteRemoved)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if sy.EnvironmentSlug == "" {
		sy.EnvironmentSlug = envSlug
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.create", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": envSlug, "secret_scope": sy.SecretScope}, p.IPAddress)
	writeJSON(w, http.StatusCreated, sy)
}

func (s *Server) handleUpdateSync(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name          string         `json:"name"`
		Env           string         `json:"env"`
		FolderPath    string         `json:"folder_path"`
		ConnectionID  string         `json:"connection_id"`
		TargetConfig  map[string]any `json:"target_config"`
		SecretScope   string         `json:"secret_scope"`
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
		Enabled       *bool          `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var envID, envSlug string
	if strings.TrimSpace(req.Env) == "*" {
		if !p.CanAccessEnv("*") {
			writeErr(w, http.StatusForbidden, "environment-restricted tokens cannot update all-environments syncs")
			return
		}
		envSlug = "*"
	} else {
		env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, req.Env, "")
		if !ok {
			return
		}
		envID = env.ID
		envSlug = env.Slug
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sy, err := s.sync.UpdateSync(r.Context(), proj.ID, r.PathValue("syncId"), envID, req.FolderPath, req.ConnectionID, req.Name, req.SecretScope, req.TargetConfig, req.AutoSync, req.DeleteRemoved, enabled)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if sy.EnvironmentSlug == "" {
		sy.EnvironmentSlug = envSlug
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.update", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": envSlug, "secret_scope": sy.SecretScope, "enabled": sy.Enabled}, p.IPAddress)
	writeJSON(w, http.StatusOK, sy)
}

func (s *Server) handleDeleteSync(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	syncID := r.PathValue("syncId")
	if err := s.sync.DeleteSync(r.Context(), proj.ID, syncID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.delete", "secret_sync", syncID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleDiffSync(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	syncID := r.PathValue("syncId")
	if p.Type == "service_token" {
		envSlug, err := s.sync.GetSyncEnvSlug(r.Context(), proj.ID, syncID)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if !p.CanAccessEnv(envSlug) {
			writeErr(w, http.StatusForbidden, "token not authorized for sync environment "+envSlug)
			return
		}
	}
	syncCtx := r.Context()
	if p.Type == "service_token" && !p.HasScope("secrets:read") {
		syncCtx = store.WithProjectWorkerActor(syncCtx, proj.ID)
	}
	diff, known, err := s.sync.DiffSync(syncCtx, proj.ID, syncID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"diff": diff, "remote_known": known})
}

func (s *Server) handleRunSync(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	syncID := r.PathValue("syncId")
	if p.Type == "service_token" {
		envSlug, err := s.sync.GetSyncEnvSlug(r.Context(), proj.ID, syncID)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if !p.CanAccessEnv(envSlug) {
			writeErr(w, http.StatusForbidden, "token not authorized for sync environment "+envSlug)
			return
		}
	}
	syncCtx := r.Context()
	if p.Type == "service_token" && !p.HasScope("secrets:read") {
		syncCtx = store.WithProjectWorkerActor(syncCtx, proj.ID)
	}
	run, runErr := s.sync.RunSyncForProject(syncCtx, proj.ID, syncID, "manual")
	if run == nil {
		writeErr(w, http.StatusNotFound, runErr.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.run", "secret_sync", syncID, &proj.ID, map[string]any{"status": run.Status}, p.IPAddress)
	if runErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"run": run, "error": runErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleListSyncRuns(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	runs, err := s.sync.ListSyncRuns(r.Context(), proj.ID, r.PathValue("syncId"), 25)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, runs)
}
