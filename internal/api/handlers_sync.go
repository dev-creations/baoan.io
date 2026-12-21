package api

import "net/http"

func (s *Server) handleListSyncProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sync.ListProviders())
}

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
		Config   map[string]any `json:"config"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	conn, err := s.sync.CreateConnection(r.Context(), proj.ID, req.Name, req.Provider, req.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.connection.create", "sync_connection", conn.ID, &proj.ID, map[string]any{"provider": conn.Provider, "name": conn.Name}, p.IPAddress)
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
		writeErr(w, http.StatusInternalServerError, err.Error())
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
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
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
	sy, err := s.sync.CreateSync(r.Context(), proj.ID, env.ID, req.FolderPath, req.ConnectionID, req.Name, req.TargetConfig, req.AutoSync, req.DeleteRemoved)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.create", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": env.Slug}, p.IPAddress)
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
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
		Enabled       *bool          `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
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
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sy, err := s.sync.UpdateSync(r.Context(), proj.ID, r.PathValue("syncId"), env.ID, req.FolderPath, req.ConnectionID, req.Name, req.TargetConfig, req.AutoSync, req.DeleteRemoved, enabled)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sync.update", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": env.Slug, "enabled": sy.Enabled}, p.IPAddress)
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
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "syncs:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	diff, known, err := s.sync.DiffSync(r.Context(), proj.ID, r.PathValue("syncId"))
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
	run, runErr := s.sync.RunSyncForProject(r.Context(), proj.ID, syncID, "manual")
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
