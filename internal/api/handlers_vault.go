package api

import (
	"net/http"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func (s *Server) handleGetGlobalSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUserSession(w, r, "user session required to view global settings"); !ok {
		return
	}
	cfg, err := s.vault.GetGlobalSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpdateGlobalSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to update global settings")
	if !ok {
		return
	}
	var req struct {
		DefaultEnvironments []store.DefaultEnvironmentSpec `json:"default_environments"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cfg, err := s.vault.UpdateGlobalSettings(r.Context(), req.DefaultEnvironments)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	slugs := make([]string, 0, len(cfg.DefaultEnvironments))
	for _, e := range cfg.DefaultEnvironments {
		slugs = append(slugs, e.Slug)
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "settings.global.update", "global_settings", "default", nil, map[string]any{
		"default_environments": slugs,
		"count":                len(slugs),
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type == "service_token" {
		projects, err := s.vault.ListProjectsForToken(r.Context(), p.TokenProjectID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, projects)
		return
	}
	projects, err := s.vault.ListProjects(r.Context(), p.UserID, p.Role)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, projects)
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can create projects")
		return
	}
	var req struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	proj, err := s.vault.CreateProject(r.Context(), req.Name, req.Slug, req.Description, p.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "project.create", "project", proj.ID, &proj.ID, map[string]any{"slug": proj.Slug}, p.IPAddress)
	writeJSON(w, http.StatusCreated, proj)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, proj)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only users can update project settings")
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	updated, err := s.vault.UpdateProject(r.Context(), proj.ID, req.Name, req.Description)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated.ProjectRole = proj.ProjectRole
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "project.update", "project", proj.ID, &proj.ID, map[string]any{"name": updated.Name}, p.IPAddress)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "owner")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only users can delete projects")
		return
	}
	if err := s.vault.DeleteProject(r.Context(), proj.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "project.delete", "project", proj.ID, nil, map[string]any{"slug": proj.Slug}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleFavoriteProject(w http.ResponseWriter, r *http.Request) {
	s.handleSetProjectFavorite(w, r, true)
}

func (s *Server) handleUnfavoriteProject(w http.ResponseWriter, r *http.Request) {
	s.handleSetProjectFavorite(w, r, false)
}

func (s *Server) handleSetProjectFavorite(w http.ResponseWriter, r *http.Request, favorite bool) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can favorite projects")
		return
	}
	if err := s.vault.SetProjectFavorite(r.Context(), p.UserID, proj.ID, favorite); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project_id": proj.ID, "is_favorite": favorite})
}

func (s *Server) handleCreateEnvironment(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type == "service_token" && !p.CanAccessEnv("*") {
		writeErr(w, http.StatusForbidden, "environment-restricted tokens cannot create environments")
		return
	}
	var req struct {
		Name           string                   `json:"name"`
		Slug           string                   `json:"slug"`
		CoolifyTargets []store.CoolifyEnvTarget `json:"coolify_targets"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	env, err := s.vault.CreateEnvironmentWithTargets(r.Context(), proj.ID, req.Name, req.Slug, req.CoolifyTargets)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "environment.create", "environment", env.ID, &proj.ID, map[string]any{"slug": env.Slug, "coolify_targets": len(env.CoolifyTargets)}, p.IPAddress)
	writeJSON(w, http.StatusCreated, env)
}

func (s *Server) handleUpdateEnvironment(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	envID := r.PathValue("envId")
	curEnv, err := s.vault.ResolveEnvironment(r.Context(), proj.ID, envID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "environment not found")
		return
	}
	if !p.CanAccessEnv(curEnv.Slug) {
		writeErr(w, http.StatusForbidden, "token not authorized for environment "+curEnv.Slug)
		return
	}
	var req struct {
		Name           *string                   `json:"name"`
		CoolifyTargets *[]store.CoolifyEnvTarget `json:"coolify_targets"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == nil && req.CoolifyTargets == nil {
		writeErr(w, http.StatusBadRequest, "name or coolify_targets is required")
		return
	}
	env, err := s.vault.UpdateEnvironmentSettings(r.Context(), proj.ID, curEnv.ID, req.Name, req.CoolifyTargets)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "environment.update", "environment", env.ID, &proj.ID, map[string]any{
		"name":            env.Name,
		"coolify_targets": len(env.CoolifyTargets),
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleDeleteEnvironment(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	envID := r.PathValue("envId")
	if err := s.vault.DeleteEnvironment(r.Context(), proj.ID, envID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "environment.delete", "environment", envID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleCopySecrets(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		SourceEnv  string   `json:"source_env"`
		TargetEnv  string   `json:"target_env"`
		FolderPath string   `json:"folder_path"`
		Keys       []string `json:"keys"`
		Overwrite  bool     `json:"overwrite"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	srcEnv, err := s.vault.ResolveEnvironment(r.Context(), proj.ID, req.SourceEnv)
	if err != nil {
		writeErr(w, http.StatusNotFound, "source environment not found")
		return
	}
	dstEnv, err := s.vault.ResolveEnvironment(r.Context(), proj.ID, req.TargetEnv)
	if err != nil {
		writeErr(w, http.StatusNotFound, "target environment not found")
		return
	}
	if !p.CanAccessEnv(srcEnv.Slug) || !p.CanAccessEnv(dstEnv.Slug) {
		writeErr(w, http.StatusForbidden, "token not authorized for source or target environment")
		return
	}
	copied, skipped, err := s.vault.CopySecrets(r.Context(), proj.ID, srcEnv.ID, dstEnv.ID, req.FolderPath, req.Keys, req.Overwrite, p.ActorLabel())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.copy", "environment", dstEnv.ID, &proj.ID, map[string]any{
		"source_env": srcEnv.Slug,
		"target_env": dstEnv.Slug,
		"copied":     copied,
		"skipped":    skipped,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]int{"copied": copied, "skipped": skipped})
}

func normalizeSecretReadReason(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reveal", "copy", "edit":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "api"
	}
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, r.URL.Query().Get("env"), "development")
	if !ok {
		return
	}
	folder := r.URL.Query().Get("folder")
	if folder == "" {
		folder = "*"
	}
	includeValues := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("include_values"))) != "false"
	scopeFilter := ""
	if rawScope := strings.TrimSpace(r.URL.Query().Get("scope")); rawScope != "" {
		normScope, err := vault.NormalizeSyncSecretScope(rawScope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		scopeFilter = normScope
	}
	secrets, err := s.vault.ListSecretsWithValues(r.Context(), proj.ID, env.ID, folder, includeValues)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scopeFilter != "" && scopeFilter != vault.SyncScopeAll {
		filtered := make([]store.Secret, 0, len(secrets))
		for _, sec := range secrets {
			if vault.MatchesSyncSecretScope(sec.UsageScope, scopeFilter) {
				filtered = append(filtered, sec)
			}
		}
		secrets = filtered
	}
	if includeValues && len(secrets) > 0 {
		meta := map[string]any{
			"env":    env.Slug,
			"folder": folder,
			"count":  len(secrets),
		}
		if scopeFilter != "" && scopeFilter != vault.SyncScopeAll {
			meta["scope"] = scopeFilter
		}
		s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.read.bulk", "environment", env.ID, &proj.ID, meta, p.IPAddress)
	}
	writeJSON(w, http.StatusOK, secrets)
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	secID := r.PathValue("secretId")
	if !s.resolveSecretEnvAccess(r.Context(), w, proj.ID, p, secID) {
		return
	}
	sec, envSlug, err := s.vault.GetSecret(r.Context(), proj.ID, secID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	reason := normalizeSecretReadReason(r.URL.Query().Get("reason"))
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.read", "secret", sec.ID, &proj.ID, map[string]any{
		"env":    envSlug,
		"folder": sec.FolderPath,
		"key":    sec.Key,
		"reason": reason,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, sec)
}

func (s *Server) handleUpsertSecret(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Env         string `json:"env"`
		FolderPath  string `json:"folder_path"`
		Key         string `json:"key"`
		Value       string `json:"value"`
		Description string `json:"description"`
		UsageScope  string `json:"usage_scope"`
		Comment     string `json:"comment"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, req.Env, "development")
	if !ok {
		return
	}
	sec, err := s.vault.UpsertSecretWithScope(r.Context(), proj.ID, env.ID, req.FolderPath, req.Key, req.Value, req.Description, req.UsageScope, req.Comment, p.ActorLabel())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.upsert", "secret", sec.ID, &proj.ID, map[string]any{
		"env":         env.Slug,
		"folder":      sec.FolderPath,
		"key":         sec.Key,
		"usage_scope": sec.UsageScope,
		"version":     sec.CurrentVersion,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, sec)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	secID := r.PathValue("secretId")
	if !s.resolveSecretEnvAccess(r.Context(), w, proj.ID, p, secID) {
		return
	}
	key, envSlug, _ := s.vault.GetSecretMeta(r.Context(), proj.ID, secID)
	if err := s.vault.DeleteSecret(r.Context(), proj.ID, secID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	meta := map[string]any{}
	if key != "" {
		meta["key"] = key
	}
	if envSlug != "" {
		meta["env"] = envSlug
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.delete", "secret", secID, &proj.ID, meta, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListSecretVersions(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	secID := r.PathValue("secretId")
	if !s.resolveSecretEnvAccess(r.Context(), w, proj.ID, p, secID) {
		return
	}
	key, envSlug, _ := s.vault.GetSecretMeta(r.Context(), proj.ID, secID)
	versions, err := s.vault.ListSecretVersions(r.Context(), proj.ID, secID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.versions.read", "secret", secID, &proj.ID, map[string]any{
		"env":   envSlug,
		"key":   key,
		"count": len(versions),
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, versions)
}

func (s *Server) handleRollbackSecret(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	secID := r.PathValue("secretId")
	if !s.resolveSecretEnvAccess(r.Context(), w, proj.ID, p, secID) {
		return
	}
	var req struct {
		Version int `json:"version"`
	}
	if err := decodeJSON(w, r, &req); err != nil || req.Version <= 0 {
		writeErr(w, http.StatusBadRequest, "valid version is required")
		return
	}
	_, envSlug, _ := s.vault.GetSecretMeta(r.Context(), proj.ID, secID)
	sec, err := s.vault.RollbackSecret(r.Context(), proj.ID, secID, req.Version, p.ActorLabel())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.rollback", "secret", sec.ID, &proj.ID, map[string]any{
		"env":            envSlug,
		"key":            sec.Key,
		"target_version": req.Version,
		"new_version":    sec.CurrentVersion,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, sec)
}

func (s *Server) handleImportSecrets(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:write", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Env        string `json:"env"`
		FolderPath string `json:"folder_path"`
		Format     string `json:"format"` // auto | dotenv | json | infisical
		Content    string `json:"content"`
		UsageScope string `json:"usage_scope"` // optional: runtime | build | both
	}
	if err := decodeJSONLimit(w, r, &req, largeMaxBodyBytes); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	usageScope := ""
	if strings.TrimSpace(req.UsageScope) != "" {
		norm, err := vault.NormalizeSecretUsageScope(req.UsageScope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		usageScope = norm
	}
	env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, req.Env, "development")
	if !ok {
		return
	}
	parsed, err := vault.ParseImport(req.Content, req.Format)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	imported := 0
	for k, v := range parsed {
		if _, err := s.vault.UpsertSecretWithScope(r.Context(), proj.ID, env.ID, req.FolderPath, k, v, "", usageScope, "Bulk import", p.ActorLabel()); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		imported++
	}
	meta := map[string]any{"count": imported, "env": env.Slug}
	if usageScope != "" {
		meta["usage_scope"] = usageScope
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.import", "environment", env.ID, &proj.ID, meta, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]int{"imported": imported})
}

func (s *Server) handleExportSecrets(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "secrets:read", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	env, ok := s.resolveEnvAccess(r.Context(), w, proj.ID, p, r.URL.Query().Get("env"), "development")
	if !ok {
		return
	}
	folder := r.URL.Query().Get("folder")
	if folder == "" {
		folder = "*"
	}
	format := r.URL.Query().Get("format")
	scopeFilter := ""
	if rawScope := strings.TrimSpace(r.URL.Query().Get("scope")); rawScope != "" {
		normScope, err := vault.NormalizeSyncSecretScope(rawScope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		scopeFilter = normScope
	}
	secrets, err := s.vault.ListSecrets(r.Context(), proj.ID, env.ID, folder)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scopeFilter != "" && scopeFilter != vault.SyncScopeAll {
		filtered := make([]store.Secret, 0, len(secrets))
		for _, sec := range secrets {
			if vault.MatchesSyncSecretScope(sec.UsageScope, scopeFilter) {
				filtered = append(filtered, sec)
			}
		}
		secrets = filtered
	}
	out, contentType, err := vault.FormatExport(secrets, format)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	exportMeta := map[string]any{"env": env.Slug, "format": format, "count": len(secrets)}
	if scopeFilter != "" && scopeFilter != vault.SyncScopeAll {
		exportMeta["scope"] = scopeFilter
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "secret.export", "environment", env.ID, &proj.ID, exportMeta, p.IPAddress)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out))
}

func (s *Server) handleListServiceTokens(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can manage service tokens")
		return
	}
	tokens, err := s.auth.ListServiceTokens(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateServiceToken(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can create service tokens")
		return
	}
	var req struct {
		Name             string   `json:"name"`
		Scopes           []string `json:"scopes"`
		EnvironmentSlugs []string `json:"environment_slugs"`
		TTLDays          int      `json:"ttl_days"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tok, plain, err := s.auth.CreateServiceToken(r.Context(), proj.ID, req.Name, req.Scopes, req.EnvironmentSlugs, req.TTLDays, p.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "token.create", "service_token", tok.ID, &proj.ID, map[string]any{"name": tok.Name, "scopes": tok.Scopes}, p.IPAddress)
	writeJSON(w, http.StatusCreated, map[string]any{"token_meta": tok, "plaintext_token": plain})
}

func (s *Server) handleRevokeServiceToken(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can revoke service tokens")
		return
	}
	tokenID := r.PathValue("tokenId")
	if err := s.auth.RevokeServiceToken(r.Context(), proj.ID, tokenID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "token.revoke", "service_token", tokenID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
