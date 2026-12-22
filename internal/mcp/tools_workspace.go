package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) registerWorkspaceTools() {
	s.registerTool(toolDef{
		Name:        "get_overview",
		Description: "Return Baoan workspace health and aggregate counts (projects, secrets, syncs, agent sessions, open findings). Never exposes secret values.",
		Scope:       auth.MCPScopeRead,
		Handler:     s.toolGetOverview,
	})
	s.registerTool(toolDef{
		Name:        "list_projects",
		Description: "List Baoan projects accessible to this MCP token with environments, favorite flags, secret/sync counts, and open Secret Scanning alerts.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":          map[string]any{"type": "string", "description": "Optional search filter on name, slug, or description"},
				"favorites_only": map[string]any{"type": "boolean", "description": "Return only pinned favorite projects"},
				"alerts_only":    map[string]any{"type": "boolean", "description": "Return only projects with open Secret Scanning findings"},
			},
		},
		Handler: s.toolListProjects,
	})
	s.registerTool(toolDef{
		Name:        "create_project",
		Description: "Create a new Baoan project with configured default environments.",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"name"},
			"properties": map[string]any{
				"name":        map[string]any{"type": "string"},
				"slug":        map[string]any{"type": "string"},
				"description": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolCreateProject,
	})
	s.registerTool(toolDef{
		Name:        "update_project",
		Description: "Update a project's display name or description (requires project admin role).",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "name"},
			"properties": map[string]any{
				"project":     map[string]any{"type": "string", "description": "Project ID or slug"},
				"name":        map[string]any{"type": "string"},
				"description": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolUpdateProject,
	})
	s.registerTool(toolDef{
		Name:        "list_environments",
		Description: "List environments and their Coolify target mappings for a project.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListEnvironments,
	})
	s.registerTool(toolDef{
		Name:        "create_environment",
		Description: "Add a new environment (with optional Coolify targets) to a project.",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "name"},
			"properties": map[string]any{
				"project":         map[string]any{"type": "string", "description": "Project ID or slug"},
				"name":            map[string]any{"type": "string"},
				"slug":            map[string]any{"type": "string"},
				"coolify_targets": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			},
		},
		Handler: s.toolCreateEnvironment,
	})
	s.registerTool(toolDef{
		Name:        "update_environment",
		Description: "Rename an environment and/or configure its per-environment Coolify targets.",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env"},
			"properties": map[string]any{
				"project":         map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":             map[string]any{"type": "string", "description": "Environment ID or slug"},
				"name":            map[string]any{"type": "string"},
				"coolify_targets": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			},
		},
		Handler: s.toolUpdateEnvironment,
	})
	s.registerTool(toolDef{
		Name:        "delete_environment",
		Description: "Delete an environment from a project (requires project admin role).",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":     map[string]any{"type": "string", "description": "Environment ID or slug"},
			},
		},
		Handler: s.toolDeleteEnvironment,
	})
	s.registerTool(toolDef{
		Name:        "get_global_settings",
		Description: "Read global workspace settings including default environments applied to newly created projects.",
		Scope:       auth.MCPScopeRead,
		Handler:     s.toolGetGlobalSettings,
	})
	s.registerTool(toolDef{
		Name:        "update_global_settings",
		Description: "Update global default environments for newly created projects (requires org owner or admin role).",
		Scope:       auth.MCPScopeProjectsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"default_environments"},
			"properties": map[string]any{
				"default_environments": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name": map[string]any{"type": "string"},
							"slug": map[string]any{"type": "string"},
						},
					},
				},
			},
		},
		Handler: s.toolUpdateGlobalSettings,
	})
	s.registerTool(toolDef{
		Name:        "get_smtp_status",
		Description: "Read sanitized SMTP and email alerting settings (never exposes SMTP password; requires org owner or admin role).",
		Scope:       auth.MCPScopeRead,
		Handler:     s.toolGetSMTPStatus,
	})
}

func (s *Server) toolGetOverview(ctx context.Context, p *auth.MCPPrincipal, _ json.RawMessage) (any, error) {
	projects, err := s.accessibleProjects(ctx, p)
	if err != nil {
		return nil, err
	}
	var totalSecrets, totalSyncs, openFindings int
	for _, proj := range projects {
		totalSecrets += proj.SecretCount
		totalSyncs += proj.SyncCount
		openFindings += proj.FindingCount
	}
	proxyPort := "8443"
	if s.cfg != nil && s.cfg.AgentProxyPort != "" {
		proxyPort = s.cfg.AgentProxyPort
	}
	return map[string]any{
		"projects":             len(projects),
		"secrets":              totalSecrets,
		"syncs":                totalSyncs,
		"open_findings":        openFindings,
		"agent_proxy_port":     proxyPort,
		"mcp_token_name":       p.TokenName,
		"mcp_scopes":           p.Scopes,
		"mcp_allowed_hosts":    p.AllowedHosts,
		"zero_secret_read_mcp": true,
	}, nil
}

func (s *Server) accessibleProjects(ctx context.Context, p *auth.MCPPrincipal) ([]store.Project, error) {
	all, err := s.vault.ListProjects(ctx, p.UserID, p.UserRole)
	if err != nil {
		return nil, err
	}
	if len(p.ProjectIDs) == 0 {
		return all, nil
	}
	out := make([]store.Project, 0, len(all))
	for _, proj := range all {
		if p.CanAccessProjectID(proj.ID) {
			out = append(out, proj)
		}
	}
	return out, nil
}

func (s *Server) toolListProjects(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Query         string `json:"query"`
		FavoritesOnly bool   `json:"favorites_only"`
		AlertsOnly    bool   `json:"alerts_only"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	all, err := s.accessibleProjects(ctx, p)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(args.Query))
	filtered := make([]store.Project, 0, len(all))
	for _, proj := range all {
		if args.FavoritesOnly && !proj.IsFavorite {
			continue
		}
		if args.AlertsOnly && proj.FindingCount <= 0 {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(proj.Name), q) &&
			!strings.Contains(strings.ToLower(proj.Slug), q) &&
			!strings.Contains(strings.ToLower(proj.Description), q) {
			continue
		}
		filtered = append(filtered, proj)
	}
	return map[string]any{"projects": filtered, "total": len(filtered)}, nil
}

func (s *Server) toolCreateProject(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if len(p.ProjectIDs) > 0 {
		return nil, errors.New("project-restricted MCP tokens cannot create new projects")
	}
	var args struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.vault.CreateProject(ctx, args.Name, args.Slug, args.Description, p.UserID)
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "project.create", "project", proj.ID, &proj.ID, map[string]any{"slug": proj.Slug, "via": "mcp"}, p.IPAddress)
	return proj, nil
}

func (s *Server) toolUpdateProject(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project     string `json:"project"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeProjectsWrite, "admin")
	if err != nil {
		return nil, err
	}
	updated, err := s.vault.UpdateProject(ctx, proj.ID, args.Name, args.Description)
	if err != nil {
		return nil, err
	}
	updated.ProjectRole = proj.ProjectRole
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "project.update", "project", proj.ID, &proj.ID, map[string]any{"name": updated.Name, "via": "mcp"}, p.IPAddress)
	return updated, nil
}

func (s *Server) toolListEnvironments(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	envs, err := s.vault.ListEnvironments(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "environments": envs}, nil
}

func (s *Server) toolCreateEnvironment(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project        string                   `json:"project"`
		Name           string                   `json:"name"`
		Slug           string                   `json:"slug"`
		CoolifyTargets []store.CoolifyEnvTarget `json:"coolify_targets"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeProjectsWrite, "editor")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.CreateEnvironmentWithTargets(ctx, proj.ID, args.Name, args.Slug, args.CoolifyTargets)
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "environment.create", "environment", env.ID, &proj.ID, map[string]any{"slug": env.Slug, "via": "mcp"}, p.IPAddress)
	return env, nil
}

func (s *Server) toolUpdateEnvironment(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project        string                    `json:"project"`
		Env            string                    `json:"env"`
		Name           *string                   `json:"name"`
		CoolifyTargets *[]store.CoolifyEnvTarget `json:"coolify_targets"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Name == nil && args.CoolifyTargets == nil {
		return nil, errors.New("name or coolify_targets is required")
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeProjectsWrite, "admin")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	updated, err := s.vault.UpdateEnvironmentSettings(ctx, proj.ID, env.ID, args.Name, args.CoolifyTargets)
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "environment.update", "environment", updated.ID, &proj.ID, map[string]any{"name": updated.Name, "coolify_targets": len(updated.CoolifyTargets), "via": "mcp"}, p.IPAddress)
	return updated, nil
}

func (s *Server) toolDeleteEnvironment(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project string `json:"project"`
		Env     string `json:"env"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeProjectsWrite, "admin")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	if err := s.vault.DeleteEnvironment(ctx, proj.ID, env.ID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "environment.delete", "environment", env.ID, &proj.ID, map[string]any{"slug": env.Slug, "via": "mcp"}, p.IPAddress)
	return map[string]any{"deleted": true, "env": env.Slug}, nil
}

func (s *Server) toolGetGlobalSettings(ctx context.Context, _ *auth.MCPPrincipal, _ json.RawMessage) (any, error) {
	return s.vault.GetGlobalSettings(ctx)
}

func (s *Server) toolUpdateGlobalSettings(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if !auth.IsOrgAdmin(p.UserRole) {
		return nil, errors.New("organization owner or admin role required to update global settings")
	}
	var args struct {
		DefaultEnvironments []store.DefaultEnvironmentSpec `json:"default_environments"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	cfg, err := s.vault.UpdateGlobalSettings(ctx, args.DefaultEnvironments)
	if err != nil {
		return nil, err
	}
	slugs := make([]string, 0, len(cfg.DefaultEnvironments))
	for _, e := range cfg.DefaultEnvironments {
		slugs = append(slugs, e.Slug)
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "settings.global.update", "global_settings", "default", nil, map[string]any{"default_environments": slugs, "via": "mcp"}, p.IPAddress)
	return cfg, nil
}

func (s *Server) toolGetSMTPStatus(ctx context.Context, p *auth.MCPPrincipal, _ json.RawMessage) (any, error) {
	if !auth.IsOrgAdmin(p.UserRole) {
		return nil, errors.New("organization owner or admin role required to view SMTP settings")
	}
	if s.mailer == nil {
		return map[string]any{"enabled": false, "source": "unconfigured"}, nil
	}
	return s.mailer.GetSettings(ctx)
}
