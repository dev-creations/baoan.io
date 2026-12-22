package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) registerSyncTools() {
	s.registerTool(toolDef{
		Name:        "list_sync_providers",
		Description: "List all supported Baoan sync providers (coolify, gitlab_ci, github_actions, cloudflare_workers, vercel, kubernetes, webhook, dotenv) and their required connection/target fields.",
		Scope:       auth.MCPScopeRead,
		Handler:     s.toolListSyncProviders,
	})
	s.registerTool(toolDef{
		Name:        "list_sync_connections",
		Description: "List saved sync connections accessible to a project (or organization-wide when project is omitted). Credentials are always redacted.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Optional project ID or slug (omit for organization connections)"},
			},
		},
		Handler: s.toolListSyncConnections,
	})
	s.registerTool(toolDef{
		Name:        "create_sync_connection",
		Description: "Create a project-scoped or organization-wide sync connection (enforces the MCP token's allowed_hosts policy when configured).",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"name", "provider", "config"},
			"properties": map[string]any{
				"project":  map[string]any{"type": "string", "description": "Project ID or slug (omit or set scope='organization' for org connection)"},
				"scope":    map[string]any{"type": "string", "enum": []string{"project", "organization"}},
				"name":     map[string]any{"type": "string"},
				"provider": map[string]any{"type": "string"},
				"config":   map[string]any{"type": "object", "description": "Provider connection fields (see list_sync_providers)"},
			},
		},
		Handler: s.toolCreateSyncConnection,
	})
	s.registerTool(toolDef{
		Name:        "delete_sync_connection",
		Description: "Delete a sync connection (and any syncs attached to it).",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"connection_id"},
			"properties": map[string]any{
				"project":       map[string]any{"type": "string", "description": "Project ID or slug (omit for organization-wide connection)"},
				"connection_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolDeleteSyncConnection,
	})
	s.registerTool(toolDef{
		Name:        "list_syncs",
		Description: "List all secret sync configurations for a project including provider, environment, secret_scope, and last status/error.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListSyncs,
	})
	s.registerTool(toolDef{
		Name:        "create_sync",
		Description: "Create a new secret sync (supports secret_scope: all | runtime | build, auto_sync, delete_removed, and Coolify '*' multi-env syncs).",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "name", "env", "connection_id"},
			"properties": map[string]any{
				"project":        map[string]any{"type": "string", "description": "Project ID or slug"},
				"name":           map[string]any{"type": "string"},
				"env":            map[string]any{"type": "string", "description": "Environment slug or '*' (Coolify multi-env)"},
				"folder_path":    map[string]any{"type": "string", "description": "Optional folder path (default '*')"},
				"connection_id":  map[string]any{"type": "string"},
				"secret_scope":   map[string]any{"type": "string", "enum": []string{"all", "runtime", "build"}},
				"target_config":  map[string]any{"type": "object"},
				"auto_sync":      map[string]any{"type": "boolean"},
				"delete_removed": map[string]any{"type": "boolean"},
			},
		},
		Handler: s.toolCreateSync,
	})
	s.registerTool(toolDef{
		Name:        "update_sync",
		Description: "Update an existing secret sync configuration (name, env, secret_scope, target_config, enabled, auto_sync, delete_removed).",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "sync_id", "name", "env", "connection_id"},
			"properties": map[string]any{
				"project":        map[string]any{"type": "string", "description": "Project ID or slug"},
				"sync_id":        map[string]any{"type": "string"},
				"name":           map[string]any{"type": "string"},
				"env":            map[string]any{"type": "string"},
				"folder_path":    map[string]any{"type": "string"},
				"connection_id":  map[string]any{"type": "string"},
				"secret_scope":   map[string]any{"type": "string", "enum": []string{"all", "runtime", "build"}},
				"target_config":  map[string]any{"type": "object"},
				"auto_sync":      map[string]any{"type": "boolean"},
				"delete_removed": map[string]any{"type": "boolean"},
				"enabled":        map[string]any{"type": "boolean"},
			},
		},
		Handler: s.toolUpdateSync,
	})
	s.registerTool(toolDef{
		Name:        "delete_sync",
		Description: "Delete a secret sync from a project.",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "sync_id"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"sync_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolDeleteSync,
	})
	s.registerTool(toolDef{
		Name:        "diff_sync",
		Description: "Preview a dry-run diff (key names only: added, updated, deleted, unchanged) between Baoan and the remote sync target.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "sync_id"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"sync_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolDiffSync,
	})
	s.registerTool(toolDef{
		Name:        "run_sync",
		Description: "Execute a secret sync immediately and return the run summary.",
		Scope:       auth.MCPScopeSyncsManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "sync_id"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"sync_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolRunSync,
	})
	s.registerTool(toolDef{
		Name:        "list_sync_runs",
		Description: "Inspect recent sync execution history, counts, and error messages for troubleshooting.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "sync_id"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"sync_id": map[string]any{"type": "string"},
				"limit":   map[string]any{"type": "integer", "description": "Max runs to return (default 20, max 100)"},
			},
		},
		Handler: s.toolListSyncRuns,
	})
}

func (s *Server) requireSyncService() error {
	if s.sync == nil {
		return errors.New("sync service is not enabled on this server")
	}
	return nil
}

func (s *Server) toolListSyncProviders(_ context.Context, _ *auth.MCPPrincipal, _ json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	return map[string]any{"providers": s.sync.ListProviders()}, nil
}

func (s *Server) toolListSyncConnections(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Project) == "" {
		if !auth.IsOrgAdmin(p.UserRole) {
			return nil, errors.New("organization owner or admin role required to list org-wide connections without a project")
		}
		conns, err := s.sync.ListConnections(ctx, "")
		if err != nil {
			return nil, err
		}
		return map[string]any{"scope": "organization", "connections": conns}, nil
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	conns, err := s.sync.ListConnections(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "connections": conns}, nil
}

func (s *Server) toolCreateSyncConnection(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project  string         `json:"project"`
		Scope    string         `json:"scope"`
		Name     string         `json:"name"`
		Provider string         `json:"provider"`
		Config   map[string]any `json:"config"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := ValidateSyncConnectionHosts(p.AllowedHosts, args.Provider, args.Config); err != nil {
		return nil, err
	}

	isOrg := strings.EqualFold(strings.TrimSpace(args.Scope), "organization") || strings.TrimSpace(args.Project) == ""
	if isOrg {
		if !auth.IsOrgAdmin(p.UserRole) {
			return nil, errors.New("organization owner or admin role required to create organization sync connections")
		}
		if len(p.ProjectIDs) > 0 {
			return nil, errors.New("project-restricted MCP tokens cannot create organization-wide sync connections")
		}
		conn, err := s.sync.CreateConnection(ctx, "", args.Name, args.Provider, args.Config)
		if err != nil {
			return nil, err
		}
		s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.connection.create", "sync_connection", conn.ID, nil, map[string]any{"provider": conn.Provider, "scope": "organization", "via": "mcp"}, p.IPAddress)
		return conn, nil
	}

	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "admin")
	if err != nil {
		return nil, err
	}
	conn, err := s.sync.CreateConnection(ctx, proj.ID, args.Name, args.Provider, args.Config)
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.connection.create", "sync_connection", conn.ID, &proj.ID, map[string]any{"provider": conn.Provider, "scope": "project", "via": "mcp"}, p.IPAddress)
	return conn, nil
}

func (s *Server) toolDeleteSyncConnection(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project      string `json:"project"`
		ConnectionID string `json:"connection_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Project) == "" {
		if !auth.IsOrgAdmin(p.UserRole) || len(p.ProjectIDs) > 0 {
			return nil, errors.New("organization admin permissions required to delete organization connections")
		}
		if err := s.sync.DeleteConnection(ctx, "", args.ConnectionID); err != nil {
			return nil, err
		}
		s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.connection.delete", "sync_connection", args.ConnectionID, nil, map[string]any{"scope": "organization", "via": "mcp"}, p.IPAddress)
		return map[string]any{"deleted": true, "connection_id": args.ConnectionID}, nil
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "admin")
	if err != nil {
		return nil, err
	}
	if err := s.sync.DeleteConnection(ctx, proj.ID, args.ConnectionID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.connection.delete", "sync_connection", args.ConnectionID, &proj.ID, map[string]any{"via": "mcp"}, p.IPAddress)
	return map[string]any{"deleted": true, "connection_id": args.ConnectionID}, nil
}

func (s *Server) toolListSyncs(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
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
	list, err := s.sync.ListSyncs(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "syncs": list}, nil
}

func (s *Server) toolCreateSync(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project       string         `json:"project"`
		Name          string         `json:"name"`
		Env           string         `json:"env"`
		FolderPath    string         `json:"folder_path"`
		ConnectionID  string         `json:"connection_id"`
		SecretScope   string         `json:"secret_scope"`
		TargetConfig  map[string]any `json:"target_config"`
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "admin")
	if err != nil {
		return nil, err
	}
	var envID, envSlug string
	if strings.TrimSpace(args.Env) == "*" {
		envSlug = "*"
	} else {
		env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
		if err != nil {
			return nil, err
		}
		envID = env.ID
		envSlug = env.Slug
	}
	folder := strings.TrimSpace(args.FolderPath)
	if folder == "" {
		folder = "*"
	}
	sy, err := s.sync.CreateSync(ctx, proj.ID, envID, folder, args.ConnectionID, args.Name, args.SecretScope, args.TargetConfig, args.AutoSync, args.DeleteRemoved)
	if err != nil {
		return nil, err
	}
	if sy.EnvironmentSlug == "" {
		sy.EnvironmentSlug = envSlug
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.create", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": envSlug, "secret_scope": sy.SecretScope, "via": "mcp"}, p.IPAddress)
	return sy, nil
}

func (s *Server) toolUpdateSync(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project       string         `json:"project"`
		SyncID        string         `json:"sync_id"`
		Name          string         `json:"name"`
		Env           string         `json:"env"`
		FolderPath    string         `json:"folder_path"`
		ConnectionID  string         `json:"connection_id"`
		SecretScope   string         `json:"secret_scope"`
		TargetConfig  map[string]any `json:"target_config"`
		AutoSync      bool           `json:"auto_sync"`
		DeleteRemoved bool           `json:"delete_removed"`
		Enabled       *bool          `json:"enabled"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "admin")
	if err != nil {
		return nil, err
	}
	var envID, envSlug string
	if strings.TrimSpace(args.Env) == "*" {
		envSlug = "*"
	} else {
		env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
		if err != nil {
			return nil, err
		}
		envID = env.ID
		envSlug = env.Slug
	}
	folder := strings.TrimSpace(args.FolderPath)
	if folder == "" {
		folder = "*"
	}
	enabled := true
	if args.Enabled != nil {
		enabled = *args.Enabled
	}
	sy, err := s.sync.UpdateSync(ctx, proj.ID, args.SyncID, envID, folder, args.ConnectionID, args.Name, args.SecretScope, args.TargetConfig, args.AutoSync, args.DeleteRemoved, enabled)
	if err != nil {
		return nil, err
	}
	if sy.EnvironmentSlug == "" {
		sy.EnvironmentSlug = envSlug
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.update", "secret_sync", sy.ID, &proj.ID, map[string]any{"name": sy.Name, "env": envSlug, "secret_scope": sy.SecretScope, "enabled": sy.Enabled, "via": "mcp"}, p.IPAddress)
	return sy, nil
}

func (s *Server) toolDeleteSync(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project string `json:"project"`
		SyncID  string `json:"sync_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "admin")
	if err != nil {
		return nil, err
	}
	if err := s.sync.DeleteSync(ctx, proj.ID, args.SyncID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.delete", "secret_sync", args.SyncID, &proj.ID, map[string]any{"via": "mcp"}, p.IPAddress)
	return map[string]any{"deleted": true, "sync_id": args.SyncID}, nil
}

func (s *Server) toolDiffSync(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project string `json:"project"`
		SyncID  string `json:"sync_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	diff, known, err := s.sync.DiffSync(store.WithProjectWorkerActor(ctx, proj.ID), proj.ID, args.SyncID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"diff": diff, "remote_known": known}, nil
}

func (s *Server) toolRunSync(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project string `json:"project"`
		SyncID  string `json:"sync_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSyncsManage, "editor")
	if err != nil {
		return nil, err
	}
	run, err := s.sync.RunSyncForProject(store.WithProjectWorkerActor(ctx, proj.ID), proj.ID, args.SyncID, "mcp")
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "sync.run", "secret_sync", args.SyncID, &proj.ID, map[string]any{"via": "mcp"}, p.IPAddress)
	if err != nil {
		return nil, err
	}
	return run, nil
}

func (s *Server) toolListSyncRuns(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if err := s.requireSyncService(); err != nil {
		return nil, err
	}
	var args struct {
		Project string `json:"project"`
		SyncID  string `json:"sync_id"`
		Limit   int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	runs, err := s.sync.ListSyncRuns(ctx, proj.ID, args.SyncID, args.Limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sync_id": args.SyncID, "runs": runs}, nil
}
