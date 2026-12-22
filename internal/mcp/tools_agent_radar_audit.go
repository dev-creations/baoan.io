package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) registerAgentRadarAuditTools() {
	// --- Agent Vault (Self-Service Zero-Credential Proxy Setup) ---
	s.registerTool(toolDef{
		Name:        "get_agent_vault_setup",
		Description: "Return Agent Vault proxy configuration (proxy port, Root CA certificate path, and usage instructions) so an AI agent can use secrets without ever reading plaintext.",
		Scope:       auth.MCPScopeRead,
		Handler:     s.toolGetAgentVaultSetup,
	})
	s.registerTool(toolDef{
		Name:        "list_agent_policies",
		Description: "List Agent Vault access policies (bundles) for a project.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListAgentPolicies,
	})
	s.registerTool(toolDef{
		Name:        "create_agent_policy",
		Description: "Create an Agent Vault policy binding secret keys to allowed target hosts and injection headers (enforces MCP token allowed_hosts when configured).",
		Scope:       auth.MCPScopeAgentManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env", "name", "rules"},
			"properties": map[string]any{
				"project":        map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":            map[string]any{"type": "string", "description": "Environment slug"},
				"folder_path":    map[string]any{"type": "string"},
				"name":           map[string]any{"type": "string"},
				"description":    map[string]any{"type": "string"},
				"default_action": map[string]any{"type": "string", "enum": []string{"deny", "passthrough"}},
				"rules":          map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				"mcp_policy":     map[string]any{"type": "object"},
			},
		},
		Handler: s.toolCreateAgentPolicy,
	})
	s.registerTool(toolDef{
		Name:        "update_agent_policy",
		Description: "Update an existing Agent Vault policy (enforces MCP token allowed_hosts when configured).",
		Scope:       auth.MCPScopeAgentManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "bundle_id", "env", "name", "rules"},
			"properties": map[string]any{
				"project":        map[string]any{"type": "string", "description": "Project ID or slug"},
				"bundle_id":      map[string]any{"type": "string"},
				"env":            map[string]any{"type": "string"},
				"folder_path":    map[string]any{"type": "string"},
				"name":           map[string]any{"type": "string"},
				"description":    map[string]any{"type": "string"},
				"default_action": map[string]any{"type": "string", "enum": []string{"deny", "passthrough"}},
				"rules":          map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				"mcp_policy":     map[string]any{"type": "object"},
			},
		},
		Handler: s.toolUpdateAgentPolicy,
	})
	s.registerTool(toolDef{
		Name:        "delete_agent_policy",
		Description: "Delete an Agent Vault policy from a project.",
		Scope:       auth.MCPScopeAgentManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "bundle_id"},
			"properties": map[string]any{
				"project":   map[string]any{"type": "string", "description": "Project ID or slug"},
				"bundle_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolDeleteAgentPolicy,
	})
	s.registerTool(toolDef{
		Name:        "list_agent_sessions",
		Description: "List active and revoked Agent Vault sessions for a project.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListAgentSessions,
	})
	s.registerTool(toolDef{
		Name:        "create_agent_session",
		Description: "Issue a zero-credential Agent Vault session token (bn_ag_...) for an existing policy bundle (sliding-window auto-extension enabled by default up to a hard lifetime cap).",
		Scope:       auth.MCPScopeAgentManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "bundle_id"},
			"properties": map[string]any{
				"project":         map[string]any{"type": "string", "description": "Project ID or slug"},
				"bundle_id":       map[string]any{"type": "string"},
				"label":           map[string]any{"type": "string"},
				"ttl_minutes":     map[string]any{"type": "integer", "description": "Idle session window in minutes (default 60)"},
				"sliding_window":  map[string]any{"type": "boolean", "description": "Auto-extend session on proxy activity up to max_ttl_minutes (default true)"},
				"max_ttl_minutes": map[string]any{"type": "integer", "description": "Hard lifetime cap in minutes when sliding_window is true (default max(1440, ttl_minutes*4), max 43200)"},
			},
		},
		Handler: s.toolCreateAgentSession,
	})
	s.registerTool(toolDef{
		Name:        "revoke_agent_session",
		Description: "Immediately revoke an active Agent Vault session.",
		Scope:       auth.MCPScopeAgentManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "session_id"},
			"properties": map[string]any{
				"project":    map[string]any{"type": "string", "description": "Project ID or slug"},
				"session_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolRevokeAgentSession,
	})
	s.registerTool(toolDef{
		Name:        "list_agent_events",
		Description: "List recent Agent Vault proxy activity events (decisions, target hosts, injected key names, redaction counts).",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"limit":   map[string]any{"type": "integer", "description": "Max events (default 50, max 200)"},
			},
		},
		Handler: s.toolListAgentEvents,
	})

	// --- Radar / Secret Scanning Alerts ---
	s.registerTool(toolDef{
		Name:        "list_radar_findings",
		Description: "List Secret Scanning leak alerts (findings) for a project. Match previews are always redacted.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"status":  map[string]any{"type": "string", "enum": []string{"all", "open", "resolved", "ignored"}},
			},
		},
		Handler: s.toolListRadarFindings,
	})
	s.registerTool(toolDef{
		Name:        "update_radar_finding",
		Description: "Update the status of a Secret Scanning alert (open, resolved, or ignored).",
		Scope:       auth.MCPScopeRadarManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "finding_id", "status"},
			"properties": map[string]any{
				"project":    map[string]any{"type": "string", "description": "Project ID or slug"},
				"finding_id": map[string]any{"type": "string"},
				"status":     map[string]any{"type": "string", "enum": []string{"open", "resolved", "ignored"}},
			},
		},
		Handler: s.toolUpdateRadarFinding,
	})
	s.registerTool(toolDef{
		Name:        "list_radar_sources",
		Description: "List connected Git repositories monitored by Secret Scanning for a project.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListRadarSources,
	})
	s.registerTool(toolDef{
		Name:        "create_radar_source",
		Description: "Connect a Git repository to Secret Scanning for a project.",
		Scope:       auth.MCPScopeRadarManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "name"},
			"properties": map[string]any{
				"project":      map[string]any{"type": "string", "description": "Project ID or slug"},
				"name":         map[string]any{"type": "string"},
				"provider":     map[string]any{"type": "string", "enum": []string{"github", "gitlab", "git_url"}},
				"repo_url":     map[string]any{"type": "string"},
				"branch":       map[string]any{"type": "string"},
				"access_token": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolCreateRadarSource,
	})
	s.registerTool(toolDef{
		Name:        "trigger_radar_scan",
		Description: "Trigger an immediate Secret Scanning run on a connected repository source.",
		Scope:       auth.MCPScopeRadarManage,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "source_id"},
			"properties": map[string]any{
				"project":   map[string]any{"type": "string", "description": "Project ID or slug"},
				"source_id": map[string]any{"type": "string"},
			},
		},
		Handler: s.toolTriggerRadarScan,
	})
	s.registerTool(toolDef{
		Name:        "scan_snippet",
		Description: "Scan a code snippet or diff for accidentally exposed credentials using Baoan's builtin + custom project rules (returns redacted previews only).",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "content"},
			"properties": map[string]any{
				"project":   map[string]any{"type": "string", "description": "Project ID or slug"},
				"content":   map[string]any{"type": "string"},
				"file_path": map[string]any{"type": "string"},
				"persist":   map[string]any{"type": "boolean", "description": "Persist detected findings as alerts (requires radar:manage scope)"},
			},
		},
		Handler: s.toolScanSnippet,
	})

	// --- Audit Logs & Access Overview ---
	s.registerTool(toolDef{
		Name:        "query_audit_logs",
		Description: "Search, filter, and paginate audit log events for a project (or org-wide for org admins).",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project":    map[string]any{"type": "string", "description": "Project ID or slug (omit for org-wide audit logs, requires org admin)"},
				"q":          map[string]any{"type": "string", "description": "Full-text search across actor, action, resource, metadata"},
				"action":     map[string]any{"type": "string", "description": "Exact action or prefix ending with '.' (e.g. 'secret.', 'sync.')"},
				"env":        map[string]any{"type": "string", "description": "Filter by environment slug"},
				"actor_type": map[string]any{"type": "string", "enum": []string{"user", "service_token", "mcp_token"}},
				"page":       map[string]any{"type": "integer"},
				"limit":      map[string]any{"type": "integer"},
			},
		},
		Handler: s.toolQueryAuditLogs,
	})
	s.registerTool(toolDef{
		Name:        "list_project_members",
		Description: "List users and their roles (owner, admin, editor, viewer) on a project.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListProjectMembers,
	})
	s.registerTool(toolDef{
		Name:        "list_service_tokens",
		Description: "List project service tokens metadata (prefixes, scopes, environments, expiry — never plaintext tokens; requires project admin role).",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
			},
		},
		Handler: s.toolListServiceTokens,
	})
}

func (s *Server) toolGetAgentVaultSetup(_ context.Context, p *auth.MCPPrincipal, _ json.RawMessage) (any, error) {
	proxyPort := "8443"
	publicURL := "http://localhost:8080"
	if s.cfg != nil {
		if s.cfg.AgentProxyPort != "" {
			proxyPort = s.cfg.AgentProxyPort
		}
		if s.cfg.PublicURL != "" {
			publicURL = strings.TrimRight(s.cfg.PublicURL, "/")
		}
	}
	return map[string]any{
		"agent_proxy_port": proxyPort,
		"ca_cert_url":      publicURL + "/api/v1/agent/ca.crt",
		"proxy_auth_hint":  "http://baoan:<bn_ag_session_token>@<baoan-host>:" + proxyPort,
		"allowed_hosts":    p.AllowedHosts,
		"workflow": []string{
			"1. Use list_secret_keys to inspect which secret key names exist in your target project/environment.",
			"2. Use list_agent_policies or create_agent_policy to map those secret keys to specific upstream allowed_hosts + header injection.",
			"3. Call create_agent_session to obtain a short-lived bn_ag_... session token.",
			"4. Route HTTP/HTTPS requests through the Agent Vault proxy (or run `baoan agent exec -s <token> -- <command>`); Baoan injects credentials in-flight and redacts secret echoes.",
		},
	}, nil
}

func (s *Server) toolListAgentPolicies(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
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
	bundles, err := s.agentVault.ListBundles(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "policies": bundles}, nil
}

func (s *Server) toolCreateAgentPolicy(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project       string                     `json:"project"`
		Env           string                     `json:"env"`
		FolderPath    string                     `json:"folder_path"`
		Name          string                     `json:"name"`
		Description   string                     `json:"description"`
		DefaultAction string                     `json:"default_action"`
		Rules         []store.AgentInjectionRule `json:"rules"`
		MCPPolicy     store.MCPPolicy            `json:"mcp_policy"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.DefaultAction == "" {
		args.DefaultAction = "deny"
	}
	if err := ValidateAgentRulesAgainstAllowlist(p.AllowedHosts, args.DefaultAction, args.Rules); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeAgentManage, "admin")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	b, err := s.agentVault.CreateBundle(ctx, proj.ID, env.ID, args.FolderPath, args.Name, args.Description, args.DefaultAction, args.Rules, args.MCPPolicy)
	if err != nil {
		return nil, err
	}
	b.EnvironmentSlug = env.Slug
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "agent.bundle.create", "agent_bundle", b.ID, &proj.ID, map[string]any{"name": b.Name, "env": env.Slug, "via": "mcp"}, p.IPAddress)
	return b, nil
}

func (s *Server) toolUpdateAgentPolicy(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project       string                     `json:"project"`
		BundleID      string                     `json:"bundle_id"`
		Env           string                     `json:"env"`
		FolderPath    string                     `json:"folder_path"`
		Name          string                     `json:"name"`
		Description   string                     `json:"description"`
		DefaultAction string                     `json:"default_action"`
		Rules         []store.AgentInjectionRule `json:"rules"`
		MCPPolicy     store.MCPPolicy            `json:"mcp_policy"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.DefaultAction == "" {
		args.DefaultAction = "deny"
	}
	if err := ValidateAgentRulesAgainstAllowlist(p.AllowedHosts, args.DefaultAction, args.Rules); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeAgentManage, "admin")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	b, err := s.agentVault.UpdateBundle(ctx, proj.ID, args.BundleID, env.ID, args.FolderPath, args.Name, args.Description, args.DefaultAction, args.Rules, args.MCPPolicy)
	if err != nil {
		return nil, err
	}
	b.EnvironmentSlug = env.Slug
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "agent.bundle.update", "agent_bundle", b.ID, &proj.ID, map[string]any{"name": b.Name, "env": env.Slug, "via": "mcp"}, p.IPAddress)
	return b, nil
}

func (s *Server) toolDeleteAgentPolicy(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project  string `json:"project"`
		BundleID string `json:"bundle_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeAgentManage, "admin")
	if err != nil {
		return nil, err
	}
	if err := s.agentVault.DeleteBundle(ctx, proj.ID, args.BundleID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "agent.bundle.delete", "agent_bundle", args.BundleID, &proj.ID, map[string]any{"via": "mcp"}, p.IPAddress)
	return map[string]any{"deleted": true, "bundle_id": args.BundleID}, nil
}

func (s *Server) toolListAgentSessions(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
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
	sessions, err := s.agentVault.ListSessions(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "sessions": sessions}, nil
}

func (s *Server) toolCreateAgentSession(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project       string `json:"project"`
		BundleID      string `json:"bundle_id"`
		Label         string `json:"label"`
		TTLMinutes    int    `json:"ttl_minutes"`
		MaxTTLMinutes int    `json:"max_ttl_minutes"`
		SlidingWindow *bool  `json:"sliding_window"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeAgentManage, "editor")
	if err != nil {
		return nil, err
	}
	// If the MCP token has an allowed_hosts allowlist, verify the target bundle complies too!
	if len(p.AllowedHosts) > 0 {
		bundles, err := s.agentVault.ListBundles(ctx, proj.ID)
		if err != nil {
			return nil, err
		}
		var target *store.AgentBundle
		for i := range bundles {
			if bundles[i].ID == args.BundleID {
				target = &bundles[i]
				break
			}
		}
		if target == nil {
			return nil, errors.New("agent bundle not found in project")
		}
		if err := ValidateAgentRulesAgainstAllowlist(p.AllowedHosts, target.DefaultAction, target.Rules); err != nil {
			return nil, fmt.Errorf("cannot issue session for bundle %q: %w", target.Name, err)
		}
	}

	sliding := true
	if args.SlidingWindow != nil {
		sliding = *args.SlidingWindow
	}
	sess, token, err := s.agentVault.CreateSessionWithOptions(ctx, proj.ID, args.BundleID, args.Label, args.TTLMinutes, args.MaxTTLMinutes, sliding, p.UserID)
	if err != nil {
		return nil, err
	}
	proxyPort := "8443"
	if s.cfg != nil && s.cfg.AgentProxyPort != "" {
		proxyPort = s.cfg.AgentProxyPort
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "agent.session.create", "agent_session", sess.ID, &proj.ID, map[string]any{
		"label":          sess.Label,
		"sliding_window": sess.SlidingWindow,
		"via":            "mcp",
	}, p.IPAddress)
	return map[string]any{
		"session":       sess,
		"session_token": token,
		"proxy_url":     fmt.Sprintf("http://baoan:%s@localhost:%s", token, proxyPort),
	}, nil
}

func (s *Server) toolRevokeAgentSession(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project   string `json:"project"`
		SessionID string `json:"session_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeAgentManage, "editor")
	if err != nil {
		return nil, err
	}
	if err := s.agentVault.RevokeSession(ctx, proj.ID, args.SessionID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "agent.session.revoke", "agent_session", args.SessionID, &proj.ID, map[string]any{"via": "mcp"}, p.IPAddress)
	return map[string]any{"revoked": true, "session_id": args.SessionID}, nil
}

func (s *Server) toolListAgentEvents(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.agentVault == nil {
		return nil, errors.New("Agent Vault is not enabled on this server")
	}
	var args struct {
		Project string `json:"project"`
		Limit   int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	events, err := s.agentVault.ListAuditEvents(ctx, proj.ID, args.Limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "events": events}, nil
}

func (s *Server) toolListRadarFindings(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
	}
	var args struct {
		Project string `json:"project"`
		Status  string `json:"status"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	status := strings.TrimSpace(args.Status)
	if status == "" {
		status = "all"
	}
	findings, err := s.radar.ListFindings(ctx, proj.ID, status)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "status": status, "count": len(findings), "findings": findings}, nil
}

func (s *Server) toolUpdateRadarFinding(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
	}
	var args struct {
		Project   string `json:"project"`
		FindingID string `json:"finding_id"`
		Status    string `json:"status"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRadarManage, "editor")
	if err != nil {
		return nil, err
	}
	if err := s.radar.UpdateFindingStatus(ctx, proj.ID, args.FindingID, args.Status, p.ActorLabel()); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "radar.finding.update", "radar_finding", args.FindingID, &proj.ID, map[string]any{"status": args.Status, "via": "mcp"}, p.IPAddress)
	return map[string]any{"updated": true, "finding_id": args.FindingID, "status": args.Status}, nil
}

func (s *Server) toolListRadarSources(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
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
	sources, err := s.radar.ListSources(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "sources": sources}, nil
}

func (s *Server) toolCreateRadarSource(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
	}
	var args struct {
		Project     string `json:"project"`
		Name        string `json:"name"`
		Provider    string `json:"provider"`
		RepoURL     string `json:"repo_url"`
		Branch      string `json:"branch"`
		AccessToken string `json:"access_token"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.RepoURL) != "" {
		if err := ValidateURLHostAllowed(p.AllowedHosts, args.RepoURL); err != nil {
			return nil, err
		}
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRadarManage, "admin")
	if err != nil {
		return nil, err
	}
	src, webhookSecret, err := s.radar.CreateSource(ctx, proj.ID, args.Name, args.Provider, args.RepoURL, args.Branch, args.AccessToken)
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "radar.source.create", "radar_source", src.ID, &proj.ID, map[string]any{"name": src.Name, "provider": src.Provider, "via": "mcp"}, p.IPAddress)
	return map[string]any{
		"source":         src,
		"webhook_secret": webhookSecret,
		"webhook_path":   fmt.Sprintf("/api/v1/radar/webhooks/%s/%s", src.Provider, src.ID),
	}, nil
}

func (s *Server) toolTriggerRadarScan(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
	}
	var args struct {
		Project  string `json:"project"`
		SourceID string `json:"source_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRadarManage, "editor")
	if err != nil {
		return nil, err
	}
	matches, err := s.radar.ScanSourceForProject(ctx, proj.ID, args.SourceID)
	if err != nil {
		return nil, err
	}
	if matches == nil {
		matches = []radar.Match{}
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "radar.source.scan", "radar_source", args.SourceID, &proj.ID, map[string]any{"findings": len(matches), "via": "mcp"}, p.IPAddress)
	return map[string]any{"source_id": args.SourceID, "findings_count": len(matches), "matches": matches}, nil
}

func (s *Server) toolScanSnippet(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	if s.radar == nil {
		return nil, errors.New("Secret Scanning (Radar) is not enabled on this server")
	}
	var args struct {
		Project  string `json:"project"`
		Content  string `json:"content"`
		FilePath string `json:"file_path"`
		Persist  bool   `json:"persist"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	reqScope := auth.MCPScopeRead
	reqRole := "viewer"
	if args.Persist {
		reqScope = auth.MCPScopeRadarManage
		reqRole = "editor"
	}
	proj, err := s.resolveProject(ctx, p, args.Project, reqScope, reqRole)
	if err != nil {
		return nil, err
	}
	matches, err := s.radar.ScanContent(ctx, proj.ID, nil, args.Content, args.FilePath, "", p.ActorLabel(), args.Persist)
	if err != nil {
		return nil, err
	}
	if matches == nil {
		matches = []radar.Match{}
	}
	return map[string]any{
		"project":        proj.Slug,
		"persisted":      args.Persist,
		"findings_count": len(matches),
		"matches":        matches,
	}, nil
}

func escapeILIKE(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func (s *Server) toolQueryAuditLogs(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project   string `json:"project"`
		Query     string `json:"q"`
		Action    string `json:"action"`
		Env       string `json:"env"`
		ActorType string `json:"actor_type"`
		Page      int    `json:"page"`
		Limit     int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	page := args.Page
	if page < 1 {
		page = 1
	}
	limit := args.Limit
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	offset := (page - 1) * limit

	var resolvedProjectID string
	if strings.TrimSpace(args.Project) != "" {
		proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
		if err != nil {
			return nil, err
		}
		resolvedProjectID = proj.ID
	} else {
		if !auth.IsOrgAdmin(p.UserRole) || len(p.ProjectIDs) > 0 {
			return nil, errors.New("specify a project or use an unrestricted org admin MCP token for organization-wide audit logs")
		}
	}

	conds := []string{}
	sqlArgs := []any{}
	addArg := func(v any) string {
		sqlArgs = append(sqlArgs, v)
		return fmt.Sprintf("$%d", len(sqlArgs))
	}
	if resolvedProjectID != "" {
		conds = append(conds, "project_id = "+addArg(resolvedProjectID))
	}
	if q := strings.TrimSpace(args.Query); q != "" {
		ph := addArg("%" + escapeILIKE(q) + "%")
		conds = append(conds, fmt.Sprintf("(actor_label ILIKE %s ESCAPE '\\' OR action ILIKE %s ESCAPE '\\' OR resource_type ILIKE %s ESCAPE '\\' OR metadata::text ILIKE %s ESCAPE '\\')", ph, ph, ph, ph))
	}
	if action := strings.TrimSpace(args.Action); action != "" {
		if strings.HasSuffix(action, ".") {
			ph := addArg(escapeILIKE(action) + "%")
			conds = append(conds, fmt.Sprintf("action LIKE %s ESCAPE '\\'", ph))
		} else {
			conds = append(conds, "action = "+addArg(action))
		}
	}
	if at := strings.TrimSpace(args.ActorType); at == "user" || at == "service_token" || at == "mcp_token" {
		conds = append(conds, "actor_type = "+addArg(at))
	}
	if envSlug := strings.TrimSpace(args.Env); envSlug != "" {
		ph := addArg(envSlug)
		conds = append(conds, fmt.Sprintf("(metadata->>'env' = %s OR metadata->>'source_env' = %s OR metadata->>'target_env' = %s)", ph, ph, ph))
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := s.store.DB(ctx).QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs"+whereClause, sqlArgs...).Scan(&total); err != nil {
		return nil, err
	}
	limitPH := addArg(limit)
	offsetPH := addArg(offset)
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, actor_type, actor_id, actor_label, action, resource_type, resource_id, project_id, metadata, created_at
		FROM audit_logs`+whereClause+`
		ORDER BY created_at DESC, id DESC
		LIMIT `+limitPH+` OFFSET `+offsetPH, sqlArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []store.AuditLog{}
	for rows.Next() {
		var a store.AuditLog
		var metaB []byte
		if err := rows.Scan(&a.ID, &a.ActorType, &a.ActorID, &a.ActorLabel, &a.Action, &a.ResourceType, &a.ResourceID, &a.ProjectID, &metaB, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(metaB, &a.Metadata)
		items = append(items, a)
	}
	totalPages := (total + limit - 1) / limit
	if totalPages < 1 {
		totalPages = 1
	}
	return map[string]any{
		"items":       items,
		"total":       total,
		"page":        page,
		"limit":       limit,
		"total_pages": totalPages,
	}, nil
}

func (s *Server) toolListProjectMembers(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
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
	members, err := s.auth.ListProjectMembers(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "members": members}, nil
}

func (s *Server) toolListServiceTokens(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "admin")
	if err != nil {
		return nil, err
	}
	tokens, err := s.auth.ListServiceTokens(ctx, proj.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": proj.Slug, "tokens": tokens}, nil
}
