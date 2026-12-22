package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
)

// secretMetadataView guarantees plaintext secret values can never be marshaled
// into any MCP response, even accidentally.
type secretMetadataView struct {
	ID             string    `json:"id"`
	Key            string    `json:"key"`
	FolderPath     string    `json:"folder_path"`
	UsageScope     string    `json:"usage_scope"`
	Description    string    `json:"description"`
	CurrentVersion int       `json:"current_version"`
	ValueHash      string    `json:"value_hash,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func toSecretMetadata(sec store.Secret) secretMetadataView {
	return secretMetadataView{
		ID:             sec.ID,
		Key:            sec.Key,
		FolderPath:     sec.FolderPath,
		UsageScope:     sec.UsageScope,
		Description:    sec.Description,
		CurrentVersion: sec.CurrentVersion,
		ValueHash:      sec.ValueHash,
		UpdatedAt:      sec.UpdatedAt,
	}
}

func (s *Server) registerSecretTools() {
	s.registerTool(toolDef{
		Name:        "list_secret_keys",
		Description: "List secret keys and metadata (folder, usage_scope, version, description, keyed value_hash) for a project environment. NEVER returns plaintext secret values.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env"},
			"properties": map[string]any{
				"project": map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":     map[string]any{"type": "string", "description": "Environment ID or slug (e.g. production)"},
				"folder":  map[string]any{"type": "string", "description": "Optional folder path (default '*')"},
				"scope":   map[string]any{"type": "string", "enum": []string{"all", "runtime", "build"}, "description": "Optional build/runtime scope filter"},
			},
		},
		Handler: s.toolListSecretKeys,
	})
	s.registerTool(toolDef{
		Name:        "compare_environments",
		Description: "Compare secret keys and keyed value_hash drift between two environments without revealing any secret values.",
		Scope:       auth.MCPScopeRead,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "source_env", "target_env"},
			"properties": map[string]any{
				"project":    map[string]any{"type": "string", "description": "Project ID or slug"},
				"source_env": map[string]any{"type": "string", "description": "Source environment slug"},
				"target_env": map[string]any{"type": "string", "description": "Target environment slug"},
				"folder":     map[string]any{"type": "string", "description": "Optional folder path (default '*')"},
			},
		},
		Handler: s.toolCompareEnvironments,
	})
	s.registerTool(toolDef{
		Name:        "set_secret",
		Description: "Write-only: create or update a single secret in a project environment (supports runtime/build/both usage_scope). Returns metadata only, never echoes the value.",
		Scope:       auth.MCPScopeSecretsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env", "key", "value"},
			"properties": map[string]any{
				"project":     map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":         map[string]any{"type": "string", "description": "Environment ID or slug"},
				"folder_path": map[string]any{"type": "string", "description": "Optional folder path (default '/')"},
				"key":         map[string]any{"type": "string"},
				"value":       map[string]any{"type": "string"},
				"usage_scope": map[string]any{"type": "string", "enum": []string{"runtime", "build", "both"}, "description": "Secret classification (default runtime on create; preserved on update if omitted)"},
				"description": map[string]any{"type": "string"},
				"comment":     map[string]any{"type": "string"},
			},
		},
		Handler: s.toolSetSecret,
	})
	s.registerTool(toolDef{
		Name:        "import_secrets",
		Description: "Write-only: bulk import secrets from .env (KEY=VALUE), JSON, or Infisical export content directly into a project environment.",
		Scope:       auth.MCPScopeSecretsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "env", "content"},
			"properties": map[string]any{
				"project":     map[string]any{"type": "string", "description": "Project ID or slug"},
				"env":         map[string]any{"type": "string", "description": "Environment ID or slug"},
				"folder_path": map[string]any{"type": "string", "description": "Optional folder path (default '/')"},
				"format":      map[string]any{"type": "string", "enum": []string{"auto", "dotenv", "json", "infisical"}},
				"usage_scope": map[string]any{"type": "string", "enum": []string{"runtime", "build", "both"}},
				"content":     map[string]any{"type": "string", "description": "Raw .env or JSON payload to import"},
			},
		},
		Handler: s.toolImportSecrets,
	})
	s.registerTool(toolDef{
		Name:        "copy_secrets",
		Description: "Server-side copy secrets from one environment to another without exposing values through MCP.",
		Scope:       auth.MCPScopeSecretsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project", "source_env", "target_env"},
			"properties": map[string]any{
				"project":     map[string]any{"type": "string", "description": "Project ID or slug"},
				"source_env":  map[string]any{"type": "string"},
				"target_env":  map[string]any{"type": "string"},
				"folder_path": map[string]any{"type": "string"},
				"keys":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"overwrite":   map[string]any{"type": "boolean"},
			},
		},
		Handler: s.toolCopySecrets,
	})
	s.registerTool(toolDef{
		Name:        "delete_secret",
		Description: "Delete a secret by secret_id or by (env + key + optional folder_path).",
		Scope:       auth.MCPScopeSecretsWrite,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"project"},
			"properties": map[string]any{
				"project":     map[string]any{"type": "string", "description": "Project ID or slug"},
				"secret_id":   map[string]any{"type": "string", "description": "Secret UUID (optional if env + key provided)"},
				"env":         map[string]any{"type": "string", "description": "Environment slug (used with key)"},
				"folder_path": map[string]any{"type": "string", "description": "Folder path (default '/', used with key)"},
				"key":         map[string]any{"type": "string", "description": "Secret key name (used with env)"},
			},
		},
		Handler: s.toolDeleteSecret,
	})
}

func (s *Server) toolListSecretKeys(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project string `json:"project"`
		Env     string `json:"env"`
		Folder  string `json:"folder"`
		Scope   string `json:"scope"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	folder := strings.TrimSpace(args.Folder)
	if folder == "" {
		folder = "*"
	}
	normScope, err := vault.NormalizeSyncSecretScope(args.Scope)
	if err != nil {
		return nil, err
	}
	// STRICT ZERO-SECRET-READ: queries only secrets metadata (PostgreSQL RLS blocks mcp_token from secret_versions).
	list, err := s.vault.ListSecretMetadata(ctx, proj.ID, env.ID, folder)
	if err != nil {
		return nil, err
	}
	out := make([]secretMetadataView, 0, len(list))
	for _, sec := range list {
		if normScope == vault.SyncScopeAll || vault.MatchesSyncSecretScope(sec.UsageScope, normScope) {
			out = append(out, toSecretMetadata(sec))
		}
	}
	return map[string]any{
		"project": proj.Slug,
		"env":     env.Slug,
		"scope":   normScope,
		"count":   len(out),
		"secrets": out,
	}, nil
}

func (s *Server) toolCompareEnvironments(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project   string `json:"project"`
		SourceEnv string `json:"source_env"`
		TargetEnv string `json:"target_env"`
		Folder    string `json:"folder"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeRead, "viewer")
	if err != nil {
		return nil, err
	}
	srcEnv, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.SourceEnv)
	if err != nil {
		return nil, err
	}
	dstEnv, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.TargetEnv)
	if err != nil {
		return nil, err
	}
	folder := strings.TrimSpace(args.Folder)
	if folder == "" {
		folder = "*"
	}
	// STRICT ZERO-SECRET-READ: compare exclusively via persisted DEK-keyed value_hash without querying secret_versions.
	srcList, err := s.vault.ListSecretMetadata(ctx, proj.ID, srcEnv.ID, folder)
	if err != nil {
		return nil, err
	}
	dstList, err := s.vault.ListSecretMetadata(ctx, proj.ID, dstEnv.ID, folder)
	if err != nil {
		return nil, err
	}
	dstMap := make(map[string]store.Secret, len(dstList))
	for _, d := range dstList {
		dstMap[d.FolderPath+"::"+d.Key] = d
	}
	srcMap := make(map[string]bool, len(srcList))
	missing := []string{}
	different := []string{}
	matching := []string{}
	extra := []string{}

	for _, sc := range srcList {
		id := sc.FolderPath + "::" + sc.Key
		srcMap[id] = true
		label := sc.Key
		if sc.FolderPath != "/" {
			label = sc.FolderPath + "/" + sc.Key
		}
		match, ok := dstMap[id]
		if !ok {
			missing = append(missing, label)
		} else if sc.ValueHash == "" || match.ValueHash == "" || match.ValueHash != sc.ValueHash {
			different = append(different, label)
		} else {
			matching = append(matching, label)
		}
	}
	for _, d := range dstList {
		id := d.FolderPath + "::" + d.Key
		if !srcMap[id] {
			label := d.Key
			if d.FolderPath != "/" {
				label = d.FolderPath + "/" + d.Key
			}
			extra = append(extra, label)
		}
	}
	sort.Strings(missing)
	sort.Strings(different)
	sort.Strings(matching)
	sort.Strings(extra)

	return map[string]any{
		"project":           proj.Slug,
		"source_env":        srcEnv.Slug,
		"target_env":        dstEnv.Slug,
		"missing_in_target": missing,
		"different_value":   different,
		"matching":          matching,
		"extra_in_target":   extra,
	}, nil
}

func (s *Server) toolSetSecret(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project     string `json:"project"`
		Env         string `json:"env"`
		FolderPath  string `json:"folder_path"`
		Key         string `json:"key"`
		Value       string `json:"value"`
		UsageScope  string `json:"usage_scope"`
		Description string `json:"description"`
		Comment     string `json:"comment"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSecretsWrite, "editor")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	sec, err := s.vault.UpsertSecretWithScope(ctx, proj.ID, env.ID, args.FolderPath, args.Key, args.Value, args.Description, args.UsageScope, args.Comment, p.ActorLabel())
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "secret.upsert", "secret", sec.ID, &proj.ID, map[string]any{
		"env":         env.Slug,
		"folder":      sec.FolderPath,
		"key":         sec.Key,
		"usage_scope": sec.UsageScope,
		"version":     sec.CurrentVersion,
		"via":         "mcp",
	}, p.IPAddress)
	return toSecretMetadata(*sec), nil
}

func (s *Server) toolImportSecrets(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project    string `json:"project"`
		Env        string `json:"env"`
		FolderPath string `json:"folder_path"`
		Format     string `json:"format"`
		UsageScope string `json:"usage_scope"`
		Content    string `json:"content"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	usageScope := ""
	if strings.TrimSpace(args.UsageScope) != "" {
		norm, err := vault.NormalizeSecretUsageScope(args.UsageScope)
		if err != nil {
			return nil, err
		}
		usageScope = norm
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSecretsWrite, "editor")
	if err != nil {
		return nil, err
	}
	env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
	if err != nil {
		return nil, err
	}
	parsed, err := vault.ParseImport(args.Content, args.Format)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	imported := 0
	for _, k := range keys {
		if _, err := s.vault.UpsertSecretWithScope(ctx, proj.ID, env.ID, args.FolderPath, k, parsed[k], "", usageScope, "Bulk import via MCP", p.ActorLabel()); err != nil {
			return nil, err
		}
		imported++
	}
	meta := map[string]any{"count": imported, "env": env.Slug, "via": "mcp"}
	if usageScope != "" {
		meta["usage_scope"] = usageScope
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "secret.import", "environment", env.ID, &proj.ID, meta, p.IPAddress)
	return map[string]any{
		"project":     proj.Slug,
		"env":         env.Slug,
		"imported":    imported,
		"keys":        keys,
		"usage_scope": usageScope,
	}, nil
}

func (s *Server) toolCopySecrets(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project    string   `json:"project"`
		SourceEnv  string   `json:"source_env"`
		TargetEnv  string   `json:"target_env"`
		FolderPath string   `json:"folder_path"`
		Keys       []string `json:"keys"`
		Overwrite  bool     `json:"overwrite"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSecretsWrite, "editor")
	if err != nil {
		return nil, err
	}
	srcEnv, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.SourceEnv)
	if err != nil {
		return nil, err
	}
	dstEnv, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.TargetEnv)
	if err != nil {
		return nil, err
	}
	// Server-side copy within the authorized project (plaintext never returned through MCP).
	copied, skipped, err := s.vault.CopySecrets(store.WithProjectWorkerActor(ctx, proj.ID), proj.ID, srcEnv.ID, dstEnv.ID, args.FolderPath, args.Keys, args.Overwrite, p.ActorLabel())
	if err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "secret.copy", "environment", dstEnv.ID, &proj.ID, map[string]any{
		"source_env": srcEnv.Slug,
		"target_env": dstEnv.Slug,
		"copied":     copied,
		"skipped":    skipped,
		"via":        "mcp",
	}, p.IPAddress)
	return map[string]any{"copied": copied, "skipped": skipped, "source_env": srcEnv.Slug, "target_env": dstEnv.Slug}, nil
}

func (s *Server) toolDeleteSecret(ctx context.Context, p *auth.MCPPrincipal, raw json.RawMessage) (any, error) {
	var args struct {
		Project    string `json:"project"`
		SecretID   string `json:"secret_id"`
		Env        string `json:"env"`
		FolderPath string `json:"folder_path"`
		Key        string `json:"key"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.resolveProject(ctx, p, args.Project, auth.MCPScopeSecretsWrite, "editor")
	if err != nil {
		return nil, err
	}
	secID := strings.TrimSpace(args.SecretID)
	if secID == "" {
		if strings.TrimSpace(args.Env) == "" || strings.TrimSpace(args.Key) == "" {
			return nil, errors.New("provide either secret_id or both env and key")
		}
		env, err := s.vault.ResolveEnvironment(ctx, proj.ID, args.Env)
		if err != nil {
			return nil, err
		}
		folder := vault.NormalizeFolder(args.FolderPath)
		list, err := s.vault.ListSecretMetadata(ctx, proj.ID, env.ID, folder)
		if err != nil {
			return nil, err
		}
		for _, item := range list {
			if item.Key == strings.TrimSpace(args.Key) {
				secID = item.ID
				break
			}
		}
		if secID == "" {
			return nil, errors.New("secret not found")
		}
	}
	key, envSlug, _ := s.vault.GetSecretMeta(ctx, proj.ID, secID)
	if err := s.vault.DeleteSecret(ctx, proj.ID, secID); err != nil {
		return nil, err
	}
	s.store.WriteAudit(ctx, p.ActorType(), p.ActorID(), p.ActorLabel(), "secret.delete", "secret", secID, &proj.ID, map[string]any{
		"key": key,
		"env": envSlug,
		"via": "mcp",
	}, p.IPAddress)
	return map[string]any{"deleted": true, "secret_id": secID, "key": key, "env": envSlug}, nil
}
