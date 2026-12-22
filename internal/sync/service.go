package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SyncFailedHook is invoked when a secret sync transitions from a non-failed state into failed.
type SyncFailedHook func(ctx context.Context, sync *store.SecretSync, runErr error)

type Service struct {
	store          *store.Store
	cipher         *crypto.Cipher
	vault          *vault.Service
	providers      map[string]Provider
	syncFailedHook SyncFailedHook
}

// SetSyncFailedHook registers a callback invoked when a sync transitions into a failed state.
func (s *Service) SetSyncFailedHook(fn SyncFailedHook) {
	s.syncFailedHook = fn
}

func NewService(st *store.Store, c *crypto.Cipher, v *vault.Service, dataDir string, allowPrivateUpstream bool) *Service {
	syncedDir := ""
	if strings.TrimSpace(dataDir) != "" {
		syncedDir = filepath.Join(dataDir, "synced")
	}
	return &Service{
		store:     st,
		cipher:    c,
		vault:     v,
		providers: DefaultRegistry(syncedDir, allowPrivateUpstream),
	}
}

func (s *Service) ListProviders() []ProviderMeta {
	out := make([]ProviderMeta, 0, len(s.providers))
	for _, p := range s.providers {
		out = append(out, p.Meta())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func connectionScope(projectID string) string {
	if strings.TrimSpace(projectID) == "" {
		return "organization"
	}
	return "project"
}

func nullableID(id string) *string {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	return &id
}

func (s *Service) CreateConnection(ctx context.Context, projectID, name, providerID string, cfg map[string]any) (*store.SyncConnection, error) {
	prov, ok := s.providers[providerID]
	if !ok {
		return nil, fmt.Errorf("unknown sync provider %q", providerID)
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("connection name is required")
	}
	projectID = strings.TrimSpace(projectID)
	// Strip internal keys from user input before validation & persistence
	cleanCfg := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if !strings.HasPrefix(k, "_") {
			cleanCfg[k] = v
		}
	}
	scopedCfg := withProjectScope(cleanCfg, projectID)
	if err := prov.ValidateConnection(ctx, scopedCfg); err != nil {
		return nil, err
	}

	connID := uuid.NewString()
	rawCfg, err := json.Marshal(cleanCfg)
	if err != nil {
		return nil, err
	}
	encCfg, nonce, err := s.cipher.EncryptWithMaster(rawCfg, crypto.SyncConfigAAD(projectID, connID))
	if err != nil {
		return nil, err
	}

	conn := &store.SyncConnection{
		ID:            connID,
		ProjectID:     projectID,
		Scope:         connectionScope(projectID),
		Name:          strings.TrimSpace(name),
		Provider:      providerID,
		ConfigPreview: s.redactConfig(prov.Meta(), cleanCfg),
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO sync_connections(id, project_id, name, provider, encrypted_config, config_nonce)
		VALUES($1,$2,$3,$4,$5,$6)
		RETURNING created_at, updated_at
	`, conn.ID, nullableID(projectID), conn.Name, conn.Provider, encCfg, nonce).Scan(&conn.CreatedAt, &conn.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ListConnections returns organization-wide connections when projectID is empty,
// or both project-scoped and organization-wide connections when projectID is specified.
func (s *Service) ListConnections(ctx context.Context, projectID string) ([]store.SyncConnection, error) {
	projectID = strings.TrimSpace(projectID)
	var (
		rows pgx.Rows
		err  error
	)
	if projectID == "" {
		rows, err = s.store.DB(ctx).Query(ctx, `
			SELECT id, COALESCE(project_id::text, ''), name, provider, encrypted_config, config_nonce, created_at, updated_at
			FROM sync_connections WHERE project_id IS NULL ORDER BY created_at DESC
		`)
	} else {
		rows, err = s.store.DB(ctx).Query(ctx, `
			SELECT id, COALESCE(project_id::text, ''), name, provider, encrypted_config, config_nonce, created_at, updated_at
			FROM sync_connections WHERE project_id = $1 OR project_id IS NULL
			ORDER BY (project_id IS NULL) DESC, created_at DESC
		`, projectID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.SyncConnection{}
	for rows.Next() {
		var c store.SyncConnection
		if err := rows.Scan(&c.ID, &c.ProjectID, &c.Name, &c.Provider, &c.EncryptedConfig, &c.ConfigNonce, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Scope = connectionScope(c.ProjectID)
		if pt, err := s.cipher.DecryptWithMaster(c.EncryptedConfig, c.ConfigNonce, crypto.SyncConfigAAD(c.ProjectID, c.ID)); err == nil {
			var cfg map[string]any
			if json.Unmarshal(pt, &cfg) == nil {
				if prov, ok := s.providers[c.Provider]; ok {
					c.ConfigPreview = s.redactConfig(prov.Meta(), cfg)
				}
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *Service) UpdateConnection(ctx context.Context, projectID, connID, name string, cfg map[string]any) (*store.SyncConnection, error) {
	projectID = strings.TrimSpace(projectID)
	var cur store.SyncConnection
	var err error
	if projectID == "" {
		err = s.store.DB(ctx).QueryRow(ctx, `
			SELECT id, COALESCE(project_id::text, ''), name, provider, encrypted_config, config_nonce, created_at, updated_at
			FROM sync_connections WHERE id = $1 AND project_id IS NULL
		`, connID).Scan(&cur.ID, &cur.ProjectID, &cur.Name, &cur.Provider, &cur.EncryptedConfig, &cur.ConfigNonce, &cur.CreatedAt, &cur.UpdatedAt)
	} else {
		err = s.store.DB(ctx).QueryRow(ctx, `
			SELECT id, COALESCE(project_id::text, ''), name, provider, encrypted_config, config_nonce, created_at, updated_at
			FROM sync_connections WHERE id = $1 AND project_id = $2
		`, connID, projectID).Scan(&cur.ID, &cur.ProjectID, &cur.Name, &cur.Provider, &cur.EncryptedConfig, &cur.ConfigNonce, &cur.CreatedAt, &cur.UpdatedAt)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("sync connection not found")
	}
	if err != nil {
		return nil, err
	}
	cur.Scope = connectionScope(cur.ProjectID)
	prov, ok := s.providers[cur.Provider]
	if !ok {
		return nil, fmt.Errorf("unknown sync provider %q", cur.Provider)
	}
	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}

	merged := map[string]any{}
	if pt, err := s.cipher.DecryptWithMaster(cur.EncryptedConfig, cur.ConfigNonce, crypto.SyncConfigAAD(cur.ProjectID, connID)); err == nil {
		_ = json.Unmarshal(pt, &merged)
	}
	for k, v := range cfg {
		if strings.HasPrefix(k, "_") {
			continue
		}
		// Keep existing secret value when submitted blank during edit
		if str, isStr := v.(string); isStr && strings.TrimSpace(str) == "" {
			continue
		}
		merged[k] = v
	}
	if err := prov.ValidateConnection(ctx, withProjectScope(merged, cur.ProjectID)); err != nil {
		return nil, err
	}
	rawCfg, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	encCfg, nonce, err := s.cipher.EncryptWithMaster(rawCfg, crypto.SyncConfigAAD(cur.ProjectID, connID))
	if err != nil {
		return nil, err
	}
	if projectID == "" {
		err = s.store.DB(ctx).QueryRow(ctx, `
			UPDATE sync_connections SET name = $2, encrypted_config = $3, config_nonce = $4, updated_at = NOW()
			WHERE id = $1 AND project_id IS NULL
			RETURNING updated_at
		`, connID, cur.Name, encCfg, nonce).Scan(&cur.UpdatedAt)
	} else {
		err = s.store.DB(ctx).QueryRow(ctx, `
			UPDATE sync_connections SET name = $3, encrypted_config = $4, config_nonce = $5, updated_at = NOW()
			WHERE id = $1 AND project_id = $2
			RETURNING updated_at
		`, connID, projectID, cur.Name, encCfg, nonce).Scan(&cur.UpdatedAt)
	}
	if err != nil {
		return nil, err
	}
	cur.ConfigPreview = s.redactConfig(prov.Meta(), merged)
	return &cur, nil
}

func (s *Service) DeleteConnection(ctx context.Context, projectID, connID string) error {
	projectID = strings.TrimSpace(projectID)
	var (
		tag pgconn.CommandTag
		err error
	)
	if projectID == "" {
		tag, err = s.store.DB(ctx).Exec(ctx, `DELETE FROM sync_connections WHERE id = $1 AND project_id IS NULL`, connID)
	} else {
		tag, err = s.store.DB(ctx).Exec(ctx, `DELETE FROM sync_connections WHERE id = $1 AND project_id = $2`, connID, projectID)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("sync connection not found")
	}
	return nil
}

func (s *Service) redactConfig(meta ProviderMeta, cfg map[string]any) map[string]any {
	secretFields := map[string]bool{}
	for _, f := range meta.ConnectionFields {
		if f.Secret {
			secretFields[f.Name] = true
		}
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if secretFields[k] {
			if str, ok := v.(string); ok && str != "" {
				out[k] = crypto.RedactPreview(str)
			}
		} else {
			out[k] = v
		}
	}
	return out
}

func (s *Service) lookupAccessibleConnection(ctx context.Context, projectID, connectionID string) (provider, connScope string, err error) {
	var connProjID string
	err = s.store.DB(ctx).QueryRow(ctx, `
		SELECT provider, COALESCE(project_id::text, '')
		FROM sync_connections
		WHERE id = $1 AND (project_id = $2 OR project_id IS NULL)
	`, connectionID, projectID).Scan(&provider, &connProjID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errors.New("sync connection not found or not accessible to this project")
	}
	if err != nil {
		return "", "", err
	}
	return provider, connectionScope(connProjID), nil
}

func validateSyncScope(provider, envID string, targetCfg map[string]any) error {
	if strings.TrimSpace(envID) == "" {
		if provider != "coolify" {
			return errors.New("all-environments sync (*) is only supported for Coolify syncs using project environment targets")
		}
		if strings.TrimSpace(strVal(targetCfg, "resource_uuid")) != "" {
			return errors.New("cannot combine all-environments sync (*) with a manual resource_uuid override; configure Coolify targets per environment instead")
		}
	}
	return nil
}

// CreateSync creates an unlimited secret sync configuration (zero paywall caps).
// Pass an empty envID for an all-environments ("*") Coolify sync using per-environment targets.
func (s *Service) CreateSync(ctx context.Context, projectID, envID, folderPath, connectionID, name, secretScope string, targetCfg map[string]any, autoSync, deleteRemoved bool) (*store.SecretSync, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("sync name is required")
	}
	normSecretScope, err := vault.NormalizeSyncSecretScope(secretScope)
	if err != nil {
		return nil, err
	}
	provider, connScope, err := s.lookupAccessibleConnection(ctx, projectID, connectionID)
	if err != nil {
		return nil, err
	}
	envID = strings.TrimSpace(envID)
	if targetCfg == nil {
		targetCfg = map[string]any{}
	}
	if err := validateSyncScope(provider, envID, targetCfg); err != nil {
		return nil, err
	}
	if prov, ok := s.providers[provider]; ok {
		if tv, ok := prov.(TargetValidator); ok {
			if err := tv.ValidateTarget(targetCfg); err != nil {
				return nil, err
			}
		}
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	targetJSON, _ := json.Marshal(targetCfg)

	sy := &store.SecretSync{
		ID:              uuid.NewString(),
		ProjectID:       projectID,
		EnvironmentID:   envID,
		FolderPath:      folderPath,
		ConnectionID:    connectionID,
		ConnectionScope: connScope,
		Provider:        provider,
		Name:            strings.TrimSpace(name),
		TargetConfig:    targetCfg,
		SecretScope:     normSecretScope,
		AutoSync:        autoSync,
		DeleteRemoved:   deleteRemoved,
		Enabled:         true,
		LastStatus:      "never",
	}
	if envID == "" {
		sy.EnvironmentSlug = "*"
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO secret_syncs(id, project_id, environment_id, folder_path, connection_id, name, target_config, secret_scope, auto_sync, delete_removed, enabled)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING created_at, updated_at
	`, sy.ID, sy.ProjectID, nullableID(envID), sy.FolderPath, sy.ConnectionID, sy.Name, targetJSON, sy.SecretScope, sy.AutoSync, sy.DeleteRemoved, sy.Enabled).Scan(&sy.CreatedAt, &sy.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return sy, nil
}

func (s *Service) ListSyncs(ctx context.Context, projectID string) ([]store.SecretSync, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT sy.id, sy.project_id, COALESCE(sy.environment_id::text, ''), COALESCE(e.slug, '*'), sy.folder_path,
		       sy.connection_id, sc.name,
		       CASE WHEN sc.project_id IS NULL THEN 'organization' ELSE 'project' END,
		       sc.provider, sy.name, sy.target_config, sy.secret_scope,
		       sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_synced_at, sy.last_status, sy.last_error,
		       sy.created_at, sy.updated_at
		FROM secret_syncs sy
		LEFT JOIN environments e ON e.id = sy.environment_id
		JOIN sync_connections sc ON sc.id = sy.connection_id AND (sc.project_id = sy.project_id OR sc.project_id IS NULL)
		WHERE sy.project_id = $1
		ORDER BY sy.created_at DESC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.SecretSync{}
	for rows.Next() {
		var sy store.SecretSync
		var targetB []byte
		if err := rows.Scan(
			&sy.ID, &sy.ProjectID, &sy.EnvironmentID, &sy.EnvironmentSlug, &sy.FolderPath,
			&sy.ConnectionID, &sy.ConnectionName, &sy.ConnectionScope, &sy.Provider, &sy.Name, &targetB, &sy.SecretScope,
			&sy.AutoSync, &sy.DeleteRemoved, &sy.Enabled, &sy.LastSyncedAt, &sy.LastStatus, &sy.LastError,
			&sy.CreatedAt, &sy.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(targetB, &sy.TargetConfig)
		out = append(out, sy)
	}
	return out, nil
}

func (s *Service) UpdateSync(ctx context.Context, projectID, syncID, envID, folderPath, connectionID, name, secretScope string, targetCfg map[string]any, autoSync, deleteRemoved, enabled bool) (*store.SecretSync, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("sync name is required")
	}
	explicitSecretScope := ""
	if strings.TrimSpace(secretScope) != "" {
		norm, err := vault.NormalizeSyncSecretScope(secretScope)
		if err != nil {
			return nil, err
		}
		explicitSecretScope = norm
	}
	provider, connScope, err := s.lookupAccessibleConnection(ctx, projectID, connectionID)
	if err != nil {
		return nil, err
	}
	envID = strings.TrimSpace(envID)
	if targetCfg == nil {
		targetCfg = map[string]any{}
	}
	if err := validateSyncScope(provider, envID, targetCfg); err != nil {
		return nil, err
	}
	if prov, ok := s.providers[provider]; ok {
		if tv, ok := prov.(TargetValidator); ok {
			if err := tv.ValidateTarget(targetCfg); err != nil {
				return nil, err
			}
		}
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	targetJSON, _ := json.Marshal(targetCfg)

	var sy store.SecretSync
	err = s.store.DB(ctx).QueryRow(ctx, `
		UPDATE secret_syncs
		SET environment_id = $3, folder_path = $4, connection_id = $5, name = $6,
		    target_config = $7, secret_scope = CASE WHEN $8 <> '' THEN $8 ELSE secret_scope END,
		    auto_sync = $9, delete_removed = $10, enabled = $11, updated_at = NOW()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, COALESCE(environment_id::text, ''), folder_path, connection_id, name, secret_scope,
		          auto_sync, delete_removed, enabled, last_synced_at, last_status, last_error, created_at, updated_at
	`, syncID, projectID, nullableID(envID), folderPath, connectionID, strings.TrimSpace(name), targetJSON, explicitSecretScope, autoSync, deleteRemoved, enabled).Scan(
		&sy.ID, &sy.ProjectID, &sy.EnvironmentID, &sy.FolderPath, &sy.ConnectionID, &sy.Name, &sy.SecretScope,
		&sy.AutoSync, &sy.DeleteRemoved, &sy.Enabled, &sy.LastSyncedAt, &sy.LastStatus, &sy.LastError, &sy.CreatedAt, &sy.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("sync not found")
	}
	if err != nil {
		return nil, err
	}
	sy.Provider = provider
	sy.ConnectionScope = connScope
	if sy.EnvironmentID == "" {
		sy.EnvironmentSlug = "*"
	}
	sy.TargetConfig = targetCfg
	return &sy, nil
}

// GetSyncEnvSlug returns the environment slug ("*" for all-environments syncs) for a sync owned by projectID.
func (s *Service) GetSyncEnvSlug(ctx context.Context, projectID, syncID string) (string, error) {
	var slug string
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT COALESCE(e.slug, '*')
		FROM secret_syncs sy
		LEFT JOIN environments e ON e.id = sy.environment_id
		WHERE sy.id = $1 AND sy.project_id = $2
	`, syncID, projectID).Scan(&slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("sync not found")
	}
	return slug, err
}

func (s *Service) DeleteSync(ctx context.Context, projectID, syncID string) error {
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM secret_syncs WHERE id = $1 AND project_id = $2`, syncID, projectID)
	return err
}

func (s *Service) ListSyncRuns(ctx context.Context, projectID, syncID string, limit int) ([]store.SyncRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT sr.id, sr.sync_id, sr.trigger, sr.status, sr.added_count, sr.updated_count, sr.deleted_count, sr.diff_summary, sr.error_message, sr.started_at, sr.finished_at
		FROM sync_runs sr
		JOIN secret_syncs sy ON sy.id = sr.sync_id
		WHERE sr.sync_id = $1 AND sy.project_id = $2
		ORDER BY sr.started_at DESC LIMIT $3
	`, syncID, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.SyncRun{}
	for rows.Next() {
		var r store.SyncRun
		var diffB []byte
		if err := rows.Scan(&r.ID, &r.SyncID, &r.Trigger, &r.Status, &r.AddedCount, &r.UpdatedCount, &r.DeletedCount, &diffB, &r.ErrorMessage, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(diffB, &r.DiffSummary)
		out = append(out, r)
	}
	return out, nil
}

func withProjectScope(cfg map[string]any, projectID string) map[string]any {
	cp := make(map[string]any, len(cfg)+1)
	for k, v := range cfg {
		cp[k] = v
	}
	cp["_project_id"] = projectID
	return cp
}

func (s *Service) loadSyncAndConnection(ctx context.Context, projectID, syncID string) (*store.SecretSync, Provider, map[string]any, error) {
	var sy store.SecretSync
	var targetB, encCfg, nonce []byte
	var providerID, connProjectID string
	var (
		query string
		args  []any
	)
	if projectID != "" {
		query = `
			SELECT sy.id, sy.project_id, COALESCE(sy.environment_id::text, ''), COALESCE(e.slug, '*'), sy.folder_path, sy.connection_id,
			       sy.name, sy.target_config, sy.secret_scope, sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_status,
			       sc.provider, COALESCE(sc.project_id::text, ''), sc.encrypted_config, sc.config_nonce
			FROM secret_syncs sy
			LEFT JOIN environments e ON e.id = sy.environment_id
			JOIN sync_connections sc ON sc.id = sy.connection_id AND (sc.project_id = sy.project_id OR sc.project_id IS NULL)
			WHERE sy.id = $1 AND sy.project_id = $2
		`
		args = []any{syncID, projectID}
	} else {
		query = `
			SELECT sy.id, sy.project_id, COALESCE(sy.environment_id::text, ''), COALESCE(e.slug, '*'), sy.folder_path, sy.connection_id,
			       sy.name, sy.target_config, sy.secret_scope, sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_status,
			       sc.provider, COALESCE(sc.project_id::text, ''), sc.encrypted_config, sc.config_nonce
			FROM secret_syncs sy
			LEFT JOIN environments e ON e.id = sy.environment_id
			JOIN sync_connections sc ON sc.id = sy.connection_id AND (sc.project_id = sy.project_id OR sc.project_id IS NULL)
			WHERE sy.id = $1
		`
		args = []any{syncID}
	}
	err := s.store.DB(ctx).QueryRow(ctx, query, args...).Scan(
		&sy.ID, &sy.ProjectID, &sy.EnvironmentID, &sy.EnvironmentSlug, &sy.FolderPath, &sy.ConnectionID,
		&sy.Name, &targetB, &sy.SecretScope, &sy.AutoSync, &sy.DeleteRemoved, &sy.Enabled, &sy.LastStatus,
		&providerID, &connProjectID, &encCfg, &nonce,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil, errors.New("sync not found")
	}
	if err != nil {
		return nil, nil, nil, err
	}
	sy.Provider = providerID
	sy.ConnectionScope = connectionScope(connProjectID)
	_ = json.Unmarshal(targetB, &sy.TargetConfig)

	prov, ok := s.providers[providerID]
	if !ok {
		return nil, nil, nil, fmt.Errorf("provider %q not registered", providerID)
	}
	rawCfg, err := s.cipher.DecryptWithMaster(encCfg, nonce, crypto.SyncConfigAAD(connProjectID, sy.ConnectionID))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decrypt sync connection config: %w", err)
	}
	var connCfg map[string]any
	if err := json.Unmarshal(rawCfg, &connCfg); err != nil {
		return nil, nil, nil, err
	}
	return &sy, prov, withProjectScope(connCfg, sy.ProjectID), nil
}

type syncExecutionStep struct {
	EnvID        string
	EnvSlug      string
	Label        string
	TargetCfg    map[string]any
	ResourceType string
	ResourceUUID string
	IsPreview    bool
	EnvResolved  bool
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+4)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (s *Service) buildExecutionSteps(ctx context.Context, sy *store.SecretSync, onlyEnvID string) ([]syncExecutionStep, error) {
	manualUUID := strings.TrimSpace(strVal(sy.TargetConfig, "resource_uuid"))
	// Standard single-target execution for non-Coolify providers or Coolify syncs with explicit resource_uuid override
	if sy.Provider != "coolify" || manualUUID != "" {
		if sy.EnvironmentID == "" {
			return nil, errors.New("sync requires a specific environment when using a manual target override")
		}
		return []syncExecutionStep{{
			EnvID:     sy.EnvironmentID,
			EnvSlug:   sy.EnvironmentSlug,
			Label:     sy.EnvironmentSlug,
			TargetCfg: sy.TargetConfig,
		}}, nil
	}

	// Coolify sync using per-environment Coolify targets configured on the project
	var envs []store.Environment
	if sy.EnvironmentID != "" {
		env, err := s.vault.ResolveEnvironment(ctx, sy.ProjectID, sy.EnvironmentID)
		if err != nil {
			return nil, err
		}
		envs = []store.Environment{*env}
	} else if strings.TrimSpace(onlyEnvID) != "" {
		env, err := s.vault.ResolveEnvironment(ctx, sy.ProjectID, onlyEnvID)
		if err != nil {
			return nil, err
		}
		if len(env.CoolifyTargets) == 0 {
			// Auto-sync for an environment that has no Coolify target configured: clean no-op
			return nil, nil
		}
		envs = []store.Environment{*env}
	} else {
		list, err := s.vault.ListEnvironments(ctx, sy.ProjectID)
		if err != nil {
			return nil, err
		}
		envs = list
	}

	steps := make([]syncExecutionStep, 0)
	for _, env := range envs {
		for _, t := range env.CoolifyTargets {
			cfg := cloneMap(sy.TargetConfig)
			cfg["resource_type"] = t.ResourceType
			cfg["resource_uuid"] = t.ResourceUUID
			cfg["is_preview"] = strconv.FormatBool(t.IsPreview)
			label := env.Slug
			if strings.TrimSpace(t.Label) != "" {
				label = fmt.Sprintf("%s · %s", env.Slug, strings.TrimSpace(t.Label))
			} else if len(env.CoolifyTargets) > 1 {
				label = fmt.Sprintf("%s · %s", env.Slug, t.ResourceUUID)
			}
			steps = append(steps, syncExecutionStep{
				EnvID:        env.ID,
				EnvSlug:      env.Slug,
				Label:        label,
				TargetCfg:    cfg,
				ResourceType: t.ResourceType,
				ResourceUUID: t.ResourceUUID,
				IsPreview:    t.IsPreview,
				EnvResolved:  true,
			})
		}
	}

	if len(steps) == 0 {
		if sy.EnvironmentID != "" {
			return nil, fmt.Errorf("no Coolify targets configured for environment %q — add an Application or Service UUID in Project Environment settings", sy.EnvironmentSlug)
		}
		return nil, errors.New("no Coolify targets configured on any environment in this project — add Application or Service UUIDs in Project Environment settings")
	}
	return steps, nil
}

func appendPrefixedKeys(dst []string, prefix string, keys []string) []string {
	for _, k := range keys {
		if prefix != "" {
			dst = append(dst, "["+prefix+"] "+k)
		} else {
			dst = append(dst, k)
		}
	}
	return dst
}

// DiffSync performs a dry-run comparison between Baoan secrets and the remote target(s) within projectID.
func (s *Service) DiffSync(ctx context.Context, projectID, syncID string) (SecretDiff, bool, error) {
	sy, prov, connCfg, err := s.loadSyncAndConnection(ctx, projectID, syncID)
	if err != nil {
		return SecretDiff{}, false, err
	}
	steps, err := s.buildExecutionSteps(ctx, sy, "")
	if err != nil {
		return SecretDiff{}, false, err
	}
	secretsCache := make(map[string]map[string]string, len(steps))
	total := SecretDiff{
		Added:     []string{},
		Updated:   []string{},
		Deleted:   []string{},
		Unchanged: []string{},
	}
	allKnown := true
	multi := len(steps) > 1
	for _, step := range steps {
		source, ok := secretsCache[step.EnvID]
		if !ok {
			source, err = s.vault.GetSecretsMapByScope(ctx, sy.ProjectID, step.EnvID, sy.FolderPath, sy.SecretScope)
			if err != nil {
				return SecretDiff{}, false, err
			}
			secretsCache[step.EnvID] = source
		}
		remote, known, err := prov.FetchRemote(ctx, connCfg, step.TargetCfg)
		if err != nil {
			if multi {
				return SecretDiff{}, false, fmt.Errorf("[%s] %w", step.Label, err)
			}
			return SecretDiff{}, false, err
		}
		if !known {
			allKnown = false
		}
		d := ComputeDiff(source, remote, sy.DeleteRemoved, known)
		prefix := ""
		if multi {
			prefix = step.Label
		}
		total.Added = appendPrefixedKeys(total.Added, prefix, d.Added)
		total.Updated = appendPrefixedKeys(total.Updated, prefix, d.Updated)
		total.Deleted = appendPrefixedKeys(total.Deleted, prefix, d.Deleted)
		total.Unchanged = appendPrefixedKeys(total.Unchanged, prefix, d.Unchanged)
	}
	return total, allKnown, nil
}

// RunSyncForProject executes a sync strictly owned by projectID.
func (s *Service) RunSyncForProject(ctx context.Context, projectID, syncID, trigger string) (*store.SyncRun, error) {
	return s.runSync(ctx, projectID, syncID, trigger, "")
}

// RunSync executes a sync by ID (used by the internal background worker).
func (s *Service) RunSync(ctx context.Context, syncID, trigger string) (*store.SyncRun, error) {
	return s.runSync(ctx, "", syncID, trigger, "")
}

// RunSyncForEnv executes a sync by ID, optionally limiting an all-environments ("*") sync to a single changed environment.
func (s *Service) RunSyncForEnv(ctx context.Context, syncID, trigger, onlyEnvID string) (*store.SyncRun, error) {
	return s.runSync(ctx, "", syncID, trigger, onlyEnvID)
}

func (s *Service) runSync(ctx context.Context, projectID, syncID, trigger, onlyEnvID string) (*store.SyncRun, error) {
	sy, prov, connCfg, err := s.loadSyncAndConnection(ctx, projectID, syncID)
	if err != nil {
		return nil, err
	}
	if trigger == "" {
		trigger = "manual"
	}

	steps, stepErr := s.buildExecutionSteps(ctx, sy, onlyEnvID)
	if stepErr == nil && len(steps) == 0 && strings.TrimSpace(onlyEnvID) != "" {
		// Auto-sync triggered for an environment with no Coolify target configured; nothing to push.
		return nil, nil
	}

	run := &store.SyncRun{
		ID:        uuid.NewString(),
		SyncID:    sy.ID,
		Trigger:   trigger,
		Status:    "running",
		StartedAt: time.Now().UTC(),
	}
	prevStatus := sy.LastStatus
	_, _ = s.store.DB(ctx).Exec(ctx, `INSERT INTO sync_runs(id, sync_id, trigger, status) VALUES($1,$2,$3,'running')`, run.ID, run.SyncID, run.Trigger)
	_, _ = s.store.DB(ctx).Exec(ctx, `UPDATE secret_syncs SET last_status = 'running', updated_at = NOW() WHERE id = $1`, sy.ID)

	if stepErr != nil {
		return s.finishRun(ctx, sy, prevStatus, run, SecretDiff{}, nil, stepErr)
	}

	secretsCache := make(map[string]map[string]string, len(steps))
	total := SecretDiff{
		Added:     []string{},
		Updated:   []string{},
		Deleted:   []string{},
		Unchanged: []string{},
	}
	var (
		stepErrs        []string
		targetSummaries []map[string]any
		multi           = len(steps) > 1
	)

	for _, step := range steps {
		source, ok := secretsCache[step.EnvID]
		if !ok {
			source, err = s.vault.GetSecretsMapByScope(ctx, sy.ProjectID, step.EnvID, sy.FolderPath, sy.SecretScope)
			if err != nil {
				msg := err.Error()
				if multi {
					msg = fmt.Sprintf("[%s] %s", step.Label, msg)
				}
				stepErrs = append(stepErrs, msg)
				if step.EnvResolved {
					targetSummaries = append(targetSummaries, map[string]any{
						"env":           step.EnvSlug,
						"label":         step.Label,
						"resource_type": step.ResourceType,
						"resource_uuid": step.ResourceUUID,
						"is_preview":    step.IsPreview,
						"status":        "failed",
						"error":         err.Error(),
					})
				}
				continue
			}
			secretsCache[step.EnvID] = source
		}
		remote, known, fetchErr := prov.FetchRemote(ctx, connCfg, step.TargetCfg)
		if fetchErr != nil {
			msg := fetchErr.Error()
			if multi {
				msg = fmt.Sprintf("[%s] %s", step.Label, msg)
			}
			stepErrs = append(stepErrs, msg)
			if step.EnvResolved {
				targetSummaries = append(targetSummaries, map[string]any{
					"env":           step.EnvSlug,
					"label":         step.Label,
					"resource_type": step.ResourceType,
					"resource_uuid": step.ResourceUUID,
					"is_preview":    step.IsPreview,
					"status":        "failed",
					"error":         fetchErr.Error(),
				})
			}
			continue
		}
		diff := ComputeDiff(source, remote, sy.DeleteRemoved, known)
		pushErr := prov.Push(ctx, connCfg, step.TargetCfg, source, diff, sy.DeleteRemoved)
		if pushErr != nil {
			msg := pushErr.Error()
			if multi {
				msg = fmt.Sprintf("[%s] %s", step.Label, msg)
			}
			stepErrs = append(stepErrs, msg)
			if step.EnvResolved {
				targetSummaries = append(targetSummaries, map[string]any{
					"env":           step.EnvSlug,
					"label":         step.Label,
					"resource_type": step.ResourceType,
					"resource_uuid": step.ResourceUUID,
					"is_preview":    step.IsPreview,
					"status":        "failed",
					"error":         pushErr.Error(),
				})
			}
			continue
		}
		prefix := ""
		if multi {
			prefix = step.Label
		}
		total.Added = appendPrefixedKeys(total.Added, prefix, diff.Added)
		total.Updated = appendPrefixedKeys(total.Updated, prefix, diff.Updated)
		total.Deleted = appendPrefixedKeys(total.Deleted, prefix, diff.Deleted)
		total.Unchanged = appendPrefixedKeys(total.Unchanged, prefix, diff.Unchanged)
		if step.EnvResolved {
			targetSummaries = append(targetSummaries, map[string]any{
				"env":           step.EnvSlug,
				"label":         step.Label,
				"resource_type": step.ResourceType,
				"resource_uuid": step.ResourceUUID,
				"is_preview":    step.IsPreview,
				"status":        "success",
				"added":         len(diff.Added),
				"updated":       len(diff.Updated),
				"deleted":       len(diff.Deleted),
			})
		}
	}

	var combinedErr error
	if len(stepErrs) > 0 {
		combinedErr = errors.New(strings.Join(stepErrs, "; "))
	}
	return s.finishRun(ctx, sy, prevStatus, run, total, targetSummaries, combinedErr)
}

func (s *Service) finishRun(ctx context.Context, sy *store.SecretSync, prevStatus string, run *store.SyncRun, diff SecretDiff, targetSummaries []map[string]any, runErr error) (*store.SyncRun, error) {
	now := time.Now().UTC()
	run.FinishedAt = &now
	run.AddedCount = len(diff.Added)
	run.UpdatedCount = len(diff.Updated)
	run.DeletedCount = len(diff.Deleted)
	run.DiffSummary = map[string]any{
		"added":     diff.Added,
		"updated":   diff.Updated,
		"deleted":   diff.Deleted,
		"unchanged": diff.Unchanged,
	}
	if len(targetSummaries) > 0 {
		run.DiffSummary["targets"] = targetSummaries
	}
	if runErr != nil {
		run.Status = "failed"
		run.ErrorMessage = runErr.Error()
	} else {
		run.Status = "success"
	}
	diffB, _ := json.Marshal(run.DiffSummary)
	_, _ = s.store.DB(ctx).Exec(ctx, `
		UPDATE sync_runs
		SET status = $2, added_count = $3, updated_count = $4, deleted_count = $5, diff_summary = $6, error_message = $7, finished_at = $8
		WHERE id = $1
	`, run.ID, run.Status, run.AddedCount, run.UpdatedCount, run.DeletedCount, diffB, run.ErrorMessage, now)

	_, _ = s.store.DB(ctx).Exec(ctx, `
		UPDATE secret_syncs
		SET last_synced_at = $2, last_status = $3, last_error = $4, updated_at = NOW()
		WHERE id = $1
	`, sy.ID, now, run.Status, run.ErrorMessage)

	if runErr != nil && prevStatus != "failed" && s.syncFailedHook != nil {
		s.syncFailedHook(ctx, sy, runErr)
	}

	return run, runErr
}
