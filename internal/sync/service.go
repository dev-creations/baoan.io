package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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

func (s *Service) CreateConnection(ctx context.Context, projectID, name, providerID string, cfg map[string]any) (*store.SyncConnection, error) {
	prov, ok := s.providers[providerID]
	if !ok {
		return nil, fmt.Errorf("unknown sync provider %q", providerID)
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("connection name is required")
	}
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
		Name:          strings.TrimSpace(name),
		Provider:      providerID,
		ConfigPreview: s.redactConfig(prov.Meta(), cleanCfg),
	}
	err = s.store.Pool.QueryRow(ctx, `
		INSERT INTO sync_connections(id, project_id, name, provider, encrypted_config, config_nonce)
		VALUES($1,$2,$3,$4,$5,$6)
		RETURNING created_at, updated_at
	`, conn.ID, conn.ProjectID, conn.Name, conn.Provider, encCfg, nonce).Scan(&conn.CreatedAt, &conn.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (s *Service) ListConnections(ctx context.Context, projectID string) ([]store.SyncConnection, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, project_id, name, provider, encrypted_config, config_nonce, created_at, updated_at
		FROM sync_connections WHERE project_id = $1 ORDER BY created_at DESC
	`, projectID)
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
	var cur store.SyncConnection
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, project_id, name, provider, encrypted_config, config_nonce, created_at, updated_at
		FROM sync_connections WHERE id = $1 AND project_id = $2
	`, connID, projectID).Scan(&cur.ID, &cur.ProjectID, &cur.Name, &cur.Provider, &cur.EncryptedConfig, &cur.ConfigNonce, &cur.CreatedAt, &cur.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("sync connection not found")
	}
	if err != nil {
		return nil, err
	}
	prov, ok := s.providers[cur.Provider]
	if !ok {
		return nil, fmt.Errorf("unknown sync provider %q", cur.Provider)
	}
	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}

	merged := map[string]any{}
	if pt, err := s.cipher.DecryptWithMaster(cur.EncryptedConfig, cur.ConfigNonce, crypto.SyncConfigAAD(projectID, connID)); err == nil {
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
	if err := prov.ValidateConnection(ctx, withProjectScope(merged, projectID)); err != nil {
		return nil, err
	}
	rawCfg, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	encCfg, nonce, err := s.cipher.EncryptWithMaster(rawCfg, crypto.SyncConfigAAD(projectID, connID))
	if err != nil {
		return nil, err
	}
	err = s.store.Pool.QueryRow(ctx, `
		UPDATE sync_connections SET name = $3, encrypted_config = $4, config_nonce = $5, updated_at = NOW()
		WHERE id = $1 AND project_id = $2
		RETURNING updated_at
	`, connID, projectID, cur.Name, encCfg, nonce).Scan(&cur.UpdatedAt)
	if err != nil {
		return nil, err
	}
	cur.ConfigPreview = s.redactConfig(prov.Meta(), merged)
	return &cur, nil
}

func (s *Service) DeleteConnection(ctx context.Context, projectID, connID string) error {
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM sync_connections WHERE id = $1 AND project_id = $2`, connID, projectID)
	return err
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

// CreateSync creates an unlimited secret sync configuration (zero paywall caps).
func (s *Service) CreateSync(ctx context.Context, projectID, envID, folderPath, connectionID, name string, targetCfg map[string]any, autoSync, deleteRemoved bool) (*store.SecretSync, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("sync name is required")
	}
	var connExists bool
	if err := s.store.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_connections WHERE id = $1 AND project_id = $2)`, connectionID, projectID).Scan(&connExists); err != nil {
		return nil, err
	}
	if !connExists {
		return nil, errors.New("sync connection not found in project")
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	if targetCfg == nil {
		targetCfg = map[string]any{}
	}
	targetJSON, _ := json.Marshal(targetCfg)

	sy := &store.SecretSync{
		ID:            uuid.NewString(),
		ProjectID:     projectID,
		EnvironmentID: envID,
		FolderPath:    folderPath,
		ConnectionID:  connectionID,
		Name:          strings.TrimSpace(name),
		TargetConfig:  targetCfg,
		AutoSync:      autoSync,
		DeleteRemoved: deleteRemoved,
		Enabled:       true,
		LastStatus:    "never",
	}
	err := s.store.Pool.QueryRow(ctx, `
		INSERT INTO secret_syncs(id, project_id, environment_id, folder_path, connection_id, name, target_config, auto_sync, delete_removed, enabled)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING created_at, updated_at
	`, sy.ID, sy.ProjectID, sy.EnvironmentID, sy.FolderPath, sy.ConnectionID, sy.Name, targetJSON, sy.AutoSync, sy.DeleteRemoved, sy.Enabled).Scan(&sy.CreatedAt, &sy.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return sy, nil
}

func (s *Service) ListSyncs(ctx context.Context, projectID string) ([]store.SecretSync, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT sy.id, sy.project_id, sy.environment_id, e.slug, sy.folder_path,
		       sy.connection_id, sc.name, sc.provider, sy.name, sy.target_config,
		       sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_synced_at, sy.last_status, sy.last_error,
		       sy.created_at, sy.updated_at
		FROM secret_syncs sy
		JOIN environments e ON e.id = sy.environment_id
		JOIN sync_connections sc ON sc.id = sy.connection_id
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
			&sy.ConnectionID, &sy.ConnectionName, &sy.Provider, &sy.Name, &targetB,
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

func (s *Service) UpdateSync(ctx context.Context, projectID, syncID, envID, folderPath, connectionID, name string, targetCfg map[string]any, autoSync, deleteRemoved, enabled bool) (*store.SecretSync, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("sync name is required")
	}
	var connExists bool
	if err := s.store.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_connections WHERE id = $1 AND project_id = $2)`, connectionID, projectID).Scan(&connExists); err != nil {
		return nil, err
	}
	if !connExists {
		return nil, errors.New("sync connection not found in project")
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	if targetCfg == nil {
		targetCfg = map[string]any{}
	}
	targetJSON, _ := json.Marshal(targetCfg)

	var sy store.SecretSync
	err := s.store.Pool.QueryRow(ctx, `
		UPDATE secret_syncs
		SET environment_id = $3, folder_path = $4, connection_id = $5, name = $6,
		    target_config = $7, auto_sync = $8, delete_removed = $9, enabled = $10, updated_at = NOW()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, environment_id, folder_path, connection_id, name,
		          auto_sync, delete_removed, enabled, last_synced_at, last_status, last_error, created_at, updated_at
	`, syncID, projectID, envID, folderPath, connectionID, strings.TrimSpace(name), targetJSON, autoSync, deleteRemoved, enabled).Scan(
		&sy.ID, &sy.ProjectID, &sy.EnvironmentID, &sy.FolderPath, &sy.ConnectionID, &sy.Name,
		&sy.AutoSync, &sy.DeleteRemoved, &sy.Enabled, &sy.LastSyncedAt, &sy.LastStatus, &sy.LastError, &sy.CreatedAt, &sy.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("sync not found")
	}
	if err != nil {
		return nil, err
	}
	sy.TargetConfig = targetCfg
	return &sy, nil
}

func (s *Service) DeleteSync(ctx context.Context, projectID, syncID string) error {
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM secret_syncs WHERE id = $1 AND project_id = $2`, syncID, projectID)
	return err
}

func (s *Service) ListSyncRuns(ctx context.Context, projectID, syncID string, limit int) ([]store.SyncRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.store.Pool.Query(ctx, `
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
	var providerID string
	var (
		query string
		args  []any
	)
	if projectID != "" {
		query = `
			SELECT sy.id, sy.project_id, sy.environment_id, e.slug, sy.folder_path, sy.connection_id,
			       sy.name, sy.target_config, sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_status,
			       sc.provider, sc.encrypted_config, sc.config_nonce
			FROM secret_syncs sy
			JOIN environments e ON e.id = sy.environment_id
			JOIN sync_connections sc ON sc.id = sy.connection_id AND sc.project_id = sy.project_id
			WHERE sy.id = $1 AND sy.project_id = $2
		`
		args = []any{syncID, projectID}
	} else {
		query = `
			SELECT sy.id, sy.project_id, sy.environment_id, e.slug, sy.folder_path, sy.connection_id,
			       sy.name, sy.target_config, sy.auto_sync, sy.delete_removed, sy.enabled, sy.last_status,
			       sc.provider, sc.encrypted_config, sc.config_nonce
			FROM secret_syncs sy
			JOIN environments e ON e.id = sy.environment_id
			JOIN sync_connections sc ON sc.id = sy.connection_id AND sc.project_id = sy.project_id
			WHERE sy.id = $1
		`
		args = []any{syncID}
	}
	err := s.store.Pool.QueryRow(ctx, query, args...).Scan(
		&sy.ID, &sy.ProjectID, &sy.EnvironmentID, &sy.EnvironmentSlug, &sy.FolderPath, &sy.ConnectionID,
		&sy.Name, &targetB, &sy.AutoSync, &sy.DeleteRemoved, &sy.Enabled, &sy.LastStatus,
		&providerID, &encCfg, &nonce,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil, errors.New("sync not found")
	}
	if err != nil {
		return nil, nil, nil, err
	}
	sy.Provider = providerID
	_ = json.Unmarshal(targetB, &sy.TargetConfig)

	prov, ok := s.providers[providerID]
	if !ok {
		return nil, nil, nil, fmt.Errorf("provider %q not registered", providerID)
	}
	rawCfg, err := s.cipher.DecryptWithMaster(encCfg, nonce, crypto.SyncConfigAAD(sy.ProjectID, sy.ConnectionID))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decrypt sync connection config: %w", err)
	}
	var connCfg map[string]any
	if err := json.Unmarshal(rawCfg, &connCfg); err != nil {
		return nil, nil, nil, err
	}
	return &sy, prov, withProjectScope(connCfg, sy.ProjectID), nil
}

// DiffSync performs a dry-run comparison between Baoan secrets and the remote target within projectID.
func (s *Service) DiffSync(ctx context.Context, projectID, syncID string) (SecretDiff, bool, error) {
	sy, prov, connCfg, err := s.loadSyncAndConnection(ctx, projectID, syncID)
	if err != nil {
		return SecretDiff{}, false, err
	}
	source, err := s.vault.GetSecretsMap(ctx, sy.ProjectID, sy.EnvironmentID, sy.FolderPath)
	if err != nil {
		return SecretDiff{}, false, err
	}
	remote, known, err := prov.FetchRemote(ctx, connCfg, sy.TargetConfig)
	if err != nil {
		return SecretDiff{}, false, err
	}
	return ComputeDiff(source, remote, sy.DeleteRemoved, known), known, nil
}

// RunSyncForProject executes a sync strictly owned by projectID.
func (s *Service) RunSyncForProject(ctx context.Context, projectID, syncID, trigger string) (*store.SyncRun, error) {
	return s.runSync(ctx, projectID, syncID, trigger)
}

// RunSync executes a sync by ID (used by the internal background worker).
func (s *Service) RunSync(ctx context.Context, syncID, trigger string) (*store.SyncRun, error) {
	return s.runSync(ctx, "", syncID, trigger)
}

func (s *Service) runSync(ctx context.Context, projectID, syncID, trigger string) (*store.SyncRun, error) {
	sy, prov, connCfg, err := s.loadSyncAndConnection(ctx, projectID, syncID)
	if err != nil {
		return nil, err
	}
	if trigger == "" {
		trigger = "manual"
	}

	run := &store.SyncRun{
		ID:        uuid.NewString(),
		SyncID:    sy.ID,
		Trigger:   trigger,
		Status:    "running",
		StartedAt: time.Now().UTC(),
	}
	prevStatus := sy.LastStatus
	_, _ = s.store.Pool.Exec(ctx, `INSERT INTO sync_runs(id, sync_id, trigger, status) VALUES($1,$2,$3,'running')`, run.ID, run.SyncID, run.Trigger)
	_, _ = s.store.Pool.Exec(ctx, `UPDATE secret_syncs SET last_status = 'running', updated_at = NOW() WHERE id = $1`, sy.ID)

	source, err := s.vault.GetSecretsMap(ctx, sy.ProjectID, sy.EnvironmentID, sy.FolderPath)
	if err != nil {
		return s.finishRun(ctx, sy, prevStatus, run, SecretDiff{}, err)
	}
	remote, known, fetchErr := prov.FetchRemote(ctx, connCfg, sy.TargetConfig)
	if fetchErr != nil {
		// If remote fetch isn't possible, fail fast so user sees exact auth/network error
		return s.finishRun(ctx, sy, prevStatus, run, SecretDiff{}, fetchErr)
	}
	diff := ComputeDiff(source, remote, sy.DeleteRemoved, known)
	pushErr := prov.Push(ctx, connCfg, sy.TargetConfig, source, diff, sy.DeleteRemoved)
	return s.finishRun(ctx, sy, prevStatus, run, diff, pushErr)
}

func (s *Service) finishRun(ctx context.Context, sy *store.SecretSync, prevStatus string, run *store.SyncRun, diff SecretDiff, runErr error) (*store.SyncRun, error) {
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
	if runErr != nil {
		run.Status = "failed"
		run.ErrorMessage = runErr.Error()
	} else {
		run.Status = "success"
	}
	diffB, _ := json.Marshal(run.DiffSummary)
	_, _ = s.store.Pool.Exec(ctx, `
		UPDATE sync_runs
		SET status = $2, added_count = $3, updated_count = $4, deleted_count = $5, diff_summary = $6, error_message = $7, finished_at = $8
		WHERE id = $1
	`, run.ID, run.Status, run.AddedCount, run.UpdatedCount, run.DeletedCount, diffB, run.ErrorMessage, now)

	_, _ = s.store.Pool.Exec(ctx, `
		UPDATE secret_syncs
		SET last_synced_at = $2, last_status = $3, last_error = $4, updated_at = NOW()
		WHERE id = $1
	`, sy.ID, now, run.Status, run.ErrorMessage)

	if runErr != nil && prevStatus != "failed" && s.syncFailedHook != nil {
		s.syncFailedHook(ctx, sy, runErr)
	}

	return run, runErr
}
