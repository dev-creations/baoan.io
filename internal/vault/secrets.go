package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// secretValueFingerprint produces a per-project-DEK keyed fingerprint so
// environments can be compared for drift without transmitting plaintext values
// and without enabling offline dictionary/rainbow-table attacks.
func secretValueFingerprint(dek []byte, key string, plaintext []byte) string {
	mac := hmac.New(sha256.New, dek)
	_, _ = mac.Write([]byte(key))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(plaintext)
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

const (
	SecretUsageRuntime = "runtime"
	SecretUsageBuild   = "build"
	SecretUsageBoth    = "both"

	SyncScopeAll     = "all"
	SyncScopeRuntime = "runtime"
	SyncScopeBuild   = "build"
)

// NormalizeSecretUsageScope validates a secret's build/runtime usage scope.
// An empty input defaults to "runtime".
func NormalizeSecretUsageScope(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", SecretUsageRuntime:
		return SecretUsageRuntime, nil
	case SecretUsageBuild:
		return SecretUsageBuild, nil
	case SecretUsageBoth:
		return SecretUsageBoth, nil
	default:
		return "", fmt.Errorf("invalid usage_scope %q (expected runtime, build, or both)", raw)
	}
}

// NormalizeSyncSecretScope validates a sync or export secret scope filter.
// An empty input defaults to "all".
func NormalizeSyncSecretScope(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", SyncScopeAll:
		return SyncScopeAll, nil
	case SyncScopeRuntime:
		return SyncScopeRuntime, nil
	case SyncScopeBuild:
		return SyncScopeBuild, nil
	default:
		return "", fmt.Errorf("invalid secret_scope %q (expected all, runtime, or build)", raw)
	}
}

// MatchesSyncSecretScope reports whether a secret classified with usageScope
// should be included in a sync or export filtered by syncScope.
func MatchesSyncSecretScope(usageScope, syncScope string) bool {
	u := strings.ToLower(strings.TrimSpace(usageScope))
	if u == "" {
		u = SecretUsageRuntime
	}
	switch strings.ToLower(strings.TrimSpace(syncScope)) {
	case "", SyncScopeAll:
		return true
	case SyncScopeRuntime:
		return u == SecretUsageRuntime || u == SecretUsageBoth
	case SyncScopeBuild:
		return u == SecretUsageBuild || u == SecretUsageBoth
	default:
		return false
	}
}

// UpsertSecret creates a secret or appends a new encrypted version using the default/existing usage scope.
func (s *Service) UpsertSecret(ctx context.Context, projectID, envID, folderPath, key, value, description, comment, actorLabel string) (*store.Secret, error) {
	return s.UpsertSecretWithScope(ctx, projectID, envID, folderPath, key, value, description, "", comment, actorLabel)
}

// UpsertSecretWithScope creates a secret or appends a new encrypted version with an explicit build/runtime usage scope, and triggers auto-sync jobs.
// When usageScope is empty, newly created secrets default to "runtime" while existing secrets keep their current usage_scope.
func (s *Service) UpsertSecretWithScope(ctx context.Context, projectID, envID, folderPath, key, value, description, usageScope, comment, actorLabel string) (*store.Secret, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, errors.New("secret key is required")
	}
	folderPath = NormalizeFolder(folderPath)
	explicitScope := ""
	if strings.TrimSpace(usageScope) != "" {
		norm, err := NormalizeSecretUsageScope(usageScope)
		if err != nil {
			return nil, err
		}
		explicitScope = norm
	}

	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, err
	}

	valueHash := secretValueFingerprint(dek, key, []byte(value))

	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var sec store.Secret
	err = tx.QueryRow(ctx, `
		SELECT id, project_id, environment_id, folder_path, key, description, usage_scope, current_version, created_at, updated_at
		FROM secrets
		WHERE project_id = $1 AND environment_id = $2 AND folder_path = $3 AND key = $4
		FOR UPDATE
	`, proj.ID, envID, folderPath, key).Scan(
		&sec.ID, &sec.ProjectID, &sec.EnvironmentID, &sec.FolderPath, &sec.Key, &sec.Description, &sec.UsageScope, &sec.CurrentVersion, &sec.CreatedAt, &sec.UpdatedAt,
	)

	nextVersion := 1
	if errors.Is(err, pgx.ErrNoRows) {
		scope := explicitScope
		if scope == "" {
			scope = SecretUsageRuntime
		}
		sec = store.Secret{
			ID:             uuid.NewString(),
			ProjectID:      proj.ID,
			EnvironmentID:  envID,
			FolderPath:     folderPath,
			Key:            key,
			ValueHash:      valueHash,
			Description:    strings.TrimSpace(description),
			UsageScope:     scope,
			CurrentVersion: 1,
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO secrets(id, project_id, environment_id, folder_path, key, description, usage_scope, current_version, value_hash)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING created_at, updated_at
		`, sec.ID, sec.ProjectID, sec.EnvironmentID, sec.FolderPath, sec.Key, sec.Description, sec.UsageScope, sec.CurrentVersion, valueHash).Scan(&sec.CreatedAt, &sec.UpdatedAt)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		nextVersion = sec.CurrentVersion + 1
		if description != "" {
			sec.Description = strings.TrimSpace(description)
		}
		if explicitScope != "" {
			sec.UsageScope = explicitScope
		} else if strings.TrimSpace(sec.UsageScope) == "" {
			sec.UsageScope = SecretUsageRuntime
		}
		err = tx.QueryRow(ctx, `
			UPDATE secrets
			SET current_version = $2, description = $3, usage_scope = $4, value_hash = $5, updated_at = NOW()
			WHERE id = $1
			RETURNING updated_at
		`, sec.ID, nextVersion, sec.Description, sec.UsageScope, valueHash).Scan(&sec.UpdatedAt)
		if err != nil {
			return nil, err
		}
		sec.CurrentVersion = nextVersion
		sec.ValueHash = valueHash
	}

	aad := crypto.SecretAAD(proj.ID, envID, key, nextVersion)
	ct, nonce, err := crypto.EncryptAESGCM(dek, []byte(value), aad)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO secret_versions(id, secret_id, version, ciphertext, nonce, key_version, comment, created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)
	`, uuid.NewString(), sec.ID, nextVersion, ct, nonce, proj.KeyVersion, strings.TrimSpace(comment), actorLabel)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	sec.Value = value

	s.enqueueAutoSyncs(ctx, proj.ID, envID, folderPath)
	return &sec, nil
}

// BackfillSecretValueHashes populates persisted keyed value_hash fingerprints on any
// legacy secrets created prior to migration 014 so zero-secret-read MCP comparisons
// remain accurate without ever querying secret_versions.
func (s *Service) BackfillSecretValueHashes(ctx context.Context) (int, error) {
	var missing int
	if err := s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM secrets WHERE value_hash = ''`).Scan(&missing); err != nil {
		return 0, err
	}
	if missing == 0 {
		return 0, nil
	}

	rows, err := s.store.Pool.Query(ctx, `
		SELECT s.id, s.project_id, s.environment_id, s.key, s.current_version,
		       sv.ciphertext, sv.nonce, p.encrypted_dek, p.dek_nonce, p.key_version
		FROM secrets s
		JOIN projects p ON p.id = s.project_id
		JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.current_version
		WHERE s.value_hash = ''
	`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type updateItem struct {
		id   string
		hash string
	}
	dekCache := make(map[string][]byte)
	var updates []updateItem
	for rows.Next() {
		var (
			secID, projID, envID, key string
			curVer, keyVer            int
			ct, nonce, encDEK, dekN   []byte
		)
		if err := rows.Scan(&secID, &projID, &envID, &key, &curVer, &ct, &nonce, &encDEK, &dekN, &keyVer); err != nil {
			return 0, err
		}
		dek, ok := dekCache[projID]
		if !ok {
			var derr error
			dek, derr = s.cipher.DecryptWithMaster(encDEK, dekN, crypto.ProjectDEKAAD(projID, keyVer))
			if derr != nil {
				return 0, fmt.Errorf("backfill decrypt project DEK %s: %w", projID, derr)
			}
			dekCache[projID] = dek
		}
		pt, err := crypto.DecryptAESGCM(dek, ct, nonce, crypto.SecretAAD(projID, envID, key, curVer))
		if err != nil {
			return 0, fmt.Errorf("backfill decrypt secret %s: %w", key, err)
		}
		updates = append(updates, updateItem{
			id:   secID,
			hash: secretValueFingerprint(dek, key, pt),
		})
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()

	for _, u := range updates {
		if _, err := s.store.Pool.Exec(ctx, `UPDATE secrets SET value_hash = $2 WHERE id = $1 AND value_hash = ''`, u.id, u.hash); err != nil {
			return 0, err
		}
	}
	return len(updates), nil
}

// ListSecretMetadata returns secret metadata (including keyed value_hash) directly from the
// secrets table without ever touching secret_versions. Used by zero-secret-read MCP tools so
// PostgreSQL RLS can strictly deny mcp_token SELECT access to secret_versions.
func (s *Service) ListSecretMetadata(ctx context.Context, projectID, envID, folderPath string) ([]store.Secret, error) {
	query := `
		SELECT id, project_id, environment_id, folder_path, key, description, usage_scope,
		       current_version, value_hash, created_at, updated_at
		FROM secrets
		WHERE project_id = $1 AND environment_id = $2
	`
	args := []any{projectID, envID}
	if folderPath != "" && folderPath != "*" {
		query += ` AND folder_path = $3`
		args = append(args, NormalizeFolder(folderPath))
	}
	query += ` ORDER BY folder_path ASC, key ASC`

	rows, err := s.store.DB(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.Secret{}
	for rows.Next() {
		var sec store.Secret
		if err := rows.Scan(
			&sec.ID, &sec.ProjectID, &sec.EnvironmentID, &sec.FolderPath, &sec.Key,
			&sec.Description, &sec.UsageScope, &sec.CurrentVersion, &sec.ValueHash,
			&sec.CreatedAt, &sec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, rows.Err()
}

// ListSecrets returns all decrypted secrets for a project/environment (and optional folder filter).
func (s *Service) ListSecrets(ctx context.Context, projectID, envID, folderPath string) ([]store.Secret, error) {
	return s.ListSecretsWithValues(ctx, projectID, envID, folderPath, true)
}

// ListSecretsWithValues lists secrets for a project/environment. When includeValues is false,
// plaintext values are omitted while a keyed value_hash fingerprint is still populated for comparison.
func (s *Service) ListSecretsWithValues(ctx context.Context, projectID, envID, folderPath string, includeValues bool) ([]store.Secret, error) {
	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, err
	}

	query := `
		SELECT s.id, s.project_id, s.environment_id, s.folder_path, s.key, s.description, s.usage_scope,
		       s.current_version, s.created_at, s.updated_at, sv.ciphertext, sv.nonce
		FROM secrets s
		JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.current_version
		WHERE s.project_id = $1 AND s.environment_id = $2
	`
	args := []any{proj.ID, envID}
	if folderPath != "" && folderPath != "*" {
		query += ` AND s.folder_path = $3`
		args = append(args, NormalizeFolder(folderPath))
	}
	query += ` ORDER BY s.folder_path ASC, s.key ASC`

	rows, err := s.store.DB(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.Secret{}
	for rows.Next() {
		var sec store.Secret
		var ct, nonce []byte
		if err := rows.Scan(
			&sec.ID, &sec.ProjectID, &sec.EnvironmentID, &sec.FolderPath, &sec.Key,
			&sec.Description, &sec.UsageScope, &sec.CurrentVersion, &sec.CreatedAt, &sec.UpdatedAt, &ct, &nonce,
		); err != nil {
			return nil, err
		}
		pt, err := crypto.DecryptAESGCM(dek, ct, nonce, crypto.SecretAAD(proj.ID, envID, sec.Key, sec.CurrentVersion))
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %s: %w", sec.Key, err)
		}
		sec.ValueHash = secretValueFingerprint(dek, sec.Key, pt)
		if includeValues {
			sec.Value = string(pt)
		}
		out = append(out, sec)
	}
	return out, nil
}

// GetSecret fetches and decrypts a single secret by ID along with its owning environment slug.
func (s *Service) GetSecret(ctx context.Context, projectID, secretID string) (*store.Secret, string, error) {
	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, "", err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, "", err
	}

	var sec store.Secret
	var envSlug string
	var ct, nonce []byte
	err = s.store.DB(ctx).QueryRow(ctx, `
		SELECT s.id, s.project_id, s.environment_id, e.slug, s.folder_path, s.key, s.description, s.usage_scope,
		       s.current_version, s.created_at, s.updated_at, sv.ciphertext, sv.nonce
		FROM secrets s
		JOIN environments e ON e.id = s.environment_id
		JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.current_version
		WHERE s.id = $1 AND s.project_id = $2
	`, secretID, proj.ID).Scan(
		&sec.ID, &sec.ProjectID, &sec.EnvironmentID, &envSlug, &sec.FolderPath, &sec.Key,
		&sec.Description, &sec.UsageScope, &sec.CurrentVersion, &sec.CreatedAt, &sec.UpdatedAt, &ct, &nonce,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", errors.New("secret not found")
	}
	if err != nil {
		return nil, "", err
	}
	pt, err := crypto.DecryptAESGCM(dek, ct, nonce, crypto.SecretAAD(proj.ID, sec.EnvironmentID, sec.Key, sec.CurrentVersion))
	if err != nil {
		return nil, "", fmt.Errorf("decrypt secret %s: %w", sec.Key, err)
	}
	sec.Value = string(pt)
	sec.ValueHash = secretValueFingerprint(dek, sec.Key, pt)
	return &sec, envSlug, nil
}

// GetSecretMeta returns the key and owning environment slug for secretID without decrypting.
func (s *Service) GetSecretMeta(ctx context.Context, projectID, secretID string) (key, envSlug string, err error) {
	err = s.store.DB(ctx).QueryRow(ctx, `
		SELECT s.key, e.slug
		FROM secrets s
		JOIN environments e ON e.id = s.environment_id
		WHERE s.id = $1 AND s.project_id = $2
	`, secretID, projectID).Scan(&key, &envSlug)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errors.New("secret not found")
	}
	return key, envSlug, err
}

// GetSecretsMap returns key->value for all secrets in a given project, environment, and folder (used by Agent Vault).
func (s *Service) GetSecretsMap(ctx context.Context, projectID, envID, folderPath string) (map[string]string, error) {
	return s.GetSecretsMapByScope(ctx, projectID, envID, folderPath, SyncScopeAll)
}

// GetSecretsMapByScope returns key->value filtered by a sync secret_scope ("all", "runtime", or "build").
func (s *Service) GetSecretsMapByScope(ctx context.Context, projectID, envID, folderPath, syncScope string) (map[string]string, error) {
	normScope, err := NormalizeSyncSecretScope(syncScope)
	if err != nil {
		return nil, err
	}
	list, err := s.ListSecrets(ctx, projectID, envID, folderPath)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(list))
	for _, sec := range list {
		if MatchesSyncSecretScope(sec.UsageScope, normScope) {
			m[sec.Key] = sec.Value
		}
	}
	return m, nil
}

// GetSecretEnvSlug returns the environment slug owning secretID within projectID.
func (s *Service) GetSecretEnvSlug(ctx context.Context, projectID, secretID string) (string, error) {
	var slug string
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT e.slug
		FROM secrets s
		JOIN environments e ON e.id = s.environment_id
		WHERE s.id = $1 AND s.project_id = $2
	`, secretID, projectID).Scan(&slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("secret not found")
	}
	return slug, err
}

func (s *Service) DeleteSecret(ctx context.Context, projectID, secretID string) error {
	var envID, folderPath string
	err := s.store.DB(ctx).QueryRow(ctx, `
		DELETE FROM secrets WHERE id = $1 AND project_id = $2
		RETURNING environment_id, folder_path
	`, secretID, projectID).Scan(&envID, &folderPath)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("secret not found")
	}
	if err != nil {
		return err
	}
	s.enqueueAutoSyncs(ctx, projectID, envID, folderPath)
	return nil
}

func (s *Service) ListSecretVersions(ctx context.Context, projectID, secretID string) ([]store.SecretVersion, error) {
	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, err
	}

	var envID, key string
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT environment_id, key FROM secrets WHERE id = $1 AND project_id = $2`, secretID, proj.ID).Scan(&envID, &key); err != nil {
		return nil, errors.New("secret not found")
	}

	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, secret_id, version, ciphertext, nonce, key_version, comment, created_by, created_at
		FROM secret_versions WHERE secret_id = $1 ORDER BY version DESC
	`, secretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	versions := []store.SecretVersion{}
	for rows.Next() {
		var v store.SecretVersion
		var ct, nonce []byte
		if err := rows.Scan(&v.ID, &v.SecretID, &v.Version, &ct, &nonce, &v.KeyVersion, &v.Comment, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		pt, err := crypto.DecryptAESGCM(dek, ct, nonce, crypto.SecretAAD(proj.ID, envID, key, v.Version))
		if err != nil {
			return nil, err
		}
		v.Value = string(pt)
		versions = append(versions, v)
	}
	return versions, nil
}

func (s *Service) RollbackSecret(ctx context.Context, projectID, secretID string, targetVersion int, actorLabel string) (*store.Secret, error) {
	versions, err := s.ListSecretVersions(ctx, projectID, secretID)
	if err != nil {
		return nil, err
	}
	var targetVal string
	found := false
	for _, v := range versions {
		if v.Version == targetVersion {
			targetVal = v.Value
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("version %d not found", targetVersion)
	}

	var envID, folderPath, key, desc, usageScope string
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT environment_id, folder_path, key, description, usage_scope FROM secrets WHERE id = $1 AND project_id = $2`, secretID, projectID).Scan(&envID, &folderPath, &key, &desc, &usageScope); err != nil {
		return nil, err
	}
	return s.UpsertSecretWithScope(ctx, projectID, envID, folderPath, key, targetVal, desc, usageScope, fmt.Sprintf("Rollback to v%d", targetVersion), actorLabel)
}

// CopySecrets copies secrets from sourceEnvID into targetEnvID (optionally restricted to selected keys).
func (s *Service) CopySecrets(ctx context.Context, projectID, sourceEnvID, targetEnvID, folderPath string, keys []string, overwrite bool, actor string) (copied int, skipped int, err error) {
	if sourceEnvID == targetEnvID {
		return 0, 0, errors.New("source and target environments must differ")
	}
	if folderPath == "" {
		folderPath = "*"
	}
	srcSecrets, err := s.ListSecrets(ctx, projectID, sourceEnvID, folderPath)
	if err != nil {
		return 0, 0, err
	}
	dstSecrets, err := s.ListSecrets(ctx, projectID, targetEnvID, folderPath)
	if err != nil {
		return 0, 0, err
	}
	existing := make(map[string]bool, len(dstSecrets))
	for _, ds := range dstSecrets {
		existing[ds.FolderPath+"::"+ds.Key] = true
	}
	keyFilter := make(map[string]bool, len(keys))
	for _, k := range keys {
		if tk := strings.TrimSpace(k); tk != "" {
			keyFilter[tk] = true
		}
	}
	for _, sec := range srcSecrets {
		if len(keyFilter) > 0 && !keyFilter[sec.Key] {
			continue
		}
		if !overwrite && existing[sec.FolderPath+"::"+sec.Key] {
			skipped++
			continue
		}
		if _, err := s.UpsertSecretWithScope(ctx, projectID, targetEnvID, sec.FolderPath, sec.Key, sec.Value, sec.Description, sec.UsageScope, "Copied from another environment", actor); err != nil {
			return copied, skipped, err
		}
		copied++
	}
	return copied, skipped, nil
}

func (s *Service) enqueueAutoSyncs(ctx context.Context, projectID, envID, folderPath string) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT sy.id FROM secret_syncs sy
		WHERE sy.project_id = $1
		  AND (
			sy.environment_id = $2
			OR (
				sy.environment_id IS NULL
				AND EXISTS (
					SELECT 1 FROM environments e
					WHERE e.id = $2 AND jsonb_array_length(COALESCE(e.coolify_targets, '[]'::jsonb)) > 0
				)
			)
		  )
		  AND (sy.folder_path = $3 OR sy.folder_path = '*')
		  AND sy.enabled = TRUE AND sy.auto_sync = TRUE
	`, projectID, envID, folderPath)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var syncID string
		if err := rows.Scan(&syncID); err == nil {
			_ = s.store.EnqueueJob(ctx, "sync.run", map[string]string{
				"sync_id": syncID,
				"trigger": "auto",
				"env_id":  envID,
			})
		}
	}
}
