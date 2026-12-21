package vault

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"
)

var slugRegex = regexp.MustCompile(`[^a-z0-9-]+`)

type Service struct {
	store  *store.Store
	cipher *crypto.Cipher
}

func NewService(st *store.Store, c *crypto.Cipher) *Service {
	return &Service{store: st, cipher: c}
}

func Slugify(input string) string {
	s := strings.ToLower(strings.TrimSpace(input))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	s = slugRegex.ReplaceAllString(s, "")
	s = strings.Trim(s, "-")
	if s == "" {
		return "project-" + uuid.NewString()[:8]
	}
	return s
}

func NormalizeFolder(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

// CreateProject creates a new project with a freshly generated AES-256 DEK and default environments.
func (s *Service) CreateProject(ctx context.Context, name, slug, description, createdBy string) (*store.Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("project name is required")
	}
	if strings.TrimSpace(slug) == "" {
		slug = Slugify(name)
	} else {
		slug = Slugify(slug)
	}

	projID := uuid.NewString()
	dek, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	encDEK, dekNonce, err := s.cipher.EncryptWithMaster(dek, crypto.ProjectDEKAAD(projID, 1))
	if err != nil {
		return nil, err
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var creator *string
	if createdBy != "" {
		creator = &createdBy
	}

	p := &store.Project{
		ID:          projID,
		Slug:        slug,
		Name:        name,
		Description: strings.TrimSpace(description),
		KeyVersion:  1,
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO projects(id, slug, name, description, encrypted_dek, dek_nonce, key_version, created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING created_at, updated_at
	`, p.ID, p.Slug, p.Name, p.Description, encDEK, dekNonce, p.KeyVersion, creator).Scan(&p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("create project: %w", err)
	}

	if createdBy != "" {
		_, _ = tx.Exec(ctx, `INSERT INTO project_members(project_id, user_id, role) VALUES($1,$2,'owner') ON CONFLICT DO NOTHING`, p.ID, createdBy)
		p.ProjectRole = "owner"
	}

	defaultEnvs := []struct{ slug, name string }{
		{"development", "Development"},
		{"staging", "Staging"},
		{"production", "Production"},
	}
	for i, e := range defaultEnvs {
		env := store.Environment{
			ID:        uuid.NewString(),
			ProjectID: p.ID,
			Slug:      e.slug,
			Name:      e.name,
			Position:  i,
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO environments(id, project_id, slug, name, position)
			VALUES($1,$2,$3,$4,$5)
			RETURNING created_at
		`, env.ID, env.ProjectID, env.Slug, env.Name, env.Position).Scan(&env.CreatedAt)
		if err != nil {
			return nil, err
		}
		p.Environments = append(p.Environments, env)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Service) ListProjects(ctx context.Context, userID, globalRole string) ([]store.Project, error) {
	var (
		query string
		args  []any
	)
	switch strings.ToLower(strings.TrimSpace(globalRole)) {
	case "owner":
		query = `
			SELECT p.id, p.slug, p.name, p.description, p.key_version, 'owner' AS project_role, p.created_at, p.updated_at,
			       (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
			       (SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
			       (SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
			FROM projects p
			ORDER BY p.created_at ASC
		`
	case "admin":
		if strings.TrimSpace(userID) == "" {
			query = `
				SELECT p.id, p.slug, p.name, p.description, p.key_version, 'admin' AS project_role, p.created_at, p.updated_at,
				       (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
				       (SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
				       (SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
				FROM projects p
				ORDER BY p.created_at ASC
			`
		} else {
			query = `
				SELECT p.id, p.slug, p.name, p.description, p.key_version,
				       CASE WHEN pm.role = 'owner' THEN 'owner' ELSE 'admin' END AS project_role,
				       p.created_at, p.updated_at,
				       (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
				       (SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
				       (SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
				FROM projects p
				LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1
				ORDER BY p.created_at ASC
			`
			args = []any{userID}
		}
	default:
		if strings.TrimSpace(userID) == "" {
			return []store.Project{}, nil
		}
		query = `
			SELECT p.id, p.slug, p.name, p.description, p.key_version, pm.role AS project_role, p.created_at, p.updated_at,
			       (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
			       (SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
			       (SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
			FROM projects p
			JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1
			ORDER BY p.created_at ASC
		`
		args = []any{userID}
	}

	rows, err := s.store.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := []store.Project{}
	for rows.Next() {
		var p store.Project
		if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.KeyVersion, &p.ProjectRole, &p.CreatedAt, &p.UpdatedAt, &p.SecretCount, &p.SyncCount, &p.FindingCount); err != nil {
			return nil, err
		}
		envs, err := s.ListEnvironments(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		p.Environments = envs
		projects = append(projects, p)
	}
	return projects, nil
}

func (s *Service) GetProject(ctx context.Context, idOrSlug string) (*store.Project, error) {
	var p store.Project
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, slug, name, description, encrypted_dek, dek_nonce, key_version, created_at, updated_at
		FROM projects
		WHERE id::text = $1 OR slug = $1
		LIMIT 1
	`, idOrSlug).Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.EncryptedDEK, &p.DEKNonce, &p.KeyVersion, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("project not found")
	}
	if err != nil {
		return nil, err
	}
	envs, err := s.ListEnvironments(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	p.Environments = envs
	return &p, nil
}

func (s *Service) UpdateProject(ctx context.Context, projectID, name, description string) (*store.Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("project name is required")
	}
	description = strings.TrimSpace(description)
	tag, err := s.store.Pool.Exec(ctx, `
		UPDATE projects SET name = $2, description = $3, updated_at = NOW()
		WHERE id = $1
	`, projectID, name, description)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, errors.New("project not found")
	}
	return s.GetProject(ctx, projectID)
}

func (s *Service) UpdateEnvironment(ctx context.Context, projectID, envID, name string) (*store.Environment, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("environment name is required")
	}
	var env store.Environment
	err := s.store.Pool.QueryRow(ctx, `
		UPDATE environments SET name = $3
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, slug, name, position, created_at
	`, envID, projectID, name).Scan(&env.ID, &env.ProjectID, &env.Slug, &env.Name, &env.Position, &env.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("environment not found")
	}
	if err != nil {
		return nil, err
	}
	return &env, nil
}

func (s *Service) DeleteEnvironment(ctx context.Context, projectID, envID string) error {
	var total int
	if err := s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM environments WHERE project_id = $1`, projectID).Scan(&total); err != nil {
		return err
	}
	if total <= 1 {
		return errors.New("cannot delete the last remaining environment in a project")
	}
	tag, err := s.store.Pool.Exec(ctx, `DELETE FROM environments WHERE id = $1 AND project_id = $2`, envID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("environment not found")
	}
	return nil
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
		if _, err := s.UpsertSecret(ctx, projectID, targetEnvID, sec.FolderPath, sec.Key, sec.Value, sec.Description, "Copied from another environment", actor); err != nil {
			return copied, skipped, err
		}
		copied++
	}
	return copied, skipped, nil
}

func (s *Service) DeleteProject(ctx context.Context, projectID string) error {
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projectID)
	return err
}

func (s *Service) ListEnvironments(ctx context.Context, projectID string) ([]store.Environment, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, project_id, slug, name, position, created_at
		FROM environments WHERE project_id = $1 ORDER BY position ASC, created_at ASC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	envs := []store.Environment{}
	for rows.Next() {
		var e store.Environment
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.Position, &e.CreatedAt); err != nil {
			return nil, err
		}
		envs = append(envs, e)
	}
	return envs, nil
}

func (s *Service) CreateEnvironment(ctx context.Context, projectID, name, slug string) (*store.Environment, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("environment name is required")
	}
	if strings.TrimSpace(slug) == "" {
		slug = Slugify(name)
	} else {
		slug = Slugify(slug)
	}
	var maxPos int
	_ = s.store.Pool.QueryRow(ctx, `SELECT COALESCE(MAX(position), -1) FROM environments WHERE project_id = $1`, projectID).Scan(&maxPos)
	e := &store.Environment{
		ID:        uuid.NewString(),
		ProjectID: projectID,
		Slug:      slug,
		Name:      name,
		Position:  maxPos + 1,
	}
	err := s.store.Pool.QueryRow(ctx, `
		INSERT INTO environments(id, project_id, slug, name, position)
		VALUES($1,$2,$3,$4,$5)
		RETURNING created_at
	`, e.ID, e.ProjectID, e.Slug, e.Name, e.Position).Scan(&e.CreatedAt)
	if err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Service) ResolveEnvironment(ctx context.Context, projectID, envIDOrSlug string) (*store.Environment, error) {
	var e store.Environment
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, project_id, slug, name, position, created_at
		FROM environments
		WHERE project_id = $1 AND (id::text = $2 OR slug = $2)
		LIMIT 1
	`, projectID, envIDOrSlug).Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.Position, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("environment %q not found", envIDOrSlug)
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Service) decryptProjectDEK(p *store.Project) ([]byte, error) {
	return s.cipher.DecryptWithMaster(p.EncryptedDEK, p.DEKNonce, crypto.ProjectDEKAAD(p.ID, p.KeyVersion))
}

// UpsertSecret creates a secret or appends a new encrypted version, and triggers auto-sync jobs.
func (s *Service) UpsertSecret(ctx context.Context, projectID, envID, folderPath, key, value, description, comment, actorLabel string) (*store.Secret, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, errors.New("secret key is required")
	}
	folderPath = NormalizeFolder(folderPath)

	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, err
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var sec store.Secret
	err = tx.QueryRow(ctx, `
		SELECT id, project_id, environment_id, folder_path, key, description, current_version, created_at, updated_at
		FROM secrets
		WHERE project_id = $1 AND environment_id = $2 AND folder_path = $3 AND key = $4
		FOR UPDATE
	`, proj.ID, envID, folderPath, key).Scan(
		&sec.ID, &sec.ProjectID, &sec.EnvironmentID, &sec.FolderPath, &sec.Key, &sec.Description, &sec.CurrentVersion, &sec.CreatedAt, &sec.UpdatedAt,
	)

	nextVersion := 1
	if errors.Is(err, pgx.ErrNoRows) {
		sec = store.Secret{
			ID:             uuid.NewString(),
			ProjectID:      proj.ID,
			EnvironmentID:  envID,
			FolderPath:     folderPath,
			Key:            key,
			Description:    strings.TrimSpace(description),
			CurrentVersion: 1,
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO secrets(id, project_id, environment_id, folder_path, key, description, current_version)
			VALUES($1,$2,$3,$4,$5,$6,$7)
			RETURNING created_at, updated_at
		`, sec.ID, sec.ProjectID, sec.EnvironmentID, sec.FolderPath, sec.Key, sec.Description, sec.CurrentVersion).Scan(&sec.CreatedAt, &sec.UpdatedAt)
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
		err = tx.QueryRow(ctx, `
			UPDATE secrets
			SET current_version = $2, description = $3, updated_at = NOW()
			WHERE id = $1
			RETURNING updated_at
		`, sec.ID, nextVersion, sec.Description).Scan(&sec.UpdatedAt)
		if err != nil {
			return nil, err
		}
		sec.CurrentVersion = nextVersion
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

// ListSecrets returns all decrypted secrets for a project/environment (and optional folder filter).
func (s *Service) ListSecrets(ctx context.Context, projectID, envID, folderPath string) ([]store.Secret, error) {
	proj, err := s.GetProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	dek, err := s.decryptProjectDEK(proj)
	if err != nil {
		return nil, err
	}

	query := `
		SELECT s.id, s.project_id, s.environment_id, s.folder_path, s.key, s.description,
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

	rows, err := s.store.Pool.Query(ctx, query, args...)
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
			&sec.Description, &sec.CurrentVersion, &sec.CreatedAt, &sec.UpdatedAt, &ct, &nonce,
		); err != nil {
			return nil, err
		}
		pt, err := crypto.DecryptAESGCM(dek, ct, nonce, crypto.SecretAAD(proj.ID, envID, sec.Key, sec.CurrentVersion))
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %s: %w", sec.Key, err)
		}
		sec.Value = string(pt)
		out = append(out, sec)
	}
	return out, nil
}

// GetSecretsMap returns key->value for a given project, environment, and folder (used by Sync Engine & Agent Vault).
func (s *Service) GetSecretsMap(ctx context.Context, projectID, envID, folderPath string) (map[string]string, error) {
	list, err := s.ListSecrets(ctx, projectID, envID, folderPath)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(list))
	for _, sec := range list {
		m[sec.Key] = sec.Value
	}
	return m, nil
}

// ListProjectsForToken returns strictly the single project bound to a service token.
func (s *Service) ListProjectsForToken(ctx context.Context, projectID string) ([]store.Project, error) {
	if strings.TrimSpace(projectID) == "" {
		return []store.Project{}, nil
	}
	var p store.Project
	err := s.store.Pool.QueryRow(ctx, `
		SELECT p.id, p.slug, p.name, p.description, p.key_version, '' AS project_role, p.created_at, p.updated_at,
		       (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
		       (SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
		       (SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
		FROM projects p
		WHERE p.id = $1
	`, projectID).Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.KeyVersion, &p.ProjectRole, &p.CreatedAt, &p.UpdatedAt, &p.SecretCount, &p.SyncCount, &p.FindingCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return []store.Project{}, nil
	}
	if err != nil {
		return nil, err
	}
	envs, err := s.ListEnvironments(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	p.Environments = envs
	return []store.Project{p}, nil
}

// GetSecretEnvSlug returns the environment slug owning secretID within projectID.
func (s *Service) GetSecretEnvSlug(ctx context.Context, projectID, secretID string) (string, error) {
	var slug string
	err := s.store.Pool.QueryRow(ctx, `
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
	err := s.store.Pool.QueryRow(ctx, `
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
	if err := s.store.Pool.QueryRow(ctx, `SELECT environment_id, key FROM secrets WHERE id = $1 AND project_id = $2`, secretID, proj.ID).Scan(&envID, &key); err != nil {
		return nil, errors.New("secret not found")
	}

	rows, err := s.store.Pool.Query(ctx, `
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

	var envID, folderPath, key, desc string
	if err := s.store.Pool.QueryRow(ctx, `SELECT environment_id, folder_path, key, description FROM secrets WHERE id = $1 AND project_id = $2`, secretID, projectID).Scan(&envID, &folderPath, &key, &desc); err != nil {
		return nil, err
	}
	return s.UpsertSecret(ctx, projectID, envID, folderPath, key, targetVal, desc, fmt.Sprintf("Rollback to v%d", targetVersion), actorLabel)
}

func (s *Service) enqueueAutoSyncs(ctx context.Context, projectID, envID, folderPath string) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id FROM secret_syncs
		WHERE project_id = $1 AND environment_id = $2
		  AND (folder_path = $3 OR folder_path = '*')
		  AND enabled = TRUE AND auto_sync = TRUE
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
			})
		}
	}
}

// ParseImport parses .env, flat JSON object, or Infisical JSON export ({ "secrets": [...] } or [ { "secretKey": ..., "secretValue": ... } ]).
func ParseImport(raw, format string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]string{}, nil
	}
	if format == "" || format == "auto" {
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			format = "json"
		} else {
			format = "dotenv"
		}
	}
	out := map[string]string{}
	switch format {
	case "json", "infisical":
		// Try array of Infisical objects first
		var infArr []struct {
			SecretKey   string `json:"secretKey"`
			SecretValue string `json:"secretValue"`
			Key         string `json:"key"`
			Value       string `json:"value"`
		}
		if err := json.Unmarshal([]byte(raw), &infArr); err == nil && len(infArr) > 0 {
			for _, item := range infArr {
				k := item.SecretKey
				v := item.SecretValue
				if k == "" {
					k = item.Key
					v = item.Value
				}
				if k != "" {
					out[k] = v
				}
			}
			return out, nil
		}
		// Try wrapped Infisical object { "secrets": [...] }
		var wrapped struct {
			Secrets []struct {
				SecretKey   string `json:"secretKey"`
				SecretValue string `json:"secretValue"`
				Key         string `json:"key"`
				Value       string `json:"value"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal([]byte(raw), &wrapped); err == nil && len(wrapped.Secrets) > 0 {
			for _, item := range wrapped.Secrets {
				k := item.SecretKey
				v := item.SecretValue
				if k == "" {
					k = item.Key
					v = item.Value
				}
				if k != "" {
					out[k] = v
				}
			}
			return out, nil
		}
		// Try flat JSON map
		var flat map[string]any
		if err := json.Unmarshal([]byte(raw), &flat); err != nil {
			return nil, fmt.Errorf("invalid json import: %w", err)
		}
		for k, v := range flat {
			out[k] = fmt.Sprint(v)
		}
		return out, nil

	case "dotenv":
		scanner := bufio.NewScanner(strings.NewReader(raw))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			idx := strings.IndexByte(line, '=')
			if idx <= 0 {
				continue
			}
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
				v = v[1 : len(v)-1]
			}
			v = strings.ReplaceAll(v, `\n`, "\n")
			if k != "" {
				out[k] = v
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported import format %q", format)
	}
}

// FormatExport renders secrets as dotenv, json, or yaml.
func FormatExport(secrets []store.Secret, format string) (string, string, error) {
	m := make(map[string]string, len(secrets))
	keys := make([]string, 0, len(secrets))
	for _, s := range secrets {
		m[s.Key] = s.Value
		keys = append(keys, s.Key)
	}
	sort.Strings(keys)

	switch strings.ToLower(format) {
	case "", "dotenv", "env":
		var b strings.Builder
		for _, k := range keys {
			v := m[k]
			if strings.ContainsAny(v, " \t\n\"'#") {
				escaped := strings.ReplaceAll(v, `\`, `\\`)
				escaped = strings.ReplaceAll(escaped, `"`, `\"`)
				escaped = strings.ReplaceAll(escaped, "\n", `\n`)
				fmt.Fprintf(&b, "%s=\"%s\"\n", k, escaped)
			} else {
				fmt.Fprintf(&b, "%s=%s\n", k, v)
			}
		}
		return b.String(), "text/plain; charset=utf-8", nil
	case "json":
		b, err := json.MarshalIndent(m, "", "  ")
		return string(b), "application/json", err
	case "yaml", "yml":
		b, err := yaml.Marshal(m)
		return string(b), "application/x-yaml", err
	default:
		return "", "", fmt.Errorf("unsupported export format %q", format)
	}
}
