package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var slugRegex = regexp.MustCompile(`[^a-z0-9-]+`)

const projectStatsColumns = `
	(SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count,
	(SELECT COUNT(*) FROM secret_syncs sy WHERE sy.project_id = p.id) AS sync_count,
	(SELECT COUNT(*) FROM radar_findings rf WHERE rf.project_id = p.id AND rf.status = 'open') AS finding_count
`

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

// FallbackDefaultEnvironments returns the built-in default environments used
// before an admin customizes Global Settings.
func FallbackDefaultEnvironments() []store.DefaultEnvironmentSpec {
	return []store.DefaultEnvironmentSpec{
		{Slug: "development", Name: "Development"},
		{Slug: "staging", Name: "Staging"},
		{Slug: "production", Name: "Production"},
	}
}

// GetGlobalSettings loads the workspace-wide global settings row (falling back to built-in defaults).
func (s *Service) GetGlobalSettings(ctx context.Context) (*store.GlobalSettings, error) {
	var raw []byte
	var cfg store.GlobalSettings
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT default_environments, updated_at
		FROM global_settings
		WHERE id = 'default'
	`).Scan(&raw, &cfg.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return &store.GlobalSettings{DefaultEnvironments: FallbackDefaultEnvironments()}, nil
	}
	if err != nil {
		return nil, err
	}
	var envs []store.DefaultEnvironmentSpec
	if err := json.Unmarshal(raw, &envs); err != nil || len(envs) == 0 {
		envs = FallbackDefaultEnvironments()
	}
	cfg.DefaultEnvironments = envs
	return &cfg, nil
}

// UpdateGlobalSettings validates and persists default environments applied to newly created projects.
func (s *Service) UpdateGlobalSettings(ctx context.Context, envs []store.DefaultEnvironmentSpec) (*store.GlobalSettings, error) {
	if len(envs) == 0 {
		return nil, errors.New("at least one default environment is required")
	}
	if len(envs) > 20 {
		return nil, errors.New("at most 20 default environments are allowed")
	}
	cleaned := make([]store.DefaultEnvironmentSpec, 0, len(envs))
	seen := make(map[string]bool, len(envs))
	for _, e := range envs {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			return nil, errors.New("environment name is required")
		}
		if len(name) > 64 {
			return nil, fmt.Errorf("environment name %q exceeds 64 characters", name)
		}
		slugInput := strings.TrimSpace(e.Slug)
		if slugInput == "" {
			slugInput = name
		}
		slug := Slugify(slugInput)
		if seen[slug] {
			return nil, fmt.Errorf("duplicate default environment slug %q", slug)
		}
		seen[slug] = true
		cleaned = append(cleaned, store.DefaultEnvironmentSpec{Slug: slug, Name: name})
	}

	raw, err := json.Marshal(cleaned)
	if err != nil {
		return nil, err
	}
	var cfg store.GlobalSettings
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO global_settings(id, default_environments, updated_at)
		VALUES('default', $1, NOW())
		ON CONFLICT (id) DO UPDATE
		SET default_environments = EXCLUDED.default_environments,
		    updated_at = NOW()
		RETURNING updated_at
	`, raw).Scan(&cfg.UpdatedAt)
	if err != nil {
		return nil, err
	}
	cfg.DefaultEnvironments = cleaned
	return &cfg, nil
}

// CreateProject creates a new project with a freshly generated AES-256 DEK and configured default environments.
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

	tx, err := s.store.BeginTx(ctx)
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
		if _, err := tx.Exec(ctx, `INSERT INTO project_members(project_id, user_id, role) VALUES($1,$2,'owner') ON CONFLICT DO NOTHING`, p.ID, createdBy); err != nil {
			return nil, fmt.Errorf("seed project owner: %w", err)
		}
		p.ProjectRole = "owner"
	}

	globalCfg, err := s.GetGlobalSettings(ctx)
	var defaultEnvs []store.DefaultEnvironmentSpec
	if err == nil && globalCfg != nil && len(globalCfg.DefaultEnvironments) > 0 {
		defaultEnvs = globalCfg.DefaultEnvironments
	} else {
		defaultEnvs = FallbackDefaultEnvironments()
	}
	for i, e := range defaultEnvs {
		env := store.Environment{
			ID:             uuid.NewString(),
			ProjectID:      p.ID,
			Slug:           e.Slug,
			Name:           e.Name,
			Position:       i,
			CoolifyTargets: []store.CoolifyEnvTarget{},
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
	cleanUserID := strings.TrimSpace(userID)
	var (
		roleExpr string
		favExpr  string
		joinSQL  string
		args     []any
	)
	if cleanUserID != "" {
		favExpr = "(upf.project_id IS NOT NULL)"
		args = []any{cleanUserID}
	} else {
		favExpr = "FALSE"
	}

	switch strings.ToLower(strings.TrimSpace(globalRole)) {
	case "owner":
		roleExpr = "'owner'"
		if cleanUserID != "" {
			joinSQL = "LEFT JOIN user_project_favorites upf ON upf.project_id = p.id AND upf.user_id = $1"
		}
	case "admin":
		if cleanUserID == "" {
			roleExpr = "'admin'"
		} else {
			roleExpr = "CASE WHEN pm.role = 'owner' THEN 'owner' ELSE 'admin' END"
			joinSQL = `
				LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1
				LEFT JOIN user_project_favorites upf ON upf.project_id = p.id AND upf.user_id = $1
			`
		}
	default:
		if cleanUserID == "" {
			return []store.Project{}, nil
		}
		roleExpr = "pm.role"
		joinSQL = `
			JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1
			LEFT JOIN user_project_favorites upf ON upf.project_id = p.id AND upf.user_id = $1
		`
	}

	query := fmt.Sprintf(`
		SELECT p.id, p.slug, p.name, p.description, p.key_version, %s AS project_role, p.created_at, p.updated_at,
		       %s, %s AS is_favorite
		FROM projects p
		%s
		ORDER BY p.created_at ASC
	`, roleExpr, projectStatsColumns, favExpr, joinSQL)

	rows, err := s.store.DB(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := []store.Project{}
	projectIDs := []string{}
	for rows.Next() {
		var p store.Project
		if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.KeyVersion, &p.ProjectRole, &p.CreatedAt, &p.UpdatedAt, &p.SecretCount, &p.SyncCount, &p.FindingCount, &p.IsFavorite); err != nil {
			return nil, err
		}
		p.Environments = []store.Environment{}
		projects = append(projects, p)
		projectIDs = append(projectIDs, p.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	if len(projectIDs) > 0 {
		envsByProj, err := s.listEnvironmentsByProjects(ctx, projectIDs)
		if err != nil {
			return nil, err
		}
		providersByProj, err := s.listSyncProvidersByProjects(ctx, projectIDs)
		if err != nil {
			return nil, err
		}
		for i := range projects {
			if envs, ok := envsByProj[projects[i].ID]; ok {
				projects[i].Environments = envs
			}
			if provs, ok := providersByProj[projects[i].ID]; ok {
				projects[i].SyncProviders = provs
			}
		}
	}
	return projects, nil
}

func (s *Service) listSyncProvidersByProjects(ctx context.Context, projectIDs []string) (map[string][]string, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT DISTINCT sy.project_id, sc.provider
		FROM secret_syncs sy
		JOIN sync_connections sc ON sc.id = sy.connection_id
		WHERE sy.project_id = ANY($1::uuid[])
		ORDER BY sy.project_id ASC, sc.provider ASC
	`, projectIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string][]string, len(projectIDs))
	for rows.Next() {
		var projID, prov string
		if err := rows.Scan(&projID, &prov); err != nil {
			return nil, err
		}
		out[projID] = append(out[projID], prov)
	}
	return out, rows.Err()
}

func (s *Service) listEnvironmentsByProjects(ctx context.Context, projectIDs []string) (map[string][]store.Environment, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, project_id, slug, name, position, COALESCE(coolify_targets, '[]'::jsonb), created_at
		FROM environments
		WHERE project_id = ANY($1::uuid[])
		ORDER BY project_id ASC, position ASC, created_at ASC
	`, projectIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string][]store.Environment, len(projectIDs))
	for rows.Next() {
		var e store.Environment
		var rawTargets []byte
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.Position, &rawTargets, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.CoolifyTargets = unmarshalCoolifyTargets(rawTargets)
		out[e.ProjectID] = append(out[e.ProjectID], e)
	}
	return out, rows.Err()
}

// SetProjectFavorite pins or unpins a project for a specific user.
func (s *Service) SetProjectFavorite(ctx context.Context, userID, projectID string, favorite bool) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(projectID) == "" {
		return errors.New("user_id and project_id are required")
	}
	if favorite {
		_, err := s.store.DB(ctx).Exec(ctx, `
			INSERT INTO user_project_favorites(user_id, project_id)
			VALUES($1, $2)
			ON CONFLICT (user_id, project_id) DO NOTHING
		`, userID, projectID)
		return err
	}
	_, err := s.store.DB(ctx).Exec(ctx, `
		DELETE FROM user_project_favorites
		WHERE user_id = $1 AND project_id = $2
	`, userID, projectID)
	return err
}

// ListProjectsForToken returns strictly the single project bound to a service token.
func (s *Service) ListProjectsForToken(ctx context.Context, projectID string) ([]store.Project, error) {
	if strings.TrimSpace(projectID) == "" {
		return []store.Project{}, nil
	}
	query := fmt.Sprintf(`
		SELECT p.id, p.slug, p.name, p.description, p.key_version, '' AS project_role, p.created_at, p.updated_at,
		       %s
		FROM projects p
		WHERE p.id = $1
	`, projectStatsColumns)

	var p store.Project
	err := s.store.DB(ctx).QueryRow(ctx, query, projectID).Scan(
		&p.ID, &p.Slug, &p.Name, &p.Description, &p.KeyVersion, &p.ProjectRole,
		&p.CreatedAt, &p.UpdatedAt, &p.SecretCount, &p.SyncCount, &p.FindingCount,
	)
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
	if provs, err := s.listSyncProvidersByProjects(ctx, []string{p.ID}); err == nil {
		p.SyncProviders = provs[p.ID]
	}
	return []store.Project{p}, nil
}

func (s *Service) GetProject(ctx context.Context, idOrSlug string) (*store.Project, error) {
	var p store.Project
	err := s.store.DB(ctx).QueryRow(ctx, `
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
	if provs, err := s.listSyncProvidersByProjects(ctx, []string{p.ID}); err == nil {
		p.SyncProviders = provs[p.ID]
	}
	return &p, nil
}

func (s *Service) UpdateProject(ctx context.Context, projectID, name, description string) (*store.Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("project name is required")
	}
	tag, err := s.store.DB(ctx).Exec(ctx, `
		UPDATE projects SET name = $2, description = $3, updated_at = NOW()
		WHERE id = $1
	`, projectID, name, strings.TrimSpace(description))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, errors.New("project not found")
	}
	return s.GetProject(ctx, projectID)
}

func (s *Service) DeleteProject(ctx context.Context, projectID string) error {
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM projects WHERE id = $1`, projectID)
	return err
}

// ValidateCoolifyTargets validates and normalizes per-environment Coolify deployment targets.
func ValidateCoolifyTargets(targets []store.CoolifyEnvTarget) ([]store.CoolifyEnvTarget, error) {
	if len(targets) == 0 {
		return []store.CoolifyEnvTarget{}, nil
	}
	seen := make(map[string]bool, len(targets))
	out := make([]store.CoolifyEnvTarget, 0, len(targets))
	for _, t := range targets {
		uid := strings.TrimSpace(t.ResourceUUID)
		if uid == "" || strings.ContainsAny(uid, `/\?#`) || strings.Contains(uid, "..") {
			return nil, errors.New("valid Coolify resource_uuid is required for each target")
		}
		rt := strings.ToLower(strings.TrimSpace(t.ResourceType))
		switch rt {
		case "", "application", "applications":
			rt = "application"
		case "service", "services":
			rt = "service"
		default:
			return nil, fmt.Errorf("unsupported Coolify resource_type %q (expected application or service)", t.ResourceType)
		}
		dedupKey := fmt.Sprintf("%s|%s|%t", rt, uid, t.IsPreview)
		if seen[dedupKey] {
			return nil, fmt.Errorf("duplicate Coolify target %s (%s)", uid, rt)
		}
		seen[dedupKey] = true
		out = append(out, store.CoolifyEnvTarget{
			Label:        strings.TrimSpace(t.Label),
			ResourceType: rt,
			ResourceUUID: uid,
			IsPreview:    t.IsPreview,
		})
	}
	return out, nil
}

func unmarshalCoolifyTargets(raw []byte) []store.CoolifyEnvTarget {
	if len(raw) == 0 {
		return []store.CoolifyEnvTarget{}
	}
	var out []store.CoolifyEnvTarget
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []store.CoolifyEnvTarget{}
	}
	return out
}

func (s *Service) ListEnvironments(ctx context.Context, projectID string) ([]store.Environment, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, project_id, slug, name, position, COALESCE(coolify_targets, '[]'::jsonb), created_at
		FROM environments WHERE project_id = $1 ORDER BY position ASC, created_at ASC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	envs := []store.Environment{}
	for rows.Next() {
		var e store.Environment
		var targetsB []byte
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.Position, &targetsB, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.CoolifyTargets = unmarshalCoolifyTargets(targetsB)
		envs = append(envs, e)
	}
	return envs, nil
}

func (s *Service) CreateEnvironment(ctx context.Context, projectID, name, slug string) (*store.Environment, error) {
	return s.CreateEnvironmentWithTargets(ctx, projectID, name, slug, nil)
}

func (s *Service) CreateEnvironmentWithTargets(ctx context.Context, projectID, name, slug string, coolifyTargets []store.CoolifyEnvTarget) (*store.Environment, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("environment name is required")
	}
	cleanTargets, err := ValidateCoolifyTargets(coolifyTargets)
	if err != nil {
		return nil, err
	}
	targetsB, err := json.Marshal(cleanTargets)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(slug) == "" {
		slug = Slugify(name)
	} else {
		slug = Slugify(slug)
	}
	var maxPos int
	_ = s.store.DB(ctx).QueryRow(ctx, `SELECT COALESCE(MAX(position), -1) FROM environments WHERE project_id = $1`, projectID).Scan(&maxPos)
	e := &store.Environment{
		ID:             uuid.NewString(),
		ProjectID:      projectID,
		Slug:           slug,
		Name:           name,
		Position:       maxPos + 1,
		CoolifyTargets: cleanTargets,
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO environments(id, project_id, slug, name, position, coolify_targets)
		VALUES($1,$2,$3,$4,$5,$6)
		RETURNING created_at
	`, e.ID, e.ProjectID, e.Slug, e.Name, e.Position, targetsB).Scan(&e.CreatedAt)
	if err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Service) UpdateEnvironment(ctx context.Context, projectID, envID, name string) (*store.Environment, error) {
	return s.UpdateEnvironmentSettings(ctx, projectID, envID, &name, nil)
}

func (s *Service) UpdateEnvironmentSettings(ctx context.Context, projectID, envID string, name *string, coolifyTargets *[]store.CoolifyEnvTarget) (*store.Environment, error) {
	cur, err := s.ResolveEnvironment(ctx, projectID, envID)
	if err != nil {
		return nil, errors.New("environment not found")
	}
	nextName := cur.Name
	if name != nil {
		trimmed := strings.TrimSpace(*name)
		if trimmed == "" {
			return nil, errors.New("environment name is required")
		}
		nextName = trimmed
	}
	nextTargets := cur.CoolifyTargets
	if coolifyTargets != nil {
		validated, err := ValidateCoolifyTargets(*coolifyTargets)
		if err != nil {
			return nil, err
		}
		nextTargets = validated
	}
	if nextTargets == nil {
		nextTargets = []store.CoolifyEnvTarget{}
	}
	targetsB, err := json.Marshal(nextTargets)
	if err != nil {
		return nil, err
	}
	var env store.Environment
	var outTargetsB []byte
	err = s.store.DB(ctx).QueryRow(ctx, `
		UPDATE environments SET name = $3, coolify_targets = $4
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, slug, name, position, COALESCE(coolify_targets, '[]'::jsonb), created_at
	`, cur.ID, projectID, nextName, targetsB).Scan(&env.ID, &env.ProjectID, &env.Slug, &env.Name, &env.Position, &outTargetsB, &env.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("environment not found")
	}
	if err != nil {
		return nil, err
	}
	env.CoolifyTargets = unmarshalCoolifyTargets(outTargetsB)
	return &env, nil
}

func (s *Service) DeleteEnvironment(ctx context.Context, projectID, envID string) error {
	var total int
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM environments WHERE project_id = $1`, projectID).Scan(&total); err != nil {
		return err
	}
	if total <= 1 {
		return errors.New("cannot delete the last remaining environment in a project")
	}
	tag, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM environments WHERE id = $1 AND project_id = $2`, envID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("environment not found")
	}
	return nil
}

func (s *Service) ResolveEnvironment(ctx context.Context, projectID, envIDOrSlug string) (*store.Environment, error) {
	var e store.Environment
	var targetsB []byte
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT id, project_id, slug, name, position, COALESCE(coolify_targets, '[]'::jsonb), created_at
		FROM environments
		WHERE project_id = $1 AND (id::text = $2 OR slug = $2)
		LIMIT 1
	`, projectID, envIDOrSlug).Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.Position, &targetsB, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("environment %q not found", envIDOrSlug)
	}
	if err != nil {
		return nil, err
	}
	e.CoolifyTargets = unmarshalCoolifyTargets(targetsB)
	return &e, nil
}

func (s *Service) decryptProjectDEK(p *store.Project) ([]byte, error) {
	return s.cipher.DecryptWithMaster(p.EncryptedDEK, p.DEKNonce, crypto.ProjectDEKAAD(p.ID, p.KeyVersion))
}
