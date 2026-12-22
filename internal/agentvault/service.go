package agentvault

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type Service struct {
	store                *store.Store
	vault                *vault.Service
	ca                   *CAManager
	allowPrivateUpstream bool
}

func NewService(st *store.Store, v *vault.Service, dataDir string, allowPrivateUpstream bool) (*Service, error) {
	ca, err := NewCAManager(dataDir)
	if err != nil {
		return nil, err
	}
	return &Service{
		store:                st,
		vault:                v,
		ca:                   ca,
		allowPrivateUpstream: allowPrivateUpstream,
	}, nil
}

func (s *Service) CA() *CAManager { return s.ca }

func (s *Service) CreateBundle(ctx context.Context, projectID, envID, folderPath, name, description, defaultAction string, rules []store.AgentInjectionRule, mcp store.MCPPolicy) (*store.AgentBundle, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("bundle name is required")
	}
	if defaultAction != "deny" && defaultAction != "passthrough" {
		defaultAction = "deny"
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	if rules == nil {
		rules = []store.AgentInjectionRule{}
	}
	rulesB, _ := json.Marshal(rules)
	mcpB, _ := json.Marshal(mcp)

	b := &store.AgentBundle{
		ID:            uuid.NewString(),
		ProjectID:     projectID,
		EnvironmentID: envID,
		FolderPath:    folderPath,
		Name:          strings.TrimSpace(name),
		Description:   strings.TrimSpace(description),
		DefaultAction: defaultAction,
		Rules:         rules,
		MCPPolicy:     mcp,
	}
	err := s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO agent_bundles(id, project_id, environment_id, folder_path, name, description, default_action, rules, mcp_policy)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING created_at, updated_at
	`, b.ID, b.ProjectID, b.EnvironmentID, b.FolderPath, b.Name, b.Description, b.DefaultAction, rulesB, mcpB).Scan(&b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (s *Service) ListBundles(ctx context.Context, projectID string) ([]store.AgentBundle, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT ab.id, ab.project_id, ab.environment_id, e.slug, ab.folder_path, ab.name, ab.description,
		       ab.default_action, ab.rules, ab.mcp_policy, ab.created_at, ab.updated_at
		FROM agent_bundles ab
		JOIN environments e ON e.id = ab.environment_id
		WHERE ab.project_id = $1
		ORDER BY ab.created_at DESC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.AgentBundle{}
	for rows.Next() {
		var b store.AgentBundle
		var rulesB, mcpB []byte
		if err := rows.Scan(
			&b.ID, &b.ProjectID, &b.EnvironmentID, &b.EnvironmentSlug, &b.FolderPath,
			&b.Name, &b.Description, &b.DefaultAction, &rulesB, &mcpB, &b.CreatedAt, &b.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rulesB, &b.Rules)
		_ = json.Unmarshal(mcpB, &b.MCPPolicy)
		out = append(out, b)
	}
	return out, nil
}

func (s *Service) UpdateBundle(ctx context.Context, projectID, bundleID, envID, folderPath, name, description, defaultAction string, rules []store.AgentInjectionRule, mcp store.MCPPolicy) (*store.AgentBundle, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("bundle name is required")
	}
	if defaultAction != "deny" && defaultAction != "passthrough" {
		defaultAction = "deny"
	}
	if folderPath != "*" {
		folderPath = vault.NormalizeFolder(folderPath)
	}
	if rules == nil {
		rules = []store.AgentInjectionRule{}
	}
	rulesB, _ := json.Marshal(rules)
	mcpB, _ := json.Marshal(mcp)

	var b store.AgentBundle
	err := s.store.DB(ctx).QueryRow(ctx, `
		UPDATE agent_bundles
		SET environment_id = $3, folder_path = $4, name = $5, description = $6,
		    default_action = $7, rules = $8, mcp_policy = $9, updated_at = NOW()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, environment_id, folder_path, name, description, default_action, created_at, updated_at
	`, bundleID, projectID, envID, folderPath, strings.TrimSpace(name), strings.TrimSpace(description), defaultAction, rulesB, mcpB).Scan(
		&b.ID, &b.ProjectID, &b.EnvironmentID, &b.FolderPath, &b.Name, &b.Description, &b.DefaultAction, &b.CreatedAt, &b.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("agent policy bundle not found")
	}
	if err != nil {
		return nil, err
	}
	b.Rules = rules
	b.MCPPolicy = mcp
	return &b, nil
}

func (s *Service) DeleteBundle(ctx context.Context, projectID, bundleID string) error {
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM agent_bundles WHERE id = $1 AND project_id = $2`, bundleID, projectID)
	return err
}

func (s *Service) CreateSession(ctx context.Context, projectID, bundleID, label string, ttlMinutes int, createdBy string) (*store.AgentSession, string, error) {
	return s.CreateSessionWithOptions(ctx, projectID, bundleID, label, ttlMinutes, 0, true, createdBy)
}

func (s *Service) CreateSessionWithOptions(ctx context.Context, projectID, bundleID, label string, ttlMinutes, maxTTLMinutes int, slidingWindow bool, createdBy string) (*store.AgentSession, string, error) {
	var exists bool
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_bundles WHERE id = $1 AND project_id = $2)`, bundleID, projectID).Scan(&exists); err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", errors.New("agent bundle not found in project")
	}
	if strings.TrimSpace(label) == "" {
		label = "agent-session"
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 60
	}
	const maxAllowedMinutes = 30 * 24 * 60 // 30 days hard ceiling
	if ttlMinutes > maxAllowedMinutes {
		return nil, "", errors.New("ttl_minutes must be between 1 and 43200")
	}
	plain, prefix, hash, err := crypto.GeneratePrefixedToken("bn_ag_")
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlMinutes) * time.Minute)
	var maxExp time.Time
	if slidingWindow {
		if maxTTLMinutes <= 0 {
			maxTTLMinutes = ttlMinutes * 4
			if maxTTLMinutes < 24*60 {
				maxTTLMinutes = 24 * 60
			}
			if maxTTLMinutes > maxAllowedMinutes {
				maxTTLMinutes = maxAllowedMinutes
			}
		} else {
			if maxTTLMinutes < ttlMinutes {
				maxTTLMinutes = ttlMinutes
			}
			if maxTTLMinutes > maxAllowedMinutes {
				return nil, "", errors.New("max_ttl_minutes must not exceed 43200 (30 days)")
			}
		}
		maxExp = now.Add(time.Duration(maxTTLMinutes) * time.Minute)
	} else {
		maxExp = exp
	}
	sess := &store.AgentSession{
		ID:            uuid.NewString(),
		BundleID:      bundleID,
		Label:         strings.TrimSpace(label),
		TokenPrefix:   prefix,
		TTLMinutes:    ttlMinutes,
		SlidingWindow: slidingWindow,
		ExpiresAt:     exp,
		MaxExpiresAt:  &maxExp,
	}
	var creator *string
	if createdBy != "" {
		creator = &createdBy
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO agent_sessions(id, bundle_id, label, token_prefix, token_hash, ttl_minutes, sliding_window, expires_at, max_expires_at, created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING created_at
	`, sess.ID, sess.BundleID, sess.Label, sess.TokenPrefix, hash, sess.TTLMinutes, sess.SlidingWindow, sess.ExpiresAt, sess.MaxExpiresAt, creator).Scan(&sess.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return sess, plain, nil
}

func (s *Service) ListSessions(ctx context.Context, projectID string) ([]store.AgentSession, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT s.id, s.bundle_id, b.name, s.label, s.token_prefix, s.ttl_minutes, s.sliding_window,
		       s.expires_at, s.max_expires_at, s.last_used_at, s.revoked_at, s.created_at
		FROM agent_sessions s
		JOIN agent_bundles b ON b.id = s.bundle_id
		WHERE b.project_id = $1
		ORDER BY s.created_at DESC
		LIMIT 100
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.AgentSession{}
	for rows.Next() {
		var sess store.AgentSession
		if err := rows.Scan(
			&sess.ID, &sess.BundleID, &sess.BundleName, &sess.Label, &sess.TokenPrefix,
			&sess.TTLMinutes, &sess.SlidingWindow, &sess.ExpiresAt, &sess.MaxExpiresAt,
			&sess.LastUsedAt, &sess.RevokedAt, &sess.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, nil
}

func (s *Service) RevokeSession(ctx context.Context, projectID, sessionID string) error {
	tag, err := s.store.DB(ctx).Exec(ctx, `
		UPDATE agent_sessions s
		SET revoked_at = NOW()
		FROM agent_bundles b
		WHERE s.bundle_id = b.id AND s.id = $1 AND b.project_id = $2
	`, sessionID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("agent session not found in project")
	}
	return nil
}

// ResolvedSession holds an authenticated agent session, its policy bundle, and decrypted secrets in memory for one request.
type ResolvedSession struct {
	Session store.AgentSession
	Bundle  store.AgentBundle
	Secrets map[string]string
}

func (s *Service) ResolveAgentToken(ctx context.Context, rawToken string) (*ResolvedSession, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, errors.New("missing agent session token")
	}
	hash := crypto.HashToken(rawToken)
	var sess store.AgentSession
	var b store.AgentBundle
	var rulesB, mcpB []byte
	err := s.store.Pool.QueryRow(ctx, `
		SELECT s.id, s.bundle_id, s.label, s.token_prefix, s.ttl_minutes, s.sliding_window, s.expires_at, s.max_expires_at, s.last_used_at,
		       b.id, b.project_id, b.environment_id, b.folder_path, b.name, b.default_action, b.rules, b.mcp_policy
		FROM agent_sessions s
		JOIN agent_bundles b ON b.id = s.bundle_id
		WHERE s.token_hash = $1
		  AND s.revoked_at IS NULL
		  AND s.expires_at > NOW()
		  AND (s.max_expires_at IS NULL OR s.max_expires_at > NOW())
	`, hash).Scan(
		&sess.ID, &sess.BundleID, &sess.Label, &sess.TokenPrefix, &sess.TTLMinutes, &sess.SlidingWindow, &sess.ExpiresAt, &sess.MaxExpiresAt, &sess.LastUsedAt,
		&b.ID, &b.ProjectID, &b.EnvironmentID, &b.FolderPath, &b.Name, &b.DefaultAction, &rulesB, &mcpB,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("invalid, revoked, or expired agent session")
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rulesB, &b.Rules)
	_ = json.Unmarshal(mcpB, &b.MCPPolicy)

	now := time.Now().UTC()
	if sess.SlidingWindow && sess.TTLMinutes > 0 {
		if nextExp, changed := store.ComputeSlidingExpiry(now, sess.ExpiresAt, sess.MaxExpiresAt, time.Duration(sess.TTLMinutes)*time.Minute, 30*time.Second); changed {
			_, _ = s.store.Pool.Exec(ctx, `
				UPDATE agent_sessions
				SET expires_at = GREATEST(expires_at, $2), last_used_at = NOW()
				WHERE id = $1 AND revoked_at IS NULL
			`, sess.ID, nextExp)
			sess.ExpiresAt = nextExp
			sess.LastUsedAt = &now
		} else if sess.LastUsedAt == nil || now.Sub(*sess.LastUsedAt) >= time.Minute {
			_, _ = s.store.Pool.Exec(ctx, `UPDATE agent_sessions SET last_used_at = NOW() WHERE id = $1`, sess.ID)
			sess.LastUsedAt = &now
		}
	} else if sess.LastUsedAt == nil || now.Sub(*sess.LastUsedAt) >= time.Minute {
		_, _ = s.store.Pool.Exec(ctx, `UPDATE agent_sessions SET last_used_at = NOW() WHERE id = $1`, sess.ID)
		sess.LastUsedAt = &now
	}

	// Read secrets strictly under an agent_session RLS actor locked to this bundle's (project, environment).
	secretsMap, err := s.vault.GetSecretsMap(store.WithAgentSessionActor(ctx, b.ProjectID, b.EnvironmentID), b.ProjectID, b.EnvironmentID, b.FolderPath)
	if err != nil {
		return nil, err
	}
	return &ResolvedSession{Session: sess, Bundle: b, Secrets: secretsMap}, nil
}

func (s *Service) RecordAuditEvent(ctx context.Context, ev store.AgentAuditEvent) {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.InjectedSecrets == nil {
		ev.InjectedSecrets = []string{}
	}
	injB, _ := json.Marshal(ev.InjectedSecrets)
	_, _ = s.store.DB(ctx).Exec(ctx, `
		INSERT INTO agent_audit_events(id, session_id, bundle_id, protocol, method, target_host, target_path, mcp_tool, decision, status_code, injected_secrets, redacted_response_count, latency_ms)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`, ev.ID, ev.SessionID, ev.BundleID, ev.Protocol, ev.Method, ev.TargetHost, ev.TargetPath, ev.MCPTool, ev.Decision, ev.StatusCode, injB, ev.RedactedResponseCount, ev.LatencyMs)
}

func (s *Service) ListAuditEvents(ctx context.Context, projectID string, limit int) ([]store.AgentAuditEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT e.id, e.session_id, e.bundle_id, e.protocol, e.method, e.target_host, e.target_path,
		       e.mcp_tool, e.decision, e.status_code, e.injected_secrets, e.redacted_response_count, e.latency_ms, e.created_at
		FROM agent_audit_events e
		JOIN agent_bundles b ON b.id = e.bundle_id
		WHERE b.project_id = $1
		ORDER BY e.created_at DESC
		LIMIT $2
	`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.AgentAuditEvent{}
	for rows.Next() {
		var ev store.AgentAuditEvent
		var injB []byte
		if err := rows.Scan(
			&ev.ID, &ev.SessionID, &ev.BundleID, &ev.Protocol, &ev.Method, &ev.TargetHost, &ev.TargetPath,
			&ev.MCPTool, &ev.Decision, &ev.StatusCode, &injB, &ev.RedactedResponseCount, &ev.LatencyMs, &ev.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(injB, &ev.InjectedSecrets)
		out = append(out, ev)
	}
	return out, nil
}
