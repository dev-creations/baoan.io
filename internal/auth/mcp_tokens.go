package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
)

// Supported MCP token scopes. Secret plaintext reads ("secrets:read") are
// intentionally excluded and can never be granted to an MCP token.
const (
	MCPScopeRead          = "read"
	MCPScopeProjectsWrite = "projects:write"
	MCPScopeSecretsWrite  = "secrets:write"
	MCPScopeSyncsManage   = "syncs:manage"
	MCPScopeAgentManage   = "agent:manage"
	MCPScopeRadarManage   = "radar:manage"
)

var validMCPScopes = map[string]bool{
	MCPScopeRead:          true,
	MCPScopeProjectsWrite: true,
	MCPScopeSecretsWrite:  true,
	MCPScopeSyncsManage:   true,
	MCPScopeAgentManage:   true,
	MCPScopeRadarManage:   true,
}

// MCPPrincipal represents an authenticated zero-secret-read MCP token together
// with the live identity and RBAC role of its owning user.
type MCPPrincipal struct {
	TokenID      string
	TokenName    string
	TokenPrefix  string
	UserID       string
	UserEmail    string
	UserName     string
	UserRole     string // live org role: owner | admin | member
	Scopes       []string
	ProjectIDs   []string // empty = all projects accessible to UserID
	AllowedHosts []string // empty = unrestricted; non-empty = host allowlist for agent policies & sync connections
	IPAddress    string
}

func (p *MCPPrincipal) ActorType() string { return "mcp_token" }
func (p *MCPPrincipal) ActorID() string   { return p.TokenID }
func (p *MCPPrincipal) ActorLabel() string {
	if obf := ObfuscateTokenPrefix(p.TokenPrefix); obf != "" {
		return fmt.Sprintf("mcp:%s (%s)", p.TokenName, obf)
	}
	return "mcp:" + p.TokenName
}

func (p *MCPPrincipal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	// Hard invariant: MCP tokens NEVER hold plaintext secret read permissions.
	if strings.EqualFold(strings.TrimSpace(scope), "secrets:read") {
		return false
	}
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (p *MCPPrincipal) CanAccessProjectID(projectID string) bool {
	if p == nil || strings.TrimSpace(projectID) == "" {
		return false
	}
	if len(p.ProjectIDs) == 0 {
		return true
	}
	for _, id := range p.ProjectIDs {
		if id == projectID {
			return true
		}
	}
	return false
}

// NormalizeMCPScopes validates and deduplicates requested MCP scopes.
// Empty input defaults to ["read"]. Secret plaintext read scopes are rejected.
func NormalizeMCPScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{MCPScopeRead}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.ToLower(strings.TrimSpace(item))
		if s == "" {
			continue
		}
		if s == "secrets:read" || s == "*" {
			return nil, fmt.Errorf("scope %q is not allowed on MCP tokens (MCP tokens cannot read plaintext secrets)", s)
		}
		if !validMCPScopes[s] {
			return nil, fmt.Errorf("unsupported MCP scope %q (allowed: read, projects:write, secrets:write, syncs:manage, agent:manage, radar:manage)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{MCPScopeRead}, nil
	}
	return out, nil
}

// NormalizeHostPatterns validates and cleans optional allowed target host patterns
// (e.g. "api.github.com", "*.coolify.example.com"). Wildcard-all "*" is rejected
// so an allowlist cannot be silently turned into an unrestricted rule.
func NormalizeHostPatterns(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		h := strings.ToLower(strings.TrimSpace(item))
		if h == "" {
			continue
		}
		if strings.Contains(h, "://") || strings.ContainsAny(h, "/?# \t\r\n") {
			return nil, fmt.Errorf("invalid host pattern %q (provide hostnames like api.github.com or *.example.com without scheme/path)", item)
		}
		if h == "*" || h == "*.*" {
			return nil, errors.New("wildcard-all host pattern is not allowed in allowed_hosts; leave allowed_hosts empty if unrestricted")
		}
		if strings.HasPrefix(h, "*.") {
			suffix := strings.TrimPrefix(h, "*.")
			if suffix == "" || strings.Contains(suffix, "*") || !strings.Contains(suffix, ".") {
				return nil, fmt.Errorf("invalid wildcard host pattern %q (expected e.g. *.example.com)", item)
			}
		} else if strings.Contains(h, "*") {
			return nil, fmt.Errorf("invalid host pattern %q (wildcard only allowed as *.domain.tld prefix)", item)
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

func normalizeUUIDList(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		id := strings.TrimSpace(item)
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return nil, fmt.Errorf("invalid project_id %q", item)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *Service) CreateMCPToken(ctx context.Context, userID, name string, scopes, projectIDs, allowedHosts []string, ttlDays int) (*store.MCPToken, string, error) {
	return s.CreateMCPTokenWithOptions(ctx, userID, name, scopes, projectIDs, allowedHosts, ttlDays, ttlDays > 0, 0)
}

func (s *Service) CreateMCPTokenWithOptions(ctx context.Context, userID, name string, scopes, projectIDs, allowedHosts []string, ttlDays int, slidingWindow bool, maxTTLDays int) (*store.MCPToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", errors.New("token name is required")
	}
	if len(name) > 100 {
		return nil, "", errors.New("token name exceeds 100 characters")
	}
	normScopes, err := NormalizeMCPScopes(scopes)
	if err != nil {
		return nil, "", err
	}
	normProjects, err := normalizeUUIDList(projectIDs)
	if err != nil {
		return nil, "", err
	}
	normHosts, err := NormalizeHostPatterns(allowedHosts)
	if err != nil {
		return nil, "", err
	}
	const maxAllowedDays = 3650
	if ttlDays < 0 || ttlDays > maxAllowedDays {
		return nil, "", errors.New("ttl_days must be between 0 (never) and 3650")
	}

	plain, prefix, hash, err := crypto.GeneratePrefixedToken("bn_mcp_")
	if err != nil {
		return nil, "", err
	}
	var exp, maxExp *time.Time
	if ttlDays == 0 {
		slidingWindow = false
	} else {
		now := time.Now().UTC()
		t := now.Add(time.Duration(ttlDays) * 24 * time.Hour)
		exp = &t
		if slidingWindow {
			if maxTTLDays <= 0 {
				maxTTLDays = ttlDays * 4
				if maxTTLDays < 365 {
					maxTTLDays = 365
				}
				if maxTTLDays > maxAllowedDays {
					maxTTLDays = maxAllowedDays
				}
			} else {
				if maxTTLDays < ttlDays {
					maxTTLDays = ttlDays
				}
				if maxTTLDays > maxAllowedDays {
					return nil, "", errors.New("max_ttl_days must not exceed 3650")
				}
			}
			mt := now.Add(time.Duration(maxTTLDays) * 24 * time.Hour)
			maxExp = &mt
		} else {
			mt := t
			maxExp = &mt
		}
	}
	scopesJSON, _ := json.Marshal(normScopes)
	projectsJSON, _ := json.Marshal(normProjects)
	hostsJSON, _ := json.Marshal(normHosts)

	tok := &store.MCPToken{
		ID:            uuid.NewString(),
		UserID:        userID,
		Name:          name,
		TokenPrefix:   prefix,
		Scopes:        normScopes,
		ProjectIDs:    normProjects,
		AllowedHosts:  normHosts,
		TTLDays:       ttlDays,
		SlidingWindow: slidingWindow,
		ExpiresAt:     exp,
		MaxExpiresAt:  maxExp,
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO mcp_tokens(id, user_id, name, token_prefix, token_hash, scopes, project_ids, allowed_hosts, ttl_days, sliding_window, expires_at, max_expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING created_at
	`, tok.ID, tok.UserID, tok.Name, tok.TokenPrefix, hash, scopesJSON, projectsJSON, hostsJSON, tok.TTLDays, tok.SlidingWindow, tok.ExpiresAt, tok.MaxExpiresAt).Scan(&tok.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return tok, plain, nil
}

func (s *Service) ListMCPTokens(ctx context.Context, userID string) ([]store.MCPToken, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, user_id, name, token_prefix, scopes, project_ids, allowed_hosts,
		       ttl_days, sliding_window, expires_at, max_expires_at, revoked_at, last_used_at, created_at
		FROM mcp_tokens
		WHERE user_id = $1
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.MCPToken{}
	for rows.Next() {
		var t store.MCPToken
		var scopesB, projB, hostsB []byte
		if err := rows.Scan(
			&t.ID, &t.UserID, &t.Name, &t.TokenPrefix, &scopesB, &projB, &hostsB,
			&t.TTLDays, &t.SlidingWindow, &t.ExpiresAt, &t.MaxExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(scopesB, &t.Scopes)
		_ = json.Unmarshal(projB, &t.ProjectIDs)
		_ = json.Unmarshal(hostsB, &t.AllowedHosts)
		if t.Scopes == nil {
			t.Scopes = []string{}
		}
		if t.ProjectIDs == nil {
			t.ProjectIDs = []string{}
		}
		if t.AllowedHosts == nil {
			t.AllowedHosts = []string{}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) RevokeMCPToken(ctx context.Context, userID, tokenID string) error {
	tag, err := s.store.DB(ctx).Exec(ctx, `
		UPDATE mcp_tokens SET revoked_at = NOW()
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
	`, tokenID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("MCP token not found")
	}
	return nil
}

// ResolveMCPToken authenticates a Bearer bn_mcp_... token for the /mcp endpoint.
// It joins against the live users table so role changes or user deletion take effect immediately.
func (s *Service) ResolveMCPToken(r *http.Request) (*MCPPrincipal, error) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return nil, errors.New("missing Bearer MCP token")
	}
	rawToken := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if !strings.HasPrefix(rawToken, "bn_mcp_") {
		return nil, errors.New("invalid MCP token prefix (expected bn_mcp_...)")
	}
	hash := crypto.HashToken(rawToken)
	var p MCPPrincipal
	var scopesB, projB, hostsB []byte
	var ttlDays int
	var slidingWindow bool
	var expiresAt, maxExpiresAt, lastUsedAt *time.Time
	err := s.store.Pool.QueryRow(r.Context(), `
		SELECT t.id, t.name, t.token_prefix, t.scopes, t.project_ids, t.allowed_hosts,
		       t.ttl_days, t.sliding_window, t.expires_at, t.max_expires_at, t.last_used_at,
		       u.id, u.email, u.name, u.role
		FROM mcp_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1
		  AND t.revoked_at IS NULL
		  AND (t.expires_at IS NULL OR t.expires_at > NOW())
		  AND (t.max_expires_at IS NULL OR t.max_expires_at > NOW())
	`, hash).Scan(
		&p.TokenID, &p.TokenName, &p.TokenPrefix, &scopesB, &projB, &hostsB,
		&ttlDays, &slidingWindow, &expiresAt, &maxExpiresAt, &lastUsedAt,
		&p.UserID, &p.UserEmail, &p.UserName, &p.UserRole,
	)
	if err != nil {
		return nil, errors.New("invalid, revoked, or expired MCP token")
	}
	_ = json.Unmarshal(scopesB, &p.Scopes)
	_ = json.Unmarshal(projB, &p.ProjectIDs)
	_ = json.Unmarshal(hostsB, &p.AllowedHosts)
	p.IPAddress = s.ClientIP(r)

	now := time.Now().UTC()
	if slidingWindow && ttlDays > 0 && expiresAt != nil {
		if nextExp, changed := store.ComputeSlidingExpiry(now, *expiresAt, maxExpiresAt, time.Duration(ttlDays)*24*time.Hour, time.Minute); changed {
			_, _ = s.store.Pool.Exec(r.Context(), `
				UPDATE mcp_tokens
				SET expires_at = GREATEST(expires_at, $2), last_used_at = NOW()
				WHERE id = $1 AND revoked_at IS NULL
			`, p.TokenID, nextExp)
		} else if lastUsedAt == nil || now.Sub(*lastUsedAt) >= time.Minute {
			_, _ = s.store.Pool.Exec(r.Context(), `UPDATE mcp_tokens SET last_used_at = NOW() WHERE id = $1`, p.TokenID)
		}
	} else if lastUsedAt == nil || now.Sub(*lastUsedAt) >= time.Minute {
		_, _ = s.store.Pool.Exec(r.Context(), `UPDATE mcp_tokens SET last_used_at = NOW() WHERE id = $1`, p.TokenID)
	}
	return &p, nil
}
