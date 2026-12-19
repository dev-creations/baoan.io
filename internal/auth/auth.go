package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const SessionCookieName = "baoan_session"

type Principal struct {
	Type             string // "user" | "service_token"
	UserID           string
	Email            string
	Name             string
	Role             string // "admin" | "member"
	TokenID          string
	TokenProjectID   string
	TokenScopes      []string
	TokenEnvSlugs    []string
	IPAddress        string
}

func (p *Principal) ActorLabel() string {
	if p.Type == "service_token" {
		return "token:" + p.Name
	}
	return p.Email
}

func (p *Principal) ActorID() string {
	if p.Type == "service_token" {
		return p.TokenID
	}
	return p.UserID
}

func (p *Principal) HasScope(scope string) bool {
	if p.Type == "user" {
		return true
	}
	for _, s := range p.TokenScopes {
		if s == "*" || s == scope {
			return true
		}
	}
	return false
}

func (p *Principal) CanAccessProject(projectID string) bool {
	if p.Type == "service_token" {
		return p.TokenProjectID == projectID
	}
	return true
}

func (p *Principal) CanAccessEnv(envSlug string) bool {
	if p.Type == "user" {
		return true
	}
	for _, s := range p.TokenEnvSlugs {
		if s == "*" || s == envSlug {
			return true
		}
	}
	return false
}

type contextKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(contextKey{}).(*Principal)
	return p
}

type Service struct {
	store *store.Store
	cfg   *config.Config
}

func NewService(st *store.Store, cfg *config.Config) *Service {
	return &Service{store: st, cfg: cfg}
}

func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	var count int
	if err := s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, err
	}
	return count == 0, nil
}

// BootstrapAdmin creates the initial admin user if configured via env vars and no users exist yet.
func (s *Service) BootstrapAdmin(ctx context.Context) error {
	if s.cfg.AdminEmail == "" || s.cfg.AdminPassword == "" {
		return nil
	}
	needs, err := s.NeedsSetup(ctx)
	if err != nil || !needs {
		return err
	}
	_, err = s.CreateUser(ctx, s.cfg.AdminEmail, "Baoan Admin", s.cfg.AdminPassword, "admin", nil)
	return err
}

func (s *Service) CreateUser(ctx context.Context, email, name, password, role string, oidcSub *string) (*store.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, errors.New("valid email is required")
	}
	if strings.TrimSpace(name) == "" {
		name = strings.Split(email, "@")[0]
	}
	if role != "admin" && role != "member" {
		role = "member"
	}

	var pwHash string
	if password != "" {
		h, err := crypto.HashPassword(password)
		if err != nil {
			return nil, err
		}
		pwHash = h
	}

	u := &store.User{
		ID:           uuid.NewString(),
		Email:        email,
		Name:         strings.TrimSpace(name),
		PasswordHash: pwHash,
		Role:         role,
		OIDCSub:      oidcSub,
	}

	err := s.store.Pool.QueryRow(ctx, `
		INSERT INTO users(id, email, name, password_hash, role, oidc_sub)
		VALUES($1, $2, $3, $4, $5, $6)
		RETURNING created_at
	`, u.ID, u.Email, u.Name, u.PasswordHash, u.Role, u.OIDCSub).Scan(&u.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

func (s *Service) AuthenticatePassword(ctx context.Context, email, password string) (*store.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var u store.User
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, password_hash, role, oidc_sub, created_at
		FROM users WHERE email = $1
	`, email).Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("invalid email or password")
	}
	if err != nil {
		return nil, err
	}
	if u.PasswordHash == "" || !crypto.VerifyPassword(password, u.PasswordHash) {
		return nil, errors.New("invalid email or password")
	}
	return &u, nil
}

func (s *Service) CreateSession(ctx context.Context, userID string) (string, time.Time, error) {
	token, _, hash, err := crypto.GeneratePrefixedToken("bn_sess_")
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().Add(7 * 24 * time.Hour)
	_, err = s.store.Pool.Exec(ctx, `
		INSERT INTO sessions(id, user_id, token_hash, expires_at)
		VALUES($1, $2, $3, $4)
	`, uuid.NewString(), userID, hash, exp)
	if err != nil {
		return "", time.Time{}, err
	}
	return token, exp, nil
}

func (s *Service) DeleteSession(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, crypto.HashToken(token))
	return err
}

func (s *Service) SetSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})
}

func (s *Service) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})
}

func (s *Service) CreateServiceToken(ctx context.Context, projectID, name string, scopes, envSlugs []string, ttlDays int, createdBy string) (*store.ServiceToken, string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, "", errors.New("token name is required")
	}
	if len(scopes) == 0 {
		scopes = []string{"secrets:read"}
	}
	if len(envSlugs) == 0 {
		envSlugs = []string{"*"}
	}
	plain, prefix, hash, err := crypto.GeneratePrefixedToken("bn_live_")
	if err != nil {
		return nil, "", err
	}
	var exp *time.Time
	if ttlDays > 0 {
		t := time.Now().Add(time.Duration(ttlDays) * 24 * time.Hour)
		exp = &t
	}
	scopesJSON, _ := json.Marshal(scopes)
	envsJSON, _ := json.Marshal(envSlugs)

	tok := &store.ServiceToken{
		ID:               uuid.NewString(),
		ProjectID:        projectID,
		Name:             strings.TrimSpace(name),
		TokenPrefix:      prefix,
		Scopes:           scopes,
		EnvironmentSlugs: envSlugs,
		ExpiresAt:        exp,
	}
	var creator *string
	if createdBy != "" {
		creator = &createdBy
	}
	err = s.store.Pool.QueryRow(ctx, `
		INSERT INTO service_tokens(id, project_id, name, token_prefix, token_hash, scopes, environment_slugs, expires_at, created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING created_at
	`, tok.ID, tok.ProjectID, tok.Name, tok.TokenPrefix, hash, scopesJSON, envsJSON, tok.ExpiresAt, creator).Scan(&tok.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return tok, plain, nil
}

func (s *Service) ListServiceTokens(ctx context.Context, projectID string) ([]store.ServiceToken, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, project_id, name, token_prefix, scopes, environment_slugs, expires_at, revoked_at, last_used_at, created_at
		FROM service_tokens
		WHERE project_id = $1
		ORDER BY created_at DESC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.ServiceToken{}
	for rows.Next() {
		var t store.ServiceToken
		var scopesB, envsB []byte
		if err := rows.Scan(&t.ID, &t.ProjectID, &t.Name, &t.TokenPrefix, &scopesB, &envsB, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(scopesB, &t.Scopes)
		_ = json.Unmarshal(envsB, &t.EnvironmentSlugs)
		out = append(out, t)
	}
	return out, nil
}

func (s *Service) RevokeServiceToken(ctx context.Context, projectID, tokenID string) error {
	_, err := s.store.Pool.Exec(ctx, `
		UPDATE service_tokens SET revoked_at = NOW()
		WHERE id = $1 AND project_id = $2
	`, tokenID, projectID)
	return err
}

// ResolvePrincipal authenticates a request via Bearer Service Token or Session Cookie.
func (s *Service) ResolvePrincipal(r *http.Request) (*Principal, error) {
	ip := ClientIP(r)
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		rawToken := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if strings.HasPrefix(rawToken, "bn_sess_") {
			return s.lookupSession(r.Context(), rawToken, ip)
		}
		return s.lookupServiceToken(r.Context(), rawToken, ip)
	}

	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return s.lookupSession(r.Context(), c.Value, ip)
	}
	return nil, errors.New("unauthenticated")
}

func (s *Service) lookupSession(ctx context.Context, rawToken, ip string) (*Principal, error) {
	hash := crypto.HashToken(rawToken)
	var p Principal
	err := s.store.Pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.role
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > NOW()
	`, hash).Scan(&p.UserID, &p.Email, &p.Name, &p.Role)
	if err != nil {
		return nil, errors.New("invalid or expired session")
	}
	p.Type = "user"
	p.IPAddress = ip
	return &p, nil
}

func (s *Service) lookupServiceToken(ctx context.Context, rawToken, ip string) (*Principal, error) {
	hash := crypto.HashToken(rawToken)
	var p Principal
	var scopesB, envsB []byte
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, project_id, name, scopes, environment_slugs
		FROM service_tokens
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > NOW())
	`, hash).Scan(&p.TokenID, &p.TokenProjectID, &p.Name, &scopesB, &envsB)
	if err != nil {
		return nil, errors.New("invalid or expired service token")
	}
	_ = json.Unmarshal(scopesB, &p.TokenScopes)
	_ = json.Unmarshal(envsB, &p.TokenEnvSlugs)
	p.Type = "service_token"
	p.IPAddress = ip

	_, _ = s.store.Pool.Exec(ctx, `UPDATE service_tokens SET last_used_at = NOW() WHERE id = $1`, p.TokenID)
	return &p, nil
}

func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.ResolvePrincipal(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authentication required"})
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

func ClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
