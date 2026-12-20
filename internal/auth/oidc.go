package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

func validateOIDCEndpoint(raw, issuer string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid OIDC endpoint URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	// Only permit plain http endpoints if the configured issuer itself explicitly uses http (e.g. local dev IdP)
	if u.Scheme == "http" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(issuer)), "http://") {
		return nil
	}
	return fmt.Errorf("OIDC endpoint must use https")
}

// PKCEChallenge computes the S256 code_challenge for a given PKCE code_verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Service) discoverOIDC(ctx context.Context) (*oidcDiscovery, error) {
	if !s.cfg.OIDCEnabled() {
		return nil, errors.New("OIDC is not configured")
	}
	wellKnown := strings.TrimRight(s.cfg.OIDCIssuer, "/") + "/.well-known/openid-configuration"
	if err := validateOIDCEndpoint(wellKnown, s.cfg.OIDCIssuer); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OIDC discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned status %d", resp.StatusCode)
	}
	var doc oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	if err := validateOIDCEndpoint(doc.AuthorizationEndpoint, s.cfg.OIDCIssuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC authorization_endpoint: %w", err)
	}
	if err := validateOIDCEndpoint(doc.TokenEndpoint, s.cfg.OIDCIssuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC token_endpoint: %w", err)
	}
	if err := validateOIDCEndpoint(doc.UserinfoEndpoint, s.cfg.OIDCIssuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC userinfo_endpoint: %w", err)
	}
	return &doc, nil
}

func (s *Service) OIDCAuthURL(ctx context.Context, state, codeChallenge string) (string, error) {
	doc, err := s.discoverOIDC(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.OIDCClientID)
	q.Set("redirect_uri", s.cfg.OIDCRedirectURL)
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	sep := "?"
	if strings.Contains(doc.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return doc.AuthorizationEndpoint + sep + q.Encode(), nil
}

func (s *Service) HandleOIDCCallback(ctx context.Context, code, codeVerifier string) (*store.User, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("missing OIDC authorization code")
	}
	doc, err := s.discoverOIDC(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.OIDCRedirectURL)
	form.Set("client_id", s.cfg.OIDCClientID)
	form.Set("client_secret", s.cfg.OIDCClientSecret)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
		return nil, errors.New("OIDC token exchange failed")
	}

	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	uiResp, err := client.Do(uiReq)
	if err != nil {
		return nil, err
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC userinfo endpoint returned HTTP %d", uiResp.StatusCode)
	}
	var info struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, errors.New("failed to decode OIDC userinfo")
	}
	info.Sub = strings.TrimSpace(info.Sub)
	info.Email = strings.ToLower(strings.TrimSpace(info.Email))
	if info.Sub == "" {
		return nil, errors.New("OIDC userinfo did not return subject (sub)")
	}
	if info.Email == "" || !strings.Contains(info.Email, "@") {
		return nil, errors.New("OIDC userinfo did not return a valid email")
	}

	// 1. Primary lookup strictly by immutable OIDC subject
	var u store.User
	err = s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users WHERE oidc_sub = $1
		LIMIT 1
	`, info.Sub).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 2. Linking by email or provisioning a new user requires verified email from the IdP
	if !info.EmailVerified {
		return nil, errors.New("OIDC account email must be verified by your identity provider")
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, initialAdminLockKey); err != nil {
		return nil, err
	}

	// Re-check by email under lock: only link if account has no conflicting oidc_sub
	err = tx.QueryRow(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users WHERE email = $1
		LIMIT 1
	`, info.Email).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		if u.OIDCSub != nil && *u.OIDCSub != "" && *u.OIDCSub != info.Sub {
			return nil, errors.New("email is already linked to a different OIDC identity")
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET oidc_sub = $2, updated_at = NOW() WHERE id = $1`, u.ID, info.Sub); err != nil {
			return nil, err
		}
		sub := info.Sub
		u.OIDCSub = &sub
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 3. Provision new user (only first-ever user becomes admin)
	var userCount int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		return nil, err
	}
	role := "member"
	if userCount == 0 {
		role = "admin"
	}
	name := strings.TrimSpace(info.Name)
	if name == "" {
		name = strings.Split(info.Email, "@")[0]
	}
	sub := info.Sub
	u = store.User{
		ID:      uuid.NewString(),
		Email:   info.Email,
		Name:    name,
		Role:    role,
		OIDCSub: &sub,
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO users(id, email, name, password_hash, role, oidc_sub)
		VALUES($1, $2, $3, '', $4, $5)
		RETURNING created_at
	`, u.ID, u.Email, u.Name, u.Role, u.OIDCSub).Scan(&u.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("provision OIDC user: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &u, nil
}
