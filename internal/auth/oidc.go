package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

func (s *Service) discoverOIDC(ctx context.Context) (*oidcDiscovery, error) {
	if !s.cfg.OIDCEnabled() {
		return nil, errors.New("OIDC is not configured")
	}
	wellKnown := strings.TrimRight(s.cfg.OIDCIssuer, "/") + "/.well-known/openid-configuration"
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
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func (s *Service) OIDCAuthURL(ctx context.Context, state string) (string, error) {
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
	return doc.AuthorizationEndpoint + "?" + q.Encode(), nil
}

func (s *Service) HandleOIDCCallback(ctx context.Context, code string) (*store.User, error) {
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
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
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
	var info struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := json.NewDecoder(uiResp.Body).Decode(&info); err != nil || info.Email == "" {
		return nil, errors.New("OIDC userinfo did not return email")
	}

	var u store.User
	err = s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users WHERE oidc_sub = $1 OR email = $2
		LIMIT 1
	`, info.Sub, strings.ToLower(info.Email)).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		needsSetup, _ := s.NeedsSetup(ctx)
		role := "member"
		if needsSetup {
			role = "admin"
		}
		sub := info.Sub
		return s.CreateUser(ctx, info.Email, info.Name, "", role, &sub)
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}
