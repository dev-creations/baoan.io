package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	SSOProviderGoogle = "google"
	SSOProviderGitHub = "github"
	SSOProviderGitLab = "gitlab"
	SSOProviderOIDC   = "oidc"
)

// SupportedSSOProviders defines the canonical display order of built-in SSO providers.
var SupportedSSOProviders = []string{
	SSOProviderGoogle,
	SSOProviderGitHub,
	SSOProviderGitLab,
	SSOProviderOIDC,
}

// PublicSSOProvider is safe to return on unauthenticated auth-status and user profile endpoints.
type PublicSSOProvider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ExternalIdentity represents the verified profile returned by an SSO provider after code exchange.
type ExternalIdentity struct {
	Provider      string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Username      string
}

// SSOStatePayload is HMAC-signed into a short-lived HttpOnly cookie to protect OAuth2/OIDC callbacks.
type SSOStatePayload struct {
	Provider    string `json:"p"`
	State       string `json:"s"`
	Verifier    string `json:"v,omitempty"`
	Mode        string `json:"m"` // "login" | "link"
	LinkUserID  string `json:"u,omitempty"`
	RedirectURI string `json:"r"`
	ExpiresAt   int64  `json:"e"`
}

// UpsertSSOProviderInput is submitted by an organization owner to configure an SSO provider in Postgres.
type UpsertSSOProviderInput struct {
	Enabled      bool   `json:"enabled"`
	DisplayName  string `json:"display_name"`
	IssuerURL    string `json:"issuer_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type resolvedSSOProvider struct {
	Provider     string
	DisplayName  string
	Enabled      bool
	Source       string // "env" | "database" | "unconfigured"
	IssuerURL    string
	ClientID     string
	ClientSecret string
	HasSecret    bool
	RedirectURL  string
	UpdatedAt    time.Time
}

func IsValidSSOProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case SSOProviderGoogle, SSOProviderGitHub, SSOProviderGitLab, SSOProviderOIDC:
		return true
	default:
		return false
	}
}

func DefaultSSOProviderName(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case SSOProviderGoogle:
		return "Google"
	case SSOProviderGitHub:
		return "GitHub"
	case SSOProviderGitLab:
		return "GitLab"
	case SSOProviderOIDC:
		return "OIDC SSO"
	default:
		return provider
	}
}

func DefaultSSOIssuerURL(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case SSOProviderGoogle:
		return "https://accounts.google.com"
	case SSOProviderGitHub:
		return "https://github.com"
	case SSOProviderGitLab:
		return "https://gitlab.com"
	default:
		return ""
	}
}

func (s *Service) ssoStateMACKey() []byte {
	h := sha256.New()
	h.Write([]byte("baoan:sso-state-key:v1:"))
	if s.cfg != nil && len(s.cfg.MasterKey) > 0 {
		h.Write(s.cfg.MasterKey)
	}
	return h.Sum(nil)
}

// SignSSOState serializes and HMAC-signs an OAuth2/OIDC state payload for storage in an HttpOnly cookie.
func (s *Service) SignSSOState(payload SSOStatePayload) (string, error) {
	if payload.ExpiresAt == 0 {
		payload.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.ssoStateMACKey())
	mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

// VerifySSOState validates signature, expiry, provider match, and constant-time state match.
func (s *Service) VerifySSOState(cookieValue, expectedProvider, queryState string) (*SSOStatePayload, error) {
	parts := strings.Split(cookieValue, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("invalid SSO state cookie")
	}
	mac := hmac.New(sha256.New, s.ssoStateMACKey())
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, errors.New("invalid SSO state signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("corrupt SSO state payload")
	}
	var payload SSOStatePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("corrupt SSO state payload")
	}
	if time.Now().Unix() > payload.ExpiresAt {
		return nil, errors.New("SSO login session expired — please try again")
	}
	if payload.Provider != expectedProvider {
		return nil, errors.New("SSO provider mismatch")
	}
	if queryState == "" || payload.State == "" || subtle.ConstantTimeCompare([]byte(payload.State), []byte(queryState)) != 1 {
		return nil, errors.New("invalid SSO state parameter")
	}
	return &payload, nil
}

func (s *Service) envSSOProvider(provider string) *resolvedSSOProvider {
	if s.cfg == nil {
		return nil
	}
	switch provider {
	case SSOProviderGoogle:
		if s.cfg.GoogleEnvEnabled() {
			return &resolvedSSOProvider{
				Provider:     SSOProviderGoogle,
				DisplayName:  "Google",
				Enabled:      true,
				Source:       "env",
				IssuerURL:    DefaultSSOIssuerURL(SSOProviderGoogle),
				ClientID:     s.cfg.GoogleClientID,
				ClientSecret: s.cfg.GoogleClientSecret,
				HasSecret:    true,
				RedirectURL:  s.cfg.GoogleRedirectURL,
			}
		}
	case SSOProviderGitHub:
		if s.cfg.GitHubEnvEnabled() {
			issuer := s.cfg.GitHubBaseURL
			if issuer == "" {
				issuer = DefaultSSOIssuerURL(SSOProviderGitHub)
			}
			return &resolvedSSOProvider{
				Provider:     SSOProviderGitHub,
				DisplayName:  "GitHub",
				Enabled:      true,
				Source:       "env",
				IssuerURL:    issuer,
				ClientID:     s.cfg.GitHubClientID,
				ClientSecret: s.cfg.GitHubClientSecret,
				HasSecret:    true,
				RedirectURL:  s.cfg.GitHubRedirectURL,
			}
		}
	case SSOProviderGitLab:
		if s.cfg.GitLabEnvEnabled() {
			issuer := s.cfg.GitLabBaseURL
			if issuer == "" {
				issuer = DefaultSSOIssuerURL(SSOProviderGitLab)
			}
			return &resolvedSSOProvider{
				Provider:     SSOProviderGitLab,
				DisplayName:  "GitLab",
				Enabled:      true,
				Source:       "env",
				IssuerURL:    issuer,
				ClientID:     s.cfg.GitLabClientID,
				ClientSecret: s.cfg.GitLabClientSecret,
				HasSecret:    true,
				RedirectURL:  s.cfg.GitLabRedirectURL,
			}
		}
	case SSOProviderOIDC:
		if s.cfg.OIDCEnabled() {
			name := s.cfg.OIDCDisplayName
			if name == "" {
				name = DefaultSSOProviderName(SSOProviderOIDC)
			}
			return &resolvedSSOProvider{
				Provider:     SSOProviderOIDC,
				DisplayName:  name,
				Enabled:      true,
				Source:       "env",
				IssuerURL:    strings.TrimRight(s.cfg.OIDCIssuer, "/"),
				ClientID:     s.cfg.OIDCClientID,
				ClientSecret: s.cfg.OIDCClientSecret,
				HasSecret:    true,
				RedirectURL:  s.cfg.OIDCRedirectURL,
			}
		}
	}
	return nil
}

func (s *Service) resolveSSOProvider(ctx context.Context, provider string, decryptSecret bool) (*resolvedSSOProvider, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}
	if envCfg := s.envSSOProvider(provider); envCfg != nil {
		return envCfg, nil
	}
	if s.store == nil || s.store.Pool == nil {
		return &resolvedSSOProvider{
			Provider:    provider,
			DisplayName: DefaultSSOProviderName(provider),
			Source:      "unconfigured",
			IssuerURL:   DefaultSSOIssuerURL(provider),
		}, nil
	}

	var (
		enabled     bool
		displayName string
		issuerURL   string
		clientID    string
		encSecret   []byte
		secretNonce []byte
		updatedAt   time.Time
	)
	err := s.store.Pool.QueryRow(ctx, `
		SELECT enabled, display_name, issuer_url, client_id, encrypted_client_secret, secret_nonce, updated_at
		FROM sso_providers WHERE provider = $1
	`, provider).Scan(&enabled, &displayName, &issuerURL, &clientID, &encSecret, &secretNonce, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return &resolvedSSOProvider{
			Provider:    provider,
			DisplayName: DefaultSSOProviderName(provider),
			Source:      "unconfigured",
			IssuerURL:   DefaultSSOIssuerURL(provider),
		}, nil
	}
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(displayName) == "" {
		displayName = DefaultSSOProviderName(provider)
	}
	if strings.TrimSpace(issuerURL) == "" {
		issuerURL = DefaultSSOIssuerURL(provider)
	}
	res := &resolvedSSOProvider{
		Provider:    provider,
		DisplayName: displayName,
		Enabled:     enabled && clientID != "" && len(encSecret) > 0 && (provider != SSOProviderOIDC || issuerURL != ""),
		Source:      "database",
		IssuerURL:   strings.TrimRight(issuerURL, "/"),
		ClientID:    clientID,
		HasSecret:   len(encSecret) > 0,
		UpdatedAt:   updatedAt,
	}
	if decryptSecret && len(encSecret) > 0 {
		if s.cipher == nil {
			return nil, errors.New("encryption cipher not initialized")
		}
		plain, err := s.cipher.DecryptWithMaster(encSecret, secretNonce, crypto.SSOProviderAAD(provider))
		if err != nil {
			return nil, fmt.Errorf("decrypt SSO client secret: %w", err)
		}
		res.ClientSecret = string(plain)
	}
	return res, nil
}

// ListEnabledSSOProviders returns all enabled providers in display order (safe for public auth status).
func (s *Service) ListEnabledSSOProviders(ctx context.Context) ([]PublicSSOProvider, error) {
	out := []PublicSSOProvider{}
	for _, p := range SupportedSSOProviders {
		cfg, err := s.resolveSSOProvider(ctx, p, false)
		if err != nil {
			return nil, err
		}
		if cfg.Enabled {
			out = append(out, PublicSSOProvider{ID: cfg.Provider, Name: cfg.DisplayName})
		}
	}
	return out, nil
}

// ListSSOProviderConfigs returns full non-secret metadata for all supported providers (Owner-only).
func (s *Service) ListSSOProviderConfigs(ctx context.Context, callbackURLFor func(provider string) string) ([]store.SSOProviderConfig, error) {
	out := make([]store.SSOProviderConfig, 0, len(SupportedSSOProviders))
	for _, p := range SupportedSSOProviders {
		cfg, err := s.resolveSSOProvider(ctx, p, false)
		if err != nil {
			return nil, err
		}
		cb := ""
		if cfg.RedirectURL != "" {
			cb = cfg.RedirectURL
		} else if callbackURLFor != nil {
			cb = callbackURLFor(p)
		}
		out = append(out, store.SSOProviderConfig{
			Provider:        cfg.Provider,
			DisplayName:     cfg.DisplayName,
			Enabled:         cfg.Enabled,
			IssuerURL:       cfg.IssuerURL,
			ClientID:        cfg.ClientID,
			HasClientSecret: cfg.HasSecret,
			Source:          cfg.Source,
			CallbackURL:     cb,
			UpdatedAt:       cfg.UpdatedAt,
		})
	}
	return out, nil
}

// UpsertSSOProviderConfig saves or updates an organization SSO provider configuration (Owner-only).
func (s *Service) UpsertSSOProviderConfig(ctx context.Context, provider string, in UpsertSSOProviderInput) (*store.SSOProviderConfig, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}
	if s.envSSOProvider(provider) != nil {
		return nil, &StatusError{Code: http.StatusConflict, Message: "this provider is configured via environment variables and cannot be edited here"}
	}
	if s.cipher == nil {
		return nil, errors.New("encryption cipher not initialized")
	}

	clientID := strings.TrimSpace(in.ClientID)
	clientSecret := strings.TrimSpace(in.ClientSecret)
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = DefaultSSOProviderName(provider)
	}
	issuerURL := strings.TrimRight(strings.TrimSpace(in.IssuerURL), "/")
	if issuerURL == "" {
		issuerURL = DefaultSSOIssuerURL(provider)
	}

	if issuerURL != "" {
		if err := validateProviderBaseURL(issuerURL); err != nil {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
		}
	}

	// Preserve existing secret when editing without supplying a new secret
	var existingEnc, existingNonce []byte
	err := s.store.Pool.QueryRow(ctx, `
		SELECT encrypted_client_secret, secret_nonce FROM sso_providers WHERE provider = $1
	`, provider).Scan(&existingEnc, &existingNonce)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	var encSecret, secretNonce []byte
	if clientSecret != "" {
		encSecret, secretNonce, err = s.cipher.EncryptWithMaster([]byte(clientSecret), crypto.SSOProviderAAD(provider))
		if err != nil {
			return nil, fmt.Errorf("encrypt SSO client secret: %w", err)
		}
	} else {
		encSecret = existingEnc
		secretNonce = existingNonce
	}

	if in.Enabled {
		if clientID == "" {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "client_id is required to enable this SSO provider"}
		}
		if len(encSecret) == 0 {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "client_secret is required to enable this SSO provider"}
		}
		if provider == SSOProviderOIDC && issuerURL == "" {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "issuer_url is required for Custom OIDC"}
		}
	}

	var updatedAt time.Time
	err = s.store.Pool.QueryRow(ctx, `
		INSERT INTO sso_providers(provider, enabled, display_name, issuer_url, client_id, encrypted_client_secret, secret_nonce, updated_at)
		VALUES($1, $2, $3, $4, $5, $6, $7, NOW())
		ON CONFLICT (provider) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			display_name = EXCLUDED.display_name,
			issuer_url = EXCLUDED.issuer_url,
			client_id = EXCLUDED.client_id,
			encrypted_client_secret = EXCLUDED.encrypted_client_secret,
			secret_nonce = EXCLUDED.secret_nonce,
			updated_at = NOW()
		RETURNING updated_at
	`, provider, in.Enabled, displayName, issuerURL, clientID, encSecret, secretNonce).Scan(&updatedAt)
	if err != nil {
		return nil, err
	}

	return &store.SSOProviderConfig{
		Provider:        provider,
		DisplayName:     displayName,
		Enabled:         in.Enabled,
		IssuerURL:       issuerURL,
		ClientID:        clientID,
		HasClientSecret: len(encSecret) > 0,
		Source:          "database",
		UpdatedAt:       updatedAt,
	}, nil
}

// DeleteSSOProviderConfig removes a database-configured SSO provider (Owner-only).
func (s *Service) DeleteSSOProviderConfig(ctx context.Context, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}
	if s.envSSOProvider(provider) != nil {
		return &StatusError{Code: http.StatusConflict, Message: "this provider is configured via environment variables and cannot be deleted here"}
	}
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM sso_providers WHERE provider = $1`, provider)
	return err
}

func validateProviderBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("issuer/base URL must be a valid https:// URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("issuer/base URL must use https://")
	}
	return nil
}

// EffectiveSSORedirectURL returns either an explicit provider override or the computed callback URL.
func (s *Service) EffectiveSSORedirectURL(ctx context.Context, provider, fallbackCallbackURL string) (string, error) {
	cfg, err := s.resolveSSOProvider(ctx, provider, false)
	if err != nil {
		return "", err
	}
	if cfg.RedirectURL != "" {
		return cfg.RedirectURL, nil
	}
	return fallbackCallbackURL, nil
}

// BuildSSOAuthURL builds the authorization redirect URL for Google, GitHub, GitLab, or Custom OIDC.
func (s *Service) BuildSSOAuthURL(ctx context.Context, provider, state, codeChallenge, redirectURI string) (string, error) {
	cfg, err := s.resolveSSOProvider(ctx, provider, false)
	if err != nil {
		return "", err
	}
	if !cfg.Enabled {
		return "", &StatusError{Code: http.StatusNotFound, Message: fmt.Sprintf("%s SSO is not enabled", cfg.DisplayName)}
	}
	if cfg.RedirectURL != "" {
		redirectURI = cfg.RedirectURL
	}

	q := url.Values{}
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)

	var authEndpoint string
	switch cfg.Provider {
	case SSOProviderGoogle:
		if cfg.IssuerURL == "" || cfg.IssuerURL == DefaultSSOIssuerURL(SSOProviderGoogle) {
			authEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
		} else {
			doc, err := s.discoverOIDCIssuer(ctx, cfg.IssuerURL)
			if err != nil {
				return "", err
			}
			authEndpoint = doc.AuthorizationEndpoint
		}
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		q.Set("prompt", "select_account")
		if codeChallenge != "" {
			q.Set("code_challenge", codeChallenge)
			q.Set("code_challenge_method", "S256")
		}
	case SSOProviderGitHub:
		base := cfg.IssuerURL
		if base == "" {
			base = DefaultSSOIssuerURL(SSOProviderGitHub)
		}
		authEndpoint = strings.TrimRight(base, "/") + "/login/oauth/authorize"
		q.Set("scope", "read:user user:email")
	case SSOProviderGitLab:
		base := cfg.IssuerURL
		if base == "" {
			base = DefaultSSOIssuerURL(SSOProviderGitLab)
		}
		authEndpoint = strings.TrimRight(base, "/") + "/oauth/authorize"
		q.Set("response_type", "code")
		q.Set("scope", "openid profile email")
		if codeChallenge != "" {
			q.Set("code_challenge", codeChallenge)
			q.Set("code_challenge_method", "S256")
		}
	case SSOProviderOIDC:
		doc, err := s.discoverOIDCIssuer(ctx, cfg.IssuerURL)
		if err != nil {
			return "", err
		}
		authEndpoint = doc.AuthorizationEndpoint
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		if codeChallenge != "" {
			q.Set("code_challenge", codeChallenge)
			q.Set("code_challenge_method", "S256")
		}
	default:
		return "", &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}

	if err := validateOIDCEndpoint(authEndpoint, cfg.IssuerURL); err != nil {
		return "", err
	}
	sep := "?"
	if strings.Contains(authEndpoint, "?") {
		sep = "&"
	}
	return authEndpoint + sep + q.Encode(), nil
}

// ExchangeSSOCode exchanges the OAuth2/OIDC authorization code for a verified external user identity.
func (s *Service) ExchangeSSOCode(ctx context.Context, provider, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("missing authorization code")
	}
	cfg, err := s.resolveSSOProvider(ctx, provider, true)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled || cfg.ClientSecret == "" {
		return nil, fmt.Errorf("%s SSO is not enabled", cfg.DisplayName)
	}
	if cfg.RedirectURL != "" {
		redirectURI = cfg.RedirectURL
	}

	switch cfg.Provider {
	case SSOProviderGoogle:
		return s.exchangeGoogle(ctx, cfg, code, codeVerifier, redirectURI)
	case SSOProviderGitHub:
		return s.exchangeGitHub(ctx, cfg, code, redirectURI)
	case SSOProviderGitLab:
		return s.exchangeGitLab(ctx, cfg, code, codeVerifier, redirectURI)
	case SSOProviderOIDC:
		return s.exchangeGenericOIDC(ctx, cfg, code, codeVerifier, redirectURI)
	default:
		return nil, errors.New("unsupported SSO provider")
	}
}

func (s *Service) exchangeGoogle(ctx context.Context, cfg *resolvedSSOProvider, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	tokenEndpoint := "https://oauth2.googleapis.com/token"
	userinfoEndpoint := "https://openidconnect.googleapis.com/v1/userinfo"
	if cfg.IssuerURL != "" && cfg.IssuerURL != DefaultSSOIssuerURL(SSOProviderGoogle) {
		doc, err := s.discoverOIDCIssuer(ctx, cfg.IssuerURL)
		if err != nil {
			return nil, err
		}
		tokenEndpoint = doc.TokenEndpoint
		userinfoEndpoint = doc.UserinfoEndpoint
	}
	return s.exchangeOIDCFlow(ctx, SSOProviderGoogle, cfg, tokenEndpoint, userinfoEndpoint, code, codeVerifier, redirectURI)
}

func (s *Service) exchangeGitLab(ctx context.Context, cfg *resolvedSSOProvider, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	base := cfg.IssuerURL
	if base == "" {
		base = DefaultSSOIssuerURL(SSOProviderGitLab)
	}
	base = strings.TrimRight(base, "/")
	tokenEndpoint := base + "/oauth/token"
	userinfoEndpoint := base + "/oauth/userinfo"
	if err := validateOIDCEndpoint(tokenEndpoint, base); err != nil {
		return nil, err
	}
	if err := validateOIDCEndpoint(userinfoEndpoint, base); err != nil {
		return nil, err
	}
	return s.exchangeOIDCFlow(ctx, SSOProviderGitLab, cfg, tokenEndpoint, userinfoEndpoint, code, codeVerifier, redirectURI)
}

func (s *Service) exchangeGenericOIDC(ctx context.Context, cfg *resolvedSSOProvider, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	doc, err := s.discoverOIDCIssuer(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, err
	}
	return s.exchangeOIDCFlow(ctx, SSOProviderOIDC, cfg, doc.TokenEndpoint, doc.UserinfoEndpoint, code, codeVerifier, redirectURI)
}

func (s *Service) exchangeOIDCFlow(ctx context.Context, provider string, cfg *resolvedSSOProvider, tokenEndpoint, userinfoEndpoint, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s token endpoint returned HTTP %d", cfg.DisplayName, resp.StatusCode)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
		if tokResp.ErrorDesc != "" {
			return nil, fmt.Errorf("%s token exchange failed: %s", cfg.DisplayName, tokResp.ErrorDesc)
		}
		return nil, fmt.Errorf("%s token exchange failed", cfg.DisplayName)
	}

	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	uiReq.Header.Set("Accept", "application/json")
	uiResp, err := s.httpClient.Do(uiReq)
	if err != nil {
		return nil, err
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s userinfo endpoint returned HTTP %d", cfg.DisplayName, uiResp.StatusCode)
	}

	var info struct {
		Sub               any    `json:"sub"`
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Nickname          string `json:"nickname"`
	}
	if err := json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, fmt.Errorf("failed to decode %s userinfo", cfg.DisplayName)
	}

	sub := strings.TrimSpace(fmt.Sprint(info.Sub))
	if info.Sub == nil || sub == "" || sub == "<nil>" {
		return nil, fmt.Errorf("%s did not return a user subject (sub)", cfg.DisplayName)
	}
	email := strings.ToLower(strings.TrimSpace(info.Email))
	username := strings.TrimSpace(info.PreferredUsername)
	if username == "" {
		username = strings.TrimSpace(info.Nickname)
	}
	name := strings.TrimSpace(info.Name)
	if name == "" && username != "" {
		name = username
	}
	if name == "" && strings.Contains(email, "@") {
		name = strings.Split(email, "@")[0]
	}

	return &ExternalIdentity{
		Provider:      provider,
		Subject:       sub,
		Email:         email,
		EmailVerified: info.EmailVerified,
		Name:          name,
		Username:      username,
	}, nil
}

func (s *Service) exchangeGitHub(ctx context.Context, cfg *resolvedSSOProvider, code, redirectURI string) (*ExternalIdentity, error) {
	base := cfg.IssuerURL
	if base == "" {
		base = DefaultSSOIssuerURL(SSOProviderGitHub)
	}
	base = strings.TrimRight(base, "/")

	tokenEndpoint := base + "/login/oauth/access_token"
	apiBase := "https://api.github.com"
	if parsed, err := url.Parse(base); err == nil && !strings.EqualFold(parsed.Hostname(), "github.com") {
		apiBase = base + "/api/v3"
	}
	if err := validateOIDCEndpoint(tokenEndpoint, base); err != nil {
		return nil, err
	}
	if err := validateOIDCEndpoint(apiBase+"/user", base); err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "baoan-sso")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil {
		return nil, errors.New("GitHub token exchange failed")
	}
	if tokResp.Error != "" || tokResp.AccessToken == "" {
		if tokResp.ErrorDesc != "" {
			return nil, fmt.Errorf("GitHub token exchange failed: %s", tokResp.ErrorDesc)
		}
		return nil, errors.New("GitHub token exchange failed")
	}

	// Fetch GitHub user profile
	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/user", nil)
	if err != nil {
		return nil, err
	}
	userReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	userReq.Header.Set("Accept", "application/vnd.github+json")
	userReq.Header.Set("User-Agent", "baoan-sso")
	userResp, err := s.httpClient.Do(userReq)
	if err != nil {
		return nil, err
	}
	defer userResp.Body.Close()
	if userResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub user API returned HTTP %d", userResp.StatusCode)
	}
	var ghUser struct {
		ID    json.Number `json:"id"`
		Login string      `json:"login"`
		Name  string      `json:"name"`
		Email string      `json:"email"`
	}
	dec := json.NewDecoder(io.LimitReader(userResp.Body, 1<<20))
	dec.UseNumber()
	if err := dec.Decode(&ghUser); err != nil {
		return nil, errors.New("failed to decode GitHub user profile")
	}
	sub := strings.TrimSpace(ghUser.ID.String())
	if sub == "" || sub == "0" {
		return nil, errors.New("GitHub did not return a valid user ID")
	}

	// Fetch verified emails via /user/emails (required when GitHub email is set to private)
	email := ""
	emailVerified := false
	emailReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/user/emails", nil)
	if err == nil {
		emailReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
		emailReq.Header.Set("Accept", "application/vnd.github+json")
		emailReq.Header.Set("User-Agent", "baoan-sso")
		if emailResp, err := s.httpClient.Do(emailReq); err == nil {
			defer emailResp.Body.Close()
			if emailResp.StatusCode == http.StatusOK {
				var emails []struct {
					Email    string `json:"email"`
					Primary  bool   `json:"primary"`
					Verified bool   `json:"verified"`
				}
				if err := json.NewDecoder(io.LimitReader(emailResp.Body, 1<<20)).Decode(&emails); err == nil {
					for _, e := range emails {
						if e.Primary && e.Verified && strings.Contains(e.Email, "@") {
							email = strings.ToLower(strings.TrimSpace(e.Email))
							emailVerified = true
							break
						}
					}
					if email == "" {
						for _, e := range emails {
							if e.Verified && strings.Contains(e.Email, "@") {
								email = strings.ToLower(strings.TrimSpace(e.Email))
								emailVerified = true
								break
							}
						}
					}
				}
			}
		}
	}
	if email == "" && strings.Contains(ghUser.Email, "@") {
		email = strings.ToLower(strings.TrimSpace(ghUser.Email))
	}

	name := strings.TrimSpace(ghUser.Name)
	if name == "" {
		name = strings.TrimSpace(ghUser.Login)
	}
	if name == "" && strings.Contains(email, "@") {
		name = strings.Split(email, "@")[0]
	}

	return &ExternalIdentity{
		Provider:      SSOProviderGitHub,
		Subject:       sub,
		Email:         email,
		EmailVerified: emailVerified,
		Name:          name,
		Username:      strings.TrimSpace(ghUser.Login),
	}, nil
}

// CompleteSSOLogin authenticates an existing linked user or provisions/links via verified email.
func (s *Service) CompleteSSOLogin(ctx context.Context, ident *ExternalIdentity) (*store.User, error) {
	if ident == nil || !IsValidSSOProvider(ident.Provider) || strings.TrimSpace(ident.Subject) == "" {
		return nil, errors.New("invalid external identity")
	}

	// 1. Primary lookup strictly by immutable (provider, provider_subject)
	var u store.User
	err := s.store.Pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.role, u.oidc_sub, u.created_at
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = $1 AND ui.provider_subject = $2
		LIMIT 1
	`, ident.Provider, ident.Subject).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		_, _ = s.store.Pool.Exec(ctx, `
			UPDATE user_identities
			SET provider_email = $3, provider_username = $4, updated_at = NOW()
			WHERE provider = $1 AND provider_subject = $2
		`, ident.Provider, ident.Subject, ident.Email, ident.Username)
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 2. Email-based linking or new user provisioning strictly requires a verified email from the IdP
	if !ident.EmailVerified || ident.Email == "" || !strings.Contains(ident.Email, "@") {
		return nil, fmt.Errorf("your %s account must have a verified email address to sign in", DefaultSSOProviderName(ident.Provider))
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, initialAdminLockKey); err != nil {
		return nil, err
	}

	// Re-check existing user by email under lock
	err = tx.QueryRow(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users WHERE email = $1
		LIMIT 1
	`, ident.Email).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		var existingSub string
		subErr := tx.QueryRow(ctx, `
			SELECT provider_subject FROM user_identities WHERE user_id = $1 AND provider = $2
		`, u.ID, ident.Provider).Scan(&existingSub)
		if subErr == nil && existingSub != ident.Subject {
			return nil, fmt.Errorf("this account is already linked to a different %s identity", DefaultSSOProviderName(ident.Provider))
		}
		if subErr != nil && !errors.Is(subErr, pgx.ErrNoRows) {
			return nil, subErr
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
			VALUES($1, $2, $3, $4, $5, $6)
			ON CONFLICT (user_id, provider) DO UPDATE
				SET provider_email = EXCLUDED.provider_email,
				    provider_username = EXCLUDED.provider_username,
				    updated_at = NOW()
		`, uuid.NewString(), u.ID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
			return nil, err
		}
		if ident.Provider == SSOProviderOIDC && (u.OIDCSub == nil || *u.OIDCSub == "") {
			_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = $2, updated_at = NOW() WHERE id = $1`, u.ID, ident.Subject)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 3. Provision new user (first-ever user becomes organization owner; pending invites grant invited role)
	var userCount int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		return nil, err
	}
	role := "member"
	var consumedInviteID string
	if userCount == 0 {
		role = "owner"
	} else {
		var invID, invRole string
		if invErr := tx.QueryRow(ctx, `
			SELECT id, role FROM user_invites
			WHERE email = $1 AND accepted_at IS NULL AND expires_at > NOW()
			ORDER BY created_at DESC LIMIT 1
		`, ident.Email).Scan(&invID, &invRole); invErr == nil {
			role = invRole
			consumedInviteID = invID
		}
	}
	name := strings.TrimSpace(ident.Name)
	if name == "" {
		name = strings.Split(ident.Email, "@")[0]
	}
	var oidcSub *string
	if ident.Provider == SSOProviderOIDC {
		sub := ident.Subject
		oidcSub = &sub
	}
	u = store.User{
		ID:      uuid.NewString(),
		Email:   ident.Email,
		Name:    name,
		Role:    role,
		OIDCSub: oidcSub,
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO users(id, email, name, password_hash, role, oidc_sub)
		VALUES($1, $2, $3, '', $4, $5)
		RETURNING created_at
	`, u.ID, u.Email, u.Name, u.Role, u.OIDCSub).Scan(&u.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("provision SSO user: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
		VALUES($1, $2, $3, $4, $5, $6)
	`, uuid.NewString(), u.ID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
		return nil, err
	}
	if consumedInviteID != "" {
		_, _ = tx.Exec(ctx, `UPDATE user_invites SET accepted_at = NOW() WHERE id = $1`, consumedInviteID)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &u, nil
}

// LinkSSOIdentity connects an external SSO identity to an already-authenticated Baoan user.
func (s *Service) LinkSSOIdentity(ctx context.Context, userID string, ident *ExternalIdentity) error {
	if ident == nil || !IsValidSSOProvider(ident.Provider) || strings.TrimSpace(ident.Subject) == "" {
		return &StatusError{Code: http.StatusBadRequest, Message: "invalid external identity"}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "sso-link:"+ident.Provider+":"+ident.Subject); err != nil {
		return err
	}

	// Ensure external identity isn't already bound to a different user
	var existingOwner string
	err = tx.QueryRow(ctx, `
		SELECT user_id FROM user_identities WHERE provider = $1 AND provider_subject = $2
	`, ident.Provider, ident.Subject).Scan(&existingOwner)
	if err == nil {
		if existingOwner != userID {
			return &StatusError{Code: http.StatusConflict, Message: fmt.Sprintf("this %s account is already connected to another user", DefaultSSOProviderName(ident.Provider))}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE user_identities
			SET provider_email = $3, provider_username = $4, updated_at = NOW()
			WHERE provider = $1 AND provider_subject = $2
		`, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	// Ensure this user doesn't already have a different account linked for the same provider
	var existingSub string
	err = tx.QueryRow(ctx, `
		SELECT provider_subject FROM user_identities WHERE user_id = $1 AND provider = $2
	`, userID, ident.Provider).Scan(&existingSub)
	if err == nil && existingSub != ident.Subject {
		return &StatusError{Code: http.StatusConflict, Message: fmt.Sprintf("another %s account is already connected — disconnect it first", DefaultSSOProviderName(ident.Provider))}
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
		VALUES($1, $2, $3, $4, $5, $6)
	`, uuid.NewString(), userID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
		return err
	}
	if ident.Provider == SSOProviderOIDC {
		_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = $2, updated_at = NOW() WHERE id = $1`, userID, ident.Subject)
	}
	return tx.Commit(ctx)
}

// ListUserIdentities lists all SSO identities connected to a user.
func (s *Service) ListUserIdentities(ctx context.Context, userID string) ([]store.UserIdentity, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, user_id, provider, provider_email, provider_username, created_at
		FROM user_identities
		WHERE user_id = $1
		ORDER BY created_at ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.UserIdentity{}
	for rows.Next() {
		var id store.UserIdentity
		if err := rows.Scan(&id.ID, &id.UserID, &id.Provider, &id.ProviderEmail, &id.ProviderUsername, &id.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// UnlinkSSOIdentity disconnects an SSO provider from a user, preventing lockout if no other sign-in method exists.
func (s *Service) UnlinkSSOIdentity(ctx context.Context, userID, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "user-auth:"+userID); err != nil {
		return err
	}

	var pwHash string
	err = tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return err
	}

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_identities WHERE user_id = $1 AND provider = $2)`, userID, provider).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return &StatusError{Code: http.StatusNotFound, Message: fmt.Sprintf("%s is not connected to your account", DefaultSSOProviderName(provider))}
	}

	var totalIdentities int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_identities WHERE user_id = $1`, userID).Scan(&totalIdentities); err != nil {
		return err
	}
	if pwHash == "" && totalIdentities <= 1 {
		return &StatusError{Code: http.StatusBadRequest, Message: "cannot disconnect your last sign-in method — set a password or connect another SSO provider first"}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM user_identities WHERE user_id = $1 AND provider = $2`, userID, provider); err != nil {
		return err
	}
	if provider == SSOProviderOIDC {
		_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = NULL, updated_at = NOW() WHERE id = $1`, userID)
	}
	return tx.Commit(ctx)
}
