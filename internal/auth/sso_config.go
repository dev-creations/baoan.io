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
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

const (
	SSOProviderGoogle = "google"
	SSOProviderEntra  = "entra"
	SSOProviderGitHub = "github"
	SSOProviderGitLab = "gitlab"
	SSOProviderOIDC   = "oidc"
)

// SupportedSSOProviders defines the canonical display order of built-in SSO providers.
var SupportedSSOProviders = []string{
	SSOProviderGoogle,
	SSOProviderEntra,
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
	Roles         []string
	Groups        []string
}

// SSOStatePayload is HMAC-signed into a short-lived HttpOnly cookie to protect OAuth2/OIDC callbacks.
type SSOStatePayload struct {
	Provider    string `json:"p"`
	State       string `json:"s"`
	Verifier    string `json:"v,omitempty"`
	Nonce       string `json:"n,omitempty"`
	Mode        string `json:"m"` // "login" | "link"
	LinkUserID  string `json:"u,omitempty"`
	RedirectURI string `json:"r"`
	ExpiresAt   int64  `json:"e"`
}

// UpsertSSOProviderInput is submitted by an organization owner/admin to configure an SSO provider in Postgres.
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
	case SSOProviderGoogle, SSOProviderEntra, SSOProviderGitHub, SSOProviderGitLab, SSOProviderOIDC:
		return true
	default:
		return false
	}
}

func DefaultSSOProviderName(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case SSOProviderGoogle:
		return "Google"
	case SSOProviderEntra:
		return "Microsoft Entra ID"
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
	case SSOProviderEntra:
		if s.cfg.EntraEnvEnabled() {
			issuer, _, err := NormalizeEntraIssuer(s.cfg.EntraTenantID)
			if err == nil && issuer != "" {
				name := s.cfg.EntraDisplayName
				if name == "" {
					name = DefaultSSOProviderName(SSOProviderEntra)
				}
				return &resolvedSSOProvider{
					Provider:     SSOProviderEntra,
					DisplayName:  name,
					Enabled:      true,
					Source:       "env",
					IssuerURL:    issuer,
					ClientID:     s.cfg.EntraClientID,
					ClientSecret: s.cfg.EntraClientSecret,
					HasSecret:    true,
					RedirectURL:  s.cfg.EntraRedirectURL,
				}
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
		Enabled:     enabled && clientID != "" && len(encSecret) > 0 && ((provider != SSOProviderOIDC && provider != SSOProviderEntra) || issuerURL != ""),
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

// ListSSOProviderConfigs returns full non-secret metadata for all supported providers (Owner/Admin).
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

// UpsertSSOProviderConfig saves or updates an organization SSO provider configuration (Owner/Admin).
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
	if provider == SSOProviderEntra && issuerURL != "" {
		normIssuer, _, normErr := NormalizeEntraIssuer(issuerURL)
		if normErr != nil {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: normErr.Error()}
		}
		issuerURL = normIssuer
	}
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
	err := s.store.DB(ctx).QueryRow(ctx, `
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

	if !in.Enabled {
		if err := s.ensureNotDisablingLastEnforcedSSO(ctx, provider); err != nil {
			return nil, err
		}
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
		if provider == SSOProviderEntra && issuerURL == "" {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "tenant ID or issuer URL is required for Microsoft Entra ID"}
		}
	}

	var updatedAt time.Time
	err = s.store.DB(ctx).QueryRow(ctx, `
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

// DeleteSSOProviderConfig removes a database-configured SSO provider (Owner/Admin).
func (s *Service) DeleteSSOProviderConfig(ctx context.Context, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}
	if s.envSSOProvider(provider) != nil {
		return &StatusError{Code: http.StatusConflict, Message: "this provider is configured via environment variables and cannot be deleted here"}
	}
	if err := s.ensureNotDisablingLastEnforcedSSO(ctx, provider); err != nil {
		return err
	}
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM sso_providers WHERE provider = $1`, provider)
	return err
}

func (s *Service) ensureNotDisablingLastEnforcedSSO(ctx context.Context, targetProvider string) error {
	pol := s.EffectiveSSOPolicy(ctx)
	if !pol.EnforceSSO {
		return nil
	}
	enabled, err := s.ListEnabledSSOProviders(ctx)
	if err != nil {
		return err
	}
	if len(enabled) == 1 && enabled[0].ID == targetProvider {
		return &StatusError{Code: http.StatusConflict, Message: "cannot disable or remove the only active SSO provider while Enforce SSO is enabled"}
	}
	return nil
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
