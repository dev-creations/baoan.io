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

	"github.com/dev-creations/baoan.io/internal/store"
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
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

func (s *Service) discoverOIDCIssuer(ctx context.Context, issuer string) (*oidcDiscovery, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return nil, errors.New("OIDC issuer URL is not configured")
	}
	wellKnown := issuer + "/.well-known/openid-configuration"
	if err := validateOIDCEndpoint(wellKnown, issuer); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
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
	if err := validateOIDCEndpoint(doc.AuthorizationEndpoint, issuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC authorization_endpoint: %w", err)
	}
	if err := validateOIDCEndpoint(doc.TokenEndpoint, issuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC token_endpoint: %w", err)
	}
	if strings.TrimSpace(doc.UserinfoEndpoint) != "" {
		if err := validateOIDCEndpoint(doc.UserinfoEndpoint, issuer); err != nil {
			return nil, fmt.Errorf("invalid OIDC userinfo_endpoint: %w", err)
		}
	}
	if strings.TrimSpace(doc.JWKSURI) != "" {
		if err := validateOIDCEndpoint(doc.JWKSURI, issuer); err != nil {
			return nil, fmt.Errorf("invalid OIDC jwks_uri: %w", err)
		}
	}
	if strings.TrimSpace(doc.UserinfoEndpoint) == "" && strings.TrimSpace(doc.JWKSURI) == "" {
		return nil, errors.New("OIDC discovery must provide userinfo_endpoint or jwks_uri")
	}
	return &doc, nil
}

// OIDCAuthURL builds the authorization URL for the generic OIDC provider (legacy wrapper).
func (s *Service) OIDCAuthURL(ctx context.Context, state, codeChallenge string) (string, error) {
	redirectURI := ""
	if s.cfg != nil {
		redirectURI = s.cfg.OIDCRedirectURL
	}
	return s.BuildSSOAuthURL(ctx, SSOProviderOIDC, state, codeChallenge, redirectURI)
}

// HandleOIDCCallback completes the generic OIDC login callback (legacy wrapper).
func (s *Service) HandleOIDCCallback(ctx context.Context, code, codeVerifier string) (*store.User, error) {
	redirectURI := ""
	if s.cfg != nil {
		redirectURI = s.cfg.OIDCRedirectURL
	}
	ident, err := s.ExchangeSSOCode(ctx, SSOProviderOIDC, code, codeVerifier, redirectURI)
	if err != nil {
		return nil, err
	}
	return s.CompleteSSOLogin(ctx, ident)
}
