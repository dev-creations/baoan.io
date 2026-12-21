package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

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
		applyPKCEParams(q, codeChallenge)
	case SSOProviderGitHub:
		base := nonEmptyOr(cfg.IssuerURL, DefaultSSOIssuerURL(SSOProviderGitHub))
		authEndpoint = strings.TrimRight(base, "/") + "/login/oauth/authorize"
		q.Set("scope", "read:user user:email")
	case SSOProviderGitLab:
		base := nonEmptyOr(cfg.IssuerURL, DefaultSSOIssuerURL(SSOProviderGitLab))
		authEndpoint = strings.TrimRight(base, "/") + "/oauth/authorize"
		q.Set("response_type", "code")
		q.Set("scope", "openid profile email")
		applyPKCEParams(q, codeChallenge)
	case SSOProviderOIDC:
		doc, err := s.discoverOIDCIssuer(ctx, cfg.IssuerURL)
		if err != nil {
			return "", err
		}
		authEndpoint = doc.AuthorizationEndpoint
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		applyPKCEParams(q, codeChallenge)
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

func applyPKCEParams(q url.Values, codeChallenge string) {
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return fallback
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
	base := strings.TrimRight(nonEmptyOr(cfg.IssuerURL, DefaultSSOIssuerURL(SSOProviderGitLab)), "/")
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

func (s *Service) postOAuthToken(ctx context.Context, endpoint, displayName string, form url.Values, userAgent string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s token endpoint returned HTTP %d", displayName, resp.StatusCode)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil || tokResp.Error != "" || tokResp.AccessToken == "" {
		if tokResp.ErrorDesc != "" {
			return "", fmt.Errorf("%s token exchange failed: %s", displayName, tokResp.ErrorDesc)
		}
		return "", fmt.Errorf("%s token exchange failed", displayName)
	}
	return tokResp.AccessToken, nil
}

func (s *Service) exchangeOIDCFlow(ctx context.Context, provider string, cfg *resolvedSSOProvider, tokenEndpoint, userinfoEndpoint, code, codeVerifier, redirectURI string) (*ExternalIdentity, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	accessToken, err := s.postOAuthToken(ctx, tokenEndpoint, cfg.DisplayName, form, "")
	if err != nil {
		return nil, err
	}

	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	uiReq.Header.Set("Authorization", "Bearer "+accessToken)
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
	username := nonEmptyOr(strings.TrimSpace(info.PreferredUsername), strings.TrimSpace(info.Nickname))
	name := deriveDisplayName(info.Name, username, email)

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
	base := strings.TrimRight(nonEmptyOr(cfg.IssuerURL, DefaultSSOIssuerURL(SSOProviderGitHub)), "/")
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

	accessToken, err := s.postOAuthToken(ctx, tokenEndpoint, "GitHub", url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	}, "baoan-sso")
	if err != nil {
		return nil, err
	}

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/user", nil)
	if err != nil {
		return nil, err
	}
	userReq.Header.Set("Authorization", "Bearer "+accessToken)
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

	email, emailVerified := s.fetchGitHubVerifiedEmail(ctx, apiBase, accessToken, ghUser.Email)
	return &ExternalIdentity{
		Provider:      SSOProviderGitHub,
		Subject:       sub,
		Email:         email,
		EmailVerified: emailVerified,
		Name:          deriveDisplayName(ghUser.Name, ghUser.Login, email),
		Username:      strings.TrimSpace(ghUser.Login),
	}, nil
}

func (s *Service) fetchGitHubVerifiedEmail(ctx context.Context, apiBase, accessToken, fallbackEmail string) (string, bool) {
	emailReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/user/emails", nil)
	if err == nil {
		emailReq.Header.Set("Authorization", "Bearer "+accessToken)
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
							return strings.ToLower(strings.TrimSpace(e.Email)), true
						}
					}
					for _, e := range emails {
						if e.Verified && strings.Contains(e.Email, "@") {
							return strings.ToLower(strings.TrimSpace(e.Email)), true
						}
					}
				}
			}
		}
	}
	if strings.Contains(fallbackEmail, "@") {
		return strings.ToLower(strings.TrimSpace(fallbackEmail)), false
	}
	return "", false
}

func deriveDisplayName(name, username, email string) string {
	if s := strings.TrimSpace(name); s != "" {
		return s
	}
	if s := strings.TrimSpace(username); s != "" {
		return s
	}
	if strings.Contains(email, "@") {
		return strings.Split(email, "@")[0]
	}
	return ""
}
