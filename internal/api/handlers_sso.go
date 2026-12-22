package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/crypto"
)

const (
	ssoStateCookieName     = "baoan_sso_state"
	oidcStateCookieName    = "baoan_oidc_state"
	oidcVerifierCookieName = "baoan_oidc_verifier"
)

func (s *Server) publicBaseURL(r *http.Request) string {
	if s.cfg != nil && s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || (s.cfg != nil && s.cfg.CookieSecure) {
		scheme = "https"
	} else if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" && s.cfg != nil {
		host = "localhost:" + s.cfg.Port
	}
	return scheme + "://" + host
}

func (s *Server) callbackURLForProvider(r *http.Request, provider string) string {
	return fmt.Sprintf("%s/api/v1/auth/sso/%s/callback", s.publicBaseURL(r), provider)
}

func (s *Server) clearSSOCookies(w http.ResponseWriter) {
	cookieSecure := s.cfg != nil && s.cfg.CookieSecure
	for _, c := range []struct{ name, path string }{
		{ssoStateCookieName, "/api/v1/auth/"},
		{oidcStateCookieName, "/api/v1/auth/oidc"},
		{oidcVerifierCookieName, "/api/v1/auth/oidc"},
	} {
		http.SetCookie(w, &http.Cookie{
			Name:     c.name,
			Value:    "",
			Path:     c.path,
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   cookieSecure,
		})
	}
}

func redirectWithSSOError(w http.ResponseWriter, r *http.Request, mode, msg string) {
	target := "/"
	if mode == "link" {
		target = "/profile"
	}
	q := url.Values{}
	q.Set("sso_error", msg)
	http.Redirect(w, r, target+"?"+q.Encode(), http.StatusFound)
}

func (s *Server) startSSOFlow(w http.ResponseWriter, r *http.Request, provider, mode, linkUserID, fallbackCallback string) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !auth.IsValidSSOProvider(provider) {
		writeErr(w, http.StatusNotFound, "unsupported SSO provider")
		return
	}
	redirectURI, err := s.auth.EffectiveSSORedirectURL(r.Context(), provider, fallbackCallback)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}

	state, _, _, err := crypto.GeneratePrefixedToken("st_")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to generate SSO state")
		return
	}
	var verifier, challenge, nonce string
	if provider != auth.SSOProviderGitHub {
		verifier, _, _, err = crypto.GeneratePrefixedToken("pkce_")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate PKCE verifier")
			return
		}
		challenge = auth.PKCEChallenge(verifier)
		nonce, _, _, err = crypto.GeneratePrefixedToken("nc_")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate OIDC nonce")
			return
		}
	}

	authURL, err := s.auth.BuildSSOAuthURLWithNonce(r.Context(), provider, state, challenge, nonce, redirectURI)
	if err != nil {
		if mode == "link" {
			redirectWithSSOError(w, r, mode, err.Error())
			return
		}
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadGateway), err.Error())
		return
	}

	signedState, err := s.auth.SignSSOState(auth.SSOStatePayload{
		Provider:    provider,
		State:       state,
		Verifier:    verifier,
		Nonce:       nonce,
		Mode:        mode,
		LinkUserID:  linkUserID,
		RedirectURI: redirectURI,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to sign SSO state")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName,
		Value:    signedState,
		Path:     "/api/v1/auth/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg != nil && s.cfg.CookieSecure,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleSSOLogin(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	s.startSSOFlow(w, r, provider, "login", "", s.callbackURLForProvider(r, provider))
}

func (s *Server) handleSSOLink(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can connect SSO providers")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	s.startSSOFlow(w, r, provider, "link", p.UserID, s.callbackURLForProvider(r, provider))
}

func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	s.completeSSOCallback(w, r, provider)
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	fallback := s.publicBaseURL(r) + "/api/v1/auth/oidc/callback"
	s.startSSOFlow(w, r, auth.SSOProviderOIDC, "login", "", fallback)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	s.completeSSOCallback(w, r, auth.SSOProviderOIDC)
}

func (s *Server) completeSSOCallback(w http.ResponseWriter, r *http.Request, provider string) {
	// Always clear one-time SSO/OIDC cookies before writing any response headers
	s.clearSSOCookies(w)

	provider = strings.ToLower(strings.TrimSpace(provider))
	if !auth.IsValidSSOProvider(provider) {
		writeErr(w, http.StatusNotFound, "unsupported SSO provider")
		return
	}

	c, err := r.Cookie(ssoStateCookieName)
	qState := strings.TrimSpace(r.URL.Query().Get("state"))
	if err != nil || c.Value == "" || qState == "" || s.auth == nil {
		writeErr(w, http.StatusBadRequest, "invalid SSO state")
		return
	}
	payload, err := s.auth.VerifySSOState(c.Value, provider, qState)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	if provErr := strings.TrimSpace(r.URL.Query().Get("error")); provErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		if desc == "" {
			desc = fmt.Sprintf("%s sign-in was cancelled or denied (%s)", auth.DefaultSSOProviderName(provider), provErr)
		}
		redirectWithSSOError(w, r, payload.Mode, desc)
		return
	}

	ident, err := s.auth.ExchangeSSOCodeWithNonce(r.Context(), provider, r.URL.Query().Get("code"), payload.Verifier, payload.Nonce, payload.RedirectURI)
	if err != nil {
		redirectWithSSOError(w, r, payload.Mode, err.Error())
		return
	}

	if payload.Mode == "link" {
		p, authErr := s.auth.ResolvePrincipal(r)
		if authErr != nil || p.Type != "user" || p.UserID == "" || p.UserID != payload.LinkUserID {
			redirectWithSSOError(w, r, "link", "session mismatch — please sign in again before connecting an SSO provider")
			return
		}
		if err := s.auth.LinkSSOIdentity(r.Context(), p.UserID, ident); err != nil {
			redirectWithSSOError(w, r, "link", err.Error())
			return
		}
		s.store.WriteAudit(r.Context(), "user", p.UserID, p.Email, "auth.sso.link", "user", p.UserID, nil, map[string]any{
			"provider": provider,
			"email":    ident.Email,
			"username": ident.Username,
		}, s.auth.ClientIP(r))
		q := url.Values{}
		q.Set("sso_linked", provider)
		http.Redirect(w, r, "/profile?"+q.Encode(), http.StatusFound)
		return
	}

	u, err := s.auth.CompleteSSOLogin(r.Context(), ident)
	if err != nil {
		redirectWithSSOError(w, r, "login", err.Error())
		return
	}
	tok, exp, err := s.auth.CreateSessionWithMeta(r.Context(), u.ID, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		redirectWithSSOError(w, r, "login", "failed to create session")
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.sso.login", "user", u.ID, nil, map[string]any{
		"provider": provider,
	}, s.auth.ClientIP(r))
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleUnlinkSSOIdentity(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can disconnect SSO providers")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if err := s.auth.UnlinkSSOIdentity(r.Context(), p.UserID, provider); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.sso.unlink", "user", p.UserID, nil, map[string]any{
		"provider": provider,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"unlinked": true})
}

func (s *Server) handleListSSOProviders(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required to view SSO provider settings")
		return
	}
	providers, err := s.auth.ListSSOProviderConfigs(r.Context(), func(provider string) string {
		return s.callbackURLForProvider(r, provider)
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, providers)
}

func (s *Server) handleUpsertSSOProvider(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required to configure SSO providers")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	var req auth.UpsertSSOProviderInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cfg, err := s.auth.UpsertSSOProviderConfig(r.Context(), provider, req)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	cfg.CallbackURL = s.callbackURLForProvider(r, provider)
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sso.provider.update", "sso_provider", provider, nil, map[string]any{
		"enabled": cfg.Enabled,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleDeleteSSOProvider(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required to remove SSO provider settings")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if err := s.auth.DeleteSSOProviderConfig(r.Context(), provider); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "sso.provider.delete", "sso_provider", provider, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleGetSSOPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to view SSO policy"); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.effectiveSSOPolicy(r.Context()))
}

func (s *Server) handleUpdateSSOPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to update SSO policy")
	if !ok {
		return
	}
	var req auth.UpdateSSOPolicyInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pol, err := s.auth.UpdateSSOPolicy(r.Context(), p.Role, req)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "settings.sso_policy.update", "global_settings", "default", nil, map[string]any{
		"disable_local_registration": pol.DisableLocalRegistration,
		"enforce_sso":                pol.EnforceSSO,
		"enforce_sso_allow_owner":    pol.EnforceSSOAllowOwner,
		"sso_auto_provision":         pol.AutoProvision,
		"allowed_domains_count":      len(pol.AllowedDomains),
		"role_mappings_count":        len(pol.RoleMappings),
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, pol)
}
