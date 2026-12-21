package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestSSOProvidersAndUserProfileLifecycle(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	// Mock Google OIDC IdP (uses OIDC discovery + PKCE)
	var googleURL string
	googleIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": googleURL + "/auth",
				"token_endpoint":         googleURL + "/token",
				"userinfo_endpoint":      googleURL + "/userinfo",
			})
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("code_verifier") == "" || r.FormValue("client_secret") != "google-secret-xyz" {
				http.Error(w, "invalid token request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok_google_" + r.FormValue("code")})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "google-sub-999",
				"email":          "ada@example.com",
				"email_verified": true,
				"name":           "Ada Lovelace",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleIdP.Close()
	googleURL = googleIdP.URL

	// Mock GitHub OAuth2 IdP (with private email resolved from /api/v3/user/emails)
	githubIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			_ = r.ParseForm()
			if r.FormValue("client_secret") != "gh-secret-123" {
				http.Error(w, "bad secret", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_access_token"})
		case "/api/v3/user":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    424242,
				"login": "adalovelace",
				"name":  "Ada Lovelace",
				"email": nil, // private email on GitHub profile
			})
		case "/api/v3/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "unverified@example.com", "primary": false, "verified": false},
				{"email": "ada@example.com", "primary": true, "verified": true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer githubIdP.Close()

	// Mock GitLab OIDC IdP
	gitlabIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			_ = r.ParseForm()
			if r.FormValue("code_verifier") == "" || r.FormValue("client_secret") != "gl-secret-789" {
				http.Error(w, "bad gitlab token exchange", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gl_access_token"})
		case "/oauth/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                "777123",
				"email":              "grace@example.com",
				"email_verified":     true,
				"name":               "Grace Hopper",
				"preferred_username": "ghopper",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gitlabIdP.Close()

	cfg := &config.Config{MasterKey: masterKey, AgentProxyPort: "8443"}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, nil, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	noRedirect := func(base *http.Client) *http.Client {
		cp := *base
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &cp
	}

	ownerClient := newTestHTTPClient(t)
	adminClient := newTestHTTPClient(t)
	memberClient := newTestHTTPClient(t)

	// 1. Setup org owner + org admin + member
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "admin@example.com", "name": "Org Admin", "password": "AdminPassword123!", "role": "admin",
	}); code != http.StatusCreated {
		t.Fatalf("create org admin expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "member@example.com", "name": "Member", "password": "MemberPassword123!", "role": "member",
	}); code != http.StatusCreated {
		t.Fatalf("create member expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "admin@example.com", "password": "AdminPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("admin login expected 200, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, memberClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "member@example.com", "password": "MemberPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("member login expected 200, got %d: %s", code, raw)
	}

	// 2. Regular member must receive 403 on SSO provider config endpoints, while org admin & owner are allowed
	if code, _ := doJSON(t, memberClient, http.MethodGet, ts.URL+"/api/v1/sso/providers", nil); code != http.StatusForbidden {
		t.Fatalf("member listing SSO providers expected 403, got %d", code)
	}
	if code, _ := doJSON(t, memberClient, http.MethodPut, ts.URL+"/api/v1/sso/providers/github", map[string]any{
		"enabled": true, "client_id": "x", "client_secret": "y",
	}); code != http.StatusForbidden {
		t.Fatalf("member configuring SSO provider expected 403, got %d", code)
	}
	if code, _ := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/v1/sso/providers", nil); code != http.StatusOK {
		t.Fatalf("org admin listing SSO providers expected 200, got %d", code)
	}

	// 3. Owner and org admin configure Google, GitHub, and GitLab SSO via API (encrypted in Postgres)
	for _, tc := range []struct {
		client   *http.Client
		provider string
		issuer   string
		clientID string
		secret   string
	}{
		{ownerClient, "google", googleURL, "google-client", "google-secret-xyz"},
		{adminClient, "github", githubIdP.URL, "gh-client", "gh-secret-123"},
		{ownerClient, "gitlab", gitlabIdP.URL, "gl-client", "gl-secret-789"},
	} {
		code, raw := doJSON(t, tc.client, http.MethodPut, ts.URL+"/api/v1/sso/providers/"+tc.provider, map[string]any{
			"enabled":       true,
			"issuer_url":    tc.issuer,
			"client_id":     tc.clientID,
			"client_secret": tc.secret,
		})
		if code != http.StatusOK {
			t.Fatalf("configure %s expected 200, got %d: %s", tc.provider, code, raw)
		}
		if strings.Contains(string(raw), tc.secret) {
			t.Fatalf("plaintext client secret leaked in API response for %s", tc.provider)
		}
		var rawCT []byte
		if err := st.Pool.QueryRow(context.Background(), `SELECT encrypted_client_secret FROM sso_providers WHERE provider = $1`, tc.provider).Scan(&rawCT); err != nil {
			t.Fatalf("query encrypted_client_secret: %v", err)
		}
		if bytes.Contains(rawCT, []byte(tc.secret)) {
			t.Fatalf("plaintext client secret leaked in PostgreSQL storage for %s", tc.provider)
		}
	}

	// Public /auth/status advertises Google, GitHub, GitLab
	code, raw := doJSON(t, newTestHTTPClient(t), http.MethodGet, ts.URL+"/api/v1/auth/status", nil)
	if code != http.StatusOK {
		t.Fatalf("auth/status expected 200, got %d", code)
	}
	var statusResp struct {
		OIDCEnabled  bool                     `json:"oidc_enabled"`
		SSOProviders []auth.PublicSSOProvider `json:"sso_providers"`
	}
	_ = json.Unmarshal(raw, &statusResp)
	if !statusResp.OIDCEnabled || len(statusResp.SSOProviders) != 3 {
		t.Fatalf("expected 3 enabled SSO providers, got %+v", statusResp)
	}

	// Helper to simulate full browser OAuth login/link round-trip
	runOAuthFlow := func(client *http.Client, startPath, authCode string) *http.Response {
		t.Helper()
		nr := noRedirect(client)
		resp1, err := nr.Get(ts.URL + startPath)
		if err != nil {
			t.Fatalf("GET %s: %v", startPath, err)
		}
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from %s, got %d", startPath, resp1.StatusCode)
		}
		loc, err := url.Parse(resp1.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse redirect location: %v", err)
		}
		state := loc.Query().Get("state")
		redirectURI := loc.Query().Get("redirect_uri")
		if state == "" || redirectURI == "" {
			t.Fatalf("missing state or redirect_uri in %s", loc.String())
		}
		cbURL := redirectURI + "?code=" + url.QueryEscape(authCode) + "&state=" + url.QueryEscape(state)
		resp2, err := nr.Get(cbURL)
		if err != nil {
			t.Fatalf("GET callback %s: %v", cbURL, err)
		}
		resp2.Body.Close()
		return resp2
	}

	// 4. New user signs in via GitHub (private email resolved via /user/emails) -> provisioned with has_password=false
	adaClient := newTestHTTPClient(t)
	cbResp := runOAuthFlow(adaClient, "/api/v1/auth/sso/github/login", "code-gh-1")
	if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("GitHub SSO login expected redirect to /, got %d -> %q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	code, raw = doJSON(t, adaClient, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /profile expected 200, got %d: %s", code, raw)
	}
	var prof auth.UserProfile
	_ = json.Unmarshal(raw, &prof)
	if prof.Email != "ada@example.com" || prof.HasPassword || len(prof.Identities) != 1 || prof.Identities[0].Provider != "github" || prof.Identities[0].ProviderUsername != "adalovelace" {
		t.Fatalf("unexpected GitHub profile: %+v", prof)
	}

	// 5. Lockout protection: Ada CANNOT disconnect GitHub while she has no password and no other SSO provider
	if code, raw = doJSON(t, adaClient, http.MethodDelete, ts.URL+"/api/v1/auth/identities/github", nil); code != http.StatusBadRequest {
		t.Fatalf("disconnecting last sign-in method expected 400, got %d: %s", code, raw)
	}

	// 6. Ada updates her profile name
	if code, raw = doJSON(t, adaClient, http.MethodPatch, ts.URL+"/api/v1/auth/profile", map[string]string{"name": "Ada King"}); code != http.StatusOK {
		t.Fatalf("PATCH /profile expected 200, got %d: %s", code, raw)
	}

	// 7. Ada connects Google SSO from her profile
	linkResp := runOAuthFlow(adaClient, "/api/v1/auth/sso/google/link", "code-google-1")
	if linkResp.StatusCode != http.StatusFound || linkResp.Header.Get("Location") != "/profile?sso_linked=google" {
		t.Fatalf("Google SSO link expected redirect to /profile?sso_linked=google, got %d -> %q", linkResp.StatusCode, linkResp.Header.Get("Location"))
	}

	// 8. Org owner tries to link the SAME Google account -> rejected with sso_error conflict
	conflictResp := runOAuthFlow(ownerClient, "/api/v1/auth/sso/google/link", "code-google-conflict")
	if conflictResp.StatusCode != http.StatusFound || !strings.HasPrefix(conflictResp.Header.Get("Location"), "/profile?sso_error=") {
		t.Fatalf("duplicate Google link expected redirect to /profile?sso_error=..., got %d -> %q", conflictResp.StatusCode, conflictResp.Header.Get("Location"))
	}

	// 9. Now Ada CAN disconnect GitHub because Google is still linked!
	if code, raw = doJSON(t, adaClient, http.MethodDelete, ts.URL+"/api/v1/auth/identities/github", nil); code != http.StatusOK {
		t.Fatalf("disconnecting GitHub with Google still linked expected 200, got %d: %s", code, raw)
	}

	// 10. Ada sets a local password (no current_password required since has_password=false), then disconnects Google too
	if code, raw = doJSON(t, adaClient, http.MethodPost, ts.URL+"/api/v1/auth/change-password", map[string]string{
		"new_password": "AdaNewPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("setting initial password expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, adaClient, http.MethodDelete, ts.URL+"/api/v1/auth/identities/google", nil); code != http.StatusOK {
		t.Fatalf("disconnecting Google after setting password expected 200, got %d: %s", code, raw)
	}

	// 11. GitLab SSO login provisions Grace Hopper cleanly
	graceClient := newTestHTTPClient(t)
	glResp := runOAuthFlow(graceClient, "/api/v1/auth/sso/gitlab/login", "code-gl-1")
	if glResp.StatusCode != http.StatusFound || glResp.Header.Get("Location") != "/" {
		t.Fatalf("GitLab SSO login expected redirect to /, got %d -> %q", glResp.StatusCode, glResp.Header.Get("Location"))
	}
	code, raw = doJSON(t, graceClient, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	if code != http.StatusOK {
		t.Fatalf("Grace profile expected 200, got %d", code)
	}
	var graceProf auth.UserProfile
	_ = json.Unmarshal(raw, &graceProf)
	if graceProf.Email != "grace@example.com" || len(graceProf.Identities) != 1 || graceProf.Identities[0].Provider != "gitlab" || graceProf.Identities[0].ProviderUsername != "ghopper" {
		t.Fatalf("unexpected GitLab profile: %+v", graceProf)
	}
	var _ store.UserIdentity // ensure models import stays referenced
}

func TestFirstOwnerBootstrapViaSSOAndDisableLocalRegistration(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	// Mock OIDC IdP returning different verified identities based on authorization code
	var idpURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": idpURL + "/auth",
				"token_endpoint":         idpURL + "/token",
				"userinfo_endpoint":      idpURL + "/userinfo",
			})
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("code_verifier") == "" || r.FormValue("client_secret") != "oidc-secret-abc" {
				http.Error(w, "invalid token request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok_" + r.FormValue("code")})
		case "/userinfo":
			authz := r.Header.Get("Authorization")
			if strings.Contains(authz, "tok_code-owner") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"sub":            "first-owner-sub",
					"email":          "founder@example.com",
					"email_verified": true,
					"name":           "First Founder",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "invited-admin-sub",
				"email":          "invited-admin@example.com",
				"email_verified": true,
				"name":           "Invited Admin",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	cfg := &config.Config{
		MasterKey:                masterKey,
		AgentProxyPort:           "8443",
		DisableLocalRegistration: true,
		GoogleClientID:           "google-client-id-env",
		GoogleClientSecret:       "google-client-secret-env",
		OIDCIssuer:               idpURL,
		OIDCClientID:             "oidc-client-id",
		OIDCClientSecret:         "oidc-secret-abc",
		OIDCDisplayName:          "Corp SSO",
	}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, nil, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	noRedirect := func(base *http.Client) *http.Client {
		cp := *base
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &cp
	}

	guestClient := newTestHTTPClient(t)

	// 1. On empty DB, /auth/status advertises needs_setup=true, local_registration_disabled=true, and env SSO providers (including Google)
	code, raw := doJSON(t, guestClient, http.MethodGet, ts.URL+"/api/v1/auth/status", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /auth/status expected 200, got %d: %s", code, raw)
	}
	var status struct {
		NeedsSetup                bool                     `json:"needs_setup"`
		Authenticated             bool                     `json:"authenticated"`
		LocalRegistrationDisabled bool                     `json:"local_registration_disabled"`
		SSOProviders              []auth.PublicSSOProvider `json:"sso_providers"`
	}
	_ = json.Unmarshal(raw, &status)
	if !status.NeedsSetup || status.Authenticated || !status.LocalRegistrationDisabled {
		t.Fatalf("unexpected initial auth status: %+v", status)
	}
	foundGoogle, foundOIDC := false, false
	for _, p := range status.SSOProviders {
		if p.ID == "google" {
			foundGoogle = true
		}
		if p.ID == "oidc" {
			foundOIDC = true
		}
	}
	if !foundGoogle || !foundOIDC {
		t.Fatalf("expected google and oidc in initial sso_providers, got %+v", status.SSOProviders)
	}

	// 2. Local password setup MUST be rejected with 403 when DisableLocalRegistration=true
	if code, raw = doJSON(t, guestClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "local@example.com", "name": "Local", "password": "LocalPassword123!",
	}); code != http.StatusForbidden {
		t.Fatalf("POST /auth/setup expected 403 when local registration disabled, got %d: %s", code, raw)
	}

	runOIDCLogin := func(client *http.Client, authCode string) *http.Response {
		t.Helper()
		nr := noRedirect(client)
		resp, err := nr.Get(ts.URL + "/api/v1/auth/sso/oidc/login")
		if err != nil {
			t.Fatalf("start SSO login: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from SSO start, got %d", resp.StatusCode)
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse auth redirect: %v", err)
		}
		cbURL := ts.URL + "/api/v1/auth/sso/oidc/callback?code=" + url.QueryEscape(authCode) + "&state=" + url.QueryEscape(loc.Query().Get("state"))
		cbResp, err := nr.Get(cbURL)
		if err != nil {
			t.Fatalf("SSO callback: %v", err)
		}
		_ = cbResp.Body.Close()
		return cbResp
	}

	// 3. First-ever login via SSO provisions the initial organization OWNER and completes setup
	ownerClient := newTestHTTPClient(t)
	cbResp := runOIDCLogin(ownerClient, "code-owner")
	if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("first SSO login expected redirect to /, got %d -> %q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	code, raw = doJSON(t, ownerClient, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	if code != http.StatusOK {
		t.Fatalf("owner profile expected 200, got %d: %s", code, raw)
	}
	var ownerProf auth.UserProfile
	_ = json.Unmarshal(raw, &ownerProf)
	if ownerProf.Email != "founder@example.com" || ownerProf.Role != "owner" || ownerProf.HasPassword {
		t.Fatalf("expected first SSO user to be owner without password, got %+v", ownerProf)
	}

	// 4. Owner creates an admin invite -> local password acceptance MUST return 403, while SSO login accepts & grants admin role
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/invites", map[string]any{
		"email": "invited-admin@example.com", "name": "Invited Admin", "role": "admin", "send_email": false,
	})
	if code != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", code, raw)
	}
	var invCreated struct {
		InviteToken string `json:"invite_token"`
	}
	_ = json.Unmarshal(raw, &invCreated)

	// Public invite endpoint advertises local_registration_disabled=true
	code, raw = doJSON(t, guestClient, http.MethodGet, ts.URL+"/api/v1/auth/invite/"+invCreated.InviteToken, nil)
	if code != http.StatusOK {
		t.Fatalf("GET public invite expected 200, got %d: %s", code, raw)
	}
	var pubInv struct {
		LocalRegistrationDisabled bool `json:"local_registration_disabled"`
	}
	_ = json.Unmarshal(raw, &pubInv)
	if !pubInv.LocalRegistrationDisabled {
		t.Fatalf("expected local_registration_disabled=true on public invite endpoint")
	}

	if code, raw = doJSON(t, guestClient, http.MethodPost, ts.URL+"/api/v1/auth/invite/"+invCreated.InviteToken+"/accept", map[string]string{
		"name": "Invited Admin", "password": "Password123!",
	}); code != http.StatusForbidden {
		t.Fatalf("POST /auth/invite/.../accept expected 403 when local registration disabled, got %d: %s", code, raw)
	}

	invitedClient := newTestHTTPClient(t)
	invCbResp := runOIDCLogin(invitedClient, "code-invited-admin")
	if invCbResp.StatusCode != http.StatusFound || invCbResp.Header.Get("Location") != "/" {
		t.Fatalf("invited SSO login expected redirect to /, got %d -> %q", invCbResp.StatusCode, invCbResp.Header.Get("Location"))
	}
	code, raw = doJSON(t, invitedClient, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	if code != http.StatusOK {
		t.Fatalf("invited user profile expected 200, got %d: %s", code, raw)
	}
	var invProf auth.UserProfile
	_ = json.Unmarshal(raw, &invProf)
	if invProf.Email != "invited-admin@example.com" || invProf.Role != "admin" {
		t.Fatalf("expected invited SSO user to receive admin role, got %+v", invProf)
	}
}
