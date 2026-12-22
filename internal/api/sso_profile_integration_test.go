package api_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	baoancrypto "github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestSSOProvidersAndUserProfileLifecycle(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := baoancrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := baoancrypto.NewCipher(masterKey)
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
	masterKey, err := baoancrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := baoancrypto.NewCipher(masterKey)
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

func TestEntraIDSSOLoginAndTenantIsolation(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := baoancrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := baoancrypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	signIDToken := func(claims map[string]any) string {
		hdrB, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "entra-key-1"})
		payB, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
		h := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
		if err != nil {
			t.Fatalf("sign id_token: %v", err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	const tenantGUID = "11111111-2222-3333-4444-555555555555"
	var (
		entraURL string
		mu       sync.Mutex
		nonces   = map[string]string{}
	)
	entraIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + tenantGUID + "/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 entraURL + "/" + tenantGUID + "/v2.0",
				"authorization_endpoint": entraURL + "/" + tenantGUID + "/oauth2/v2.0/authorize",
				"token_endpoint":         entraURL + "/" + tenantGUID + "/oauth2/v2.0/token",
				"jwks_uri":               entraURL + "/" + tenantGUID + "/discovery/v2.0/keys",
				"userinfo_endpoint":      entraURL + "/oidc/userinfo",
			})
		case "/" + tenantGUID + "/discovery/v2.0/keys":
			eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "use": "sig", "kid": "entra-key-1", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/oidc/userinfo":
			// Simulate Entra app without Microsoft Graph User.Read permission — id_token alone must suffice!
			http.Error(w, "Graph permission denied", http.StatusForbidden)
		case "/" + tenantGUID + "/oauth2/v2.0/token":
			_ = r.ParseForm()
			if r.FormValue("code_verifier") == "" || r.FormValue("client_secret") != "entra-secret-xyz" {
				http.Error(w, "bad token exchange", http.StatusBadRequest)
				return
			}
			code := r.FormValue("code")
			mu.Lock()
			nonce := nonces[code]
			mu.Unlock()
			now := time.Now().UTC()
			claims := map[string]any{
				"iss":   entraURL + "/" + tenantGUID + "/v2.0",
				"aud":   "entra-client-id",
				"exp":   now.Add(15 * time.Minute).Unix(),
				"nonce": nonce,
			}
			switch code {
			case "code-member":
				// Classic Entra ID token: NO email, NO email_verified — only preferred_username + oid + tid!
				claims["sub"] = "pairwise-sub-alice"
				claims["oid"] = "aaaa-bbbb-cccc"
				claims["tid"] = tenantGUID
				claims["preferred_username"] = "alice@contoso.com"
				claims["name"] = "Alice Contoso"
				claims["acct"] = 0
			case "code-wrong-tenant":
				claims["sub"] = "pairwise-sub-evil"
				claims["oid"] = "eeee-ffff-0000"
				claims["tid"] = "99999999-8888-7777-6666-555555555555"
				claims["preferred_username"] = "attacker@evilcorp.com"
				claims["acct"] = 0
			case "code-unverified-guest":
				claims["sub"] = "pairwise-sub-guest"
				claims["oid"] = "gggg-hhhh-1111"
				claims["tid"] = tenantGUID
				claims["email"] = "guest@external.example"
				claims["preferred_username"] = "guest_external.example#EXT#@contoso.onmicrosoft.com"
				claims["acct"] = 1
			case "code-bad-nonce":
				claims["sub"] = "pairwise-sub-alice"
				claims["oid"] = "aaaa-bbbb-cccc"
				claims["tid"] = tenantGUID
				claims["preferred_username"] = "alice@contoso.com"
				claims["nonce"] = "tampered-nonce"
				claims["acct"] = 0
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "entra_access_token",
				"id_token":     signIDToken(claims),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer entraIdP.Close()
	entraURL = entraIdP.URL

	cfg := &config.Config{MasterKey: masterKey, AgentProxyPort: "8443"}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, nil, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ownerClient := newTestHTTPClient(t)
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@contoso.com", "name": "Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}

	// Owner configures Microsoft Entra ID via API
	if code, raw := doJSON(t, ownerClient, http.MethodPut, ts.URL+"/api/v1/sso/providers/entra", map[string]any{
		"enabled":       true,
		"display_name":  "Microsoft Entra ID",
		"issuer_url":    entraURL + "/" + tenantGUID, // intentionally omit /v2.0 to verify normalization!
		"client_id":     "entra-client-id",
		"client_secret": "entra-secret-xyz",
	}); code != http.StatusOK {
		t.Fatalf("configure entra expected 200, got %d: %s", code, raw)
	}

	runEntraFlow := func(client *http.Client, authCode string) *http.Response {
		t.Helper()
		nr := *client
		nr.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp1, err := nr.Get(ts.URL + "/api/v1/auth/sso/entra/login")
		if err != nil {
			t.Fatalf("start Entra login: %v", err)
		}
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from Entra login start, got %d", resp1.StatusCode)
		}
		loc, _ := url.Parse(resp1.Header.Get("Location"))
		state := loc.Query().Get("state")
		nonce := loc.Query().Get("nonce")
		if state == "" || nonce == "" {
			t.Fatalf("expected both state and nonce in Entra authorize redirect, got %s", loc.String())
		}
		mu.Lock()
		nonces[authCode] = nonce
		mu.Unlock()
		cbURL := loc.Query().Get("redirect_uri") + "?code=" + url.QueryEscape(authCode) + "&state=" + url.QueryEscape(state)
		resp2, err := nr.Get(cbURL)
		if err != nil {
			t.Fatalf("Entra callback failed: %v", err)
		}
		resp2.Body.Close()
		return resp2
	}

	// 1. Valid single-tenant Entra member (NO email, NO email_verified, Graph userinfo 403) -> signs in cleanly!
	aliceClient := newTestHTTPClient(t)
	cb := runEntraFlow(aliceClient, "code-member")
	if cb.StatusCode != http.StatusFound || cb.Header.Get("Location") != "/" {
		t.Fatalf("Entra member login expected redirect to /, got %d -> %q", cb.StatusCode, cb.Header.Get("Location"))
	}
	code, raw := doJSON(t, aliceClient, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	if code != http.StatusOK {
		t.Fatalf("Alice profile expected 200, got %d: %s", code, raw)
	}
	var aliceProf auth.UserProfile
	_ = json.Unmarshal(raw, &aliceProf)
	if aliceProf.Email != "alice@contoso.com" || len(aliceProf.Identities) != 1 || aliceProf.Identities[0].Provider != "entra" {
		t.Fatalf("unexpected Entra profile: %+v", aliceProf)
	}

	// 2. Cross-tenant token (wrong tid) MUST be rejected!
	evilClient := newTestHTTPClient(t)
	cbEvil := runEntraFlow(evilClient, "code-wrong-tenant")
	if !strings.HasPrefix(cbEvil.Header.Get("Location"), "/?sso_error=") {
		t.Fatalf("expected cross-tenant Entra login to be rejected, got %q", cbEvil.Header.Get("Location"))
	}

	// 3. Unverified B2B guest (acct=1, no xms_edov) MUST be rejected!
	guestClient := newTestHTTPClient(t)
	cbGuest := runEntraFlow(guestClient, "code-unverified-guest")
	if !strings.HasPrefix(cbGuest.Header.Get("Location"), "/?sso_error=") {
		t.Fatalf("expected unverified Entra B2B guest to be rejected, got %q", cbGuest.Header.Get("Location"))
	}

	// 4. Nonce mismatch MUST be rejected!
	replayClient := newTestHTTPClient(t)
	cbReplay := runEntraFlow(replayClient, "code-bad-nonce")
	if !strings.HasPrefix(cbReplay.Header.Get("Location"), "/?sso_error=") {
		t.Fatalf("expected Entra nonce mismatch to be rejected, got %q", cbReplay.Header.Get("Location"))
	}
}
