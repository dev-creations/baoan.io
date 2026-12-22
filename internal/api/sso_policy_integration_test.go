package api_test

import (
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

func TestEnterpriseSSOPoliciesEnforcementDomainsProvisioningAndRoleMapping(t *testing.T) {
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
		hdrB, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "ent-1"})
		payB, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
		h := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
		if err != nil {
			t.Fatalf("sign id_token: %v", err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	const tenantGUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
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
			})
		case "/" + tenantGUID + "/discovery/v2.0/keys":
			eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "use": "sig", "kid": "ent-1", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/" + tenantGUID + "/oauth2/v2.0/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			mu.Lock()
			nonce := nonces[code]
			mu.Unlock()
			now := time.Now().UTC()
			claims := map[string]any{
				"iss":   entraURL + "/" + tenantGUID + "/v2.0",
				"aud":   "entra-enterprise-client",
				"exp":   now.Add(15 * time.Minute).Unix(),
				"nonce": nonce,
				"tid":   tenantGUID,
				"acct":  0,
			}
			switch code {
			case "code-wrong-domain":
				claims["oid"] = "oid-wrong-dom"
				claims["preferred_username"] = "outsider@othercorp.org"
				claims["name"] = "Outsider"
			case "code-uninvited":
				claims["oid"] = "oid-uninvited"
				claims["preferred_username"] = "uninvited@contoso.com"
				claims["name"] = "Uninvited User"
			case "code-invited-mapped":
				claims["oid"] = "oid-invited-mapped"
				claims["preferred_username"] = "clara@contoso.com"
				claims["name"] = "Clara Admin"
				claims["roles"] = []string{"baoan.admin"}
			case "code-promoted-owner":
				claims["oid"] = "oid-invited-mapped"
				claims["preferred_username"] = "clara@contoso.com"
				claims["name"] = "Clara Admin"
				claims["groups"] = []string{"grp-baoan-owners"}
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "tok_" + code,
				"id_token":     signIDToken(claims),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer entraIdP.Close()
	entraURL = entraIdP.URL

	// Start with DisableLocalRegistration=true via ENV to test env-lock reporting & immutability.
	cfg := &config.Config{
		MasterKey:                masterKey,
		AgentProxyPort:           "8443",
		DisableLocalRegistration: false,
	}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, nil, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	owner := newTestHTTPClient(t)
	admin := newTestHTTPClient(t)
	member := newTestHTTPClient(t)

	if c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@contoso.com", "name": "Owner", "password": "OwnerPassword123!",
	}); c != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", c, b)
	}
	if c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "admin@contoso.com", "name": "Admin", "password": "AdminPassword123!", "role": "admin",
	}); c != http.StatusCreated {
		t.Fatalf("create admin expected 201, got %d: %s", c, b)
	}
	if c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "member@contoso.com", "name": "Member", "password": "MemberPassword123!", "role": "member",
	}); c != http.StatusCreated {
		t.Fatalf("create member expected 201, got %d: %s", c, b)
	}
	if c, _ := doJSON(t, admin, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "admin@contoso.com", "password": "AdminPassword123!",
	}); c != http.StatusOK {
		t.Fatalf("admin login expected 200, got %d", c)
	}
	if c, _ := doJSON(t, member, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "member@contoso.com", "password": "MemberPassword123!",
	}); c != http.StatusOK {
		t.Fatalf("member login expected 200, got %d", c)
	}

	// 1. Lockout guard: cannot enable Enforce SSO while 0 SSO providers are active (400).
	if c, b := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/sso-policy", map[string]any{
		"enforce_sso":             true,
		"enforce_sso_allow_owner": true,
		"sso_auto_provision":      true,
	}); c != http.StatusBadRequest {
		t.Fatalf("expected 400 enabling enforce_sso without active SSO provider, got %d: %s", c, b)
	}

	// 2. Member cannot view/edit SSO policy (403); org admin cannot map admin/owner roles (403).
	if c, _ := doJSON(t, member, http.MethodGet, ts.URL+"/api/v1/settings/sso-policy", nil); c != http.StatusForbidden {
		t.Fatalf("member GET sso-policy expected 403, got %d", c)
	}
	if c, _ := doJSON(t, admin, http.MethodPut, ts.URL+"/api/v1/settings/sso-policy", map[string]any{
		"sso_auto_provision": true,
		"sso_role_mappings":  []map[string]string{{"claim_value": "grp-owners", "role": "owner"}},
	}); c != http.StatusForbidden {
		t.Fatalf("org admin mapping owner role expected 403, got %d", c)
	}

	// 3. Configure Entra ID provider, then enable full Enterprise SSO policy.
	if c, b := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/sso/providers/entra", map[string]any{
		"enabled": true, "issuer_url": entraURL + "/" + tenantGUID, "client_id": "entra-enterprise-client", "client_secret": "entra-sec",
	}); c != http.StatusOK {
		t.Fatalf("configure entra expected 200, got %d: %s", c, b)
	}

	c, b := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/sso-policy", map[string]any{
		"disable_local_registration": true,
		"enforce_sso":                true,
		"enforce_sso_allow_owner":    true,
		"sso_auto_provision":         false,
		"sso_allowed_domains":        []string{"contoso.com"},
		"sso_role_mappings": []map[string]string{
			{"claim_value": "baoan.admin", "role": "admin"},
			{"claim_value": "grp-baoan-owners", "role": "owner"},
		},
	})
	if c != http.StatusOK {
		t.Fatalf("update sso-policy expected 200, got %d: %s", c, b)
	}

	// 4. Lockout guard: cannot disable or delete the only enabled SSO provider while Enforce SSO is on (409).
	if c, _ := doJSON(t, owner, http.MethodDelete, ts.URL+"/api/v1/sso/providers/entra", nil); c != http.StatusConflict {
		t.Fatalf("deleting last SSO provider under enforce_sso expected 409, got %d", c)
	}
	if c, _ := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/sso/providers/entra", map[string]any{
		"enabled": false, "issuer_url": entraURL + "/" + tenantGUID, "client_id": "entra-enterprise-client",
	}); c != http.StatusConflict {
		t.Fatalf("disabling last SSO provider under enforce_sso expected 409, got %d", c)
	}

	// 5. Enforce SSO with allow_owner=true: member & admin password login blocked (403), owner break-glass succeeds (200)!
	freshMember := newTestHTTPClient(t)
	if c, _ := doJSON(t, freshMember, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "member@contoso.com", "password": "MemberPassword123!",
	}); c != http.StatusForbidden {
		t.Fatalf("member password login under enforce_sso expected 403, got %d", c)
	}
	freshAdmin := newTestHTTPClient(t)
	if c, _ := doJSON(t, freshAdmin, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "admin@contoso.com", "password": "AdminPassword123!",
	}); c != http.StatusForbidden {
		t.Fatalf("admin password login under enforce_sso expected 403, got %d", c)
	}
	freshOwner := newTestHTTPClient(t)
	if c, b := doJSON(t, freshOwner, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "owner@contoso.com", "password": "OwnerPassword123!",
	}); c != http.StatusOK {
		t.Fatalf("owner break-glass password login expected 200, got %d: %s", c, b)
	}

	runEntra := func(client *http.Client, authCode string) *http.Response {
		t.Helper()
		nr := *client
		nr.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp1, err := nr.Get(ts.URL + "/api/v1/auth/sso/entra/login")
		if err != nil {
			t.Fatalf("start Entra login: %v", err)
		}
		resp1.Body.Close()
		loc, _ := url.Parse(resp1.Header.Get("Location"))
		mu.Lock()
		nonces[authCode] = loc.Query().Get("nonce")
		mu.Unlock()
		cbURL := loc.Query().Get("redirect_uri") + "?code=" + url.QueryEscape(authCode) + "&state=" + url.QueryEscape(loc.Query().Get("state"))
		resp2, err := nr.Get(cbURL)
		if err != nil {
			t.Fatalf("Entra callback: %v", err)
		}
		resp2.Body.Close()
		return resp2
	}

	// 6. Allowed domain check rejects @othercorp.org.
	if resp := runEntra(newTestHTTPClient(t), "code-wrong-domain"); !strings.Contains(resp.Header.Get("Location"), "sso_error=") {
		t.Fatalf("expected disallowed domain to fail SSO login, got %q", resp.Header.Get("Location"))
	}

	// 7. JIT Auto-Provisioning disabled rejects uninvited @contoso.com user.
	if resp := runEntra(newTestHTTPClient(t), "code-uninvited"); !strings.Contains(resp.Header.Get("Location"), "sso_error=") {
		t.Fatalf("expected uninvited user to be rejected when sso_auto_provision=false, got %q", resp.Header.Get("Location"))
	}

	// 8. Inviting clara@contoso.com (as member) + Entra App Role "baoan.admin" provisions her directly as ADMIN!
	if c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/invites", map[string]any{
		"email": "clara@contoso.com", "name": "Clara", "role": "member", "send_email": false,
	}); c != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", c, b)
	}
	clara := newTestHTTPClient(t)
	if resp := runEntra(clara, "code-invited-mapped"); resp.Header.Get("Location") != "/" {
		t.Fatalf("expected invited + role-mapped Entra user to sign in, got %q", resp.Header.Get("Location"))
	}
	c, b = doJSON(t, clara, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	var claraProf auth.UserProfile
	_ = json.Unmarshal(b, &claraProf)
	if claraProf.Email != "clara@contoso.com" || claraProf.Role != "admin" {
		t.Fatalf("expected Clara to receive mapped 'admin' role, got %+v", claraProf)
	}

	// 9. Subsequent Entra login with group "grp-baoan-owners" automatically promotes Clara to OWNER!
	if resp := runEntra(clara, "code-promoted-owner"); resp.Header.Get("Location") != "/" {
		t.Fatalf("expected promoted Entra login to succeed, got %q", resp.Header.Get("Location"))
	}
	c, b = doJSON(t, clara, http.MethodGet, ts.URL+"/api/v1/auth/profile", nil)
	_ = json.Unmarshal(b, &claraProf)
	if claraProf.Role != "owner" {
		t.Fatalf("expected Clara to be promoted to 'owner' via group mapping, got %+v", claraProf)
	}

	// 10. Strict Enforce SSO (allow_owner=false) blocks even owner password login & forgot-password!
	if c, b := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/sso-policy", map[string]any{
		"disable_local_registration": true,
		"enforce_sso":                true,
		"enforce_sso_allow_owner":    false,
		"sso_auto_provision":         false,
		"sso_allowed_domains":        []string{"contoso.com"},
		"sso_role_mappings":          []map[string]string{},
	}); c != http.StatusOK {
		t.Fatalf("disable owner break-glass expected 200, got %d: %s", c, b)
	}
	if c, _ := doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "owner@contoso.com", "password": "OwnerPassword123!",
	}); c != http.StatusForbidden {
		t.Fatalf("owner password login when allow_owner=false expected 403, got %d", c)
	}
	if c, _ := doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", map[string]string{
		"email": "owner@contoso.com",
	}); c != http.StatusForbidden {
		t.Fatalf("forgot-password when allow_owner=false expected 403, got %d", c)
	}

	// 11. Env-locked flags (BAOAN_DISABLE_LOCAL_REGISTRATION & BAOAN_ENFORCE_SSO) surface locks and cannot be disabled via API!
	cfg.DisableLocalRegistration = true
	cfg.EnforceSSO = true
	c, b = doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/sso-policy", map[string]any{
		"disable_local_registration": false,
		"enforce_sso":                false,
		"enforce_sso_allow_owner":    true,
		"sso_auto_provision":         true,
	})
	if c != http.StatusOK {
		t.Fatalf("update under env lock expected 200, got %d: %s", c, b)
	}
	var lockedPol store.SSOPolicy
	_ = json.Unmarshal(b, &lockedPol)
	if !lockedPol.DisableLocalRegistration || !lockedPol.EnforceSSO || !lockedPol.Locks.DisableLocalRegistrationEnv || !lockedPol.Locks.EnforceSSOEnv {
		t.Fatalf("expected env locks to keep disable_local_registration & enforce_sso true, got %+v", lockedPol)
	}
}
