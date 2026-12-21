package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
)

func TestStrictCORSAndSecurityHeaders(t *testing.T) {
	srv := &Server{
		cfg: &config.Config{
			AllowedOrigins: []string{"https://app.example.com"},
			CookieSecure:   true,
		},
	}
	handler := srv.securityHeadersMiddleware(srv.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// 1. Disallowed origin must NEVER receive Access-Control-Allow-Origin or credentials
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Origin", "https://evil.attacker")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected CORS header for disallowed origin: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("expected security headers on response")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api/ response, got %q", rec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("expected HSTS header when CookieSecure=true, got %q", rec.Header().Get("Strict-Transport-Security"))
	}

	// 2. Disallowed preflight OPTIONS must be rejected with 403
	optReq := httptest.NewRequest(http.MethodOptions, "/api/v1/projects", nil)
	optReq.Header.Set("Origin", "https://evil.attacker")
	optRec := httptest.NewRecorder()
	handler.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed CORS preflight, got %d", optRec.Code)
	}

	// 3. Explicitly allowed origin gets CORS headers
	okReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	okReq.Header.Set("Origin", "https://app.example.com")
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("expected allowed origin header, got %q", okRec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestRateLimiterRejectsXFFSpoofing(t *testing.T) {
	rl := newIPRateLimiter(2, time.Minute) // no trusted proxies
	handler := rl.Middleware(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		// Attacker rotates X-Forwarded-For on every attempt
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('0'+i)))
		rec := httptest.NewRecorder()
		handler(rec, req)
		if i <= 2 && rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200, got %d", i, rec.Code)
		}
		if i == 3 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 despite spoofed X-Forwarded-For, got %d", rec.Code)
		}
	}
}

func TestAccessControlAndBodyLimits(t *testing.T) {
	srv := &Server{cfg: &config.Config{}}

	// 1. Non-admin member MUST NOT list organization accounts
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{
		Type:   "user",
		UserID: "user-1",
		Role:   "member",
	}))
	rec := httptest.NewRecorder()
	srv.handleListUsers(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for member listing users, got %d", rec.Code)
	}

	// 2. Service token MUST NOT list organization accounts
	reqTok := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	reqTok = reqTok.WithContext(auth.WithPrincipal(reqTok.Context(), &auth.Principal{
		Type:           "service_token",
		TokenID:        "tok-1",
		TokenProjectID: "proj-1",
		TokenScopes:    []string{"*"},
	}))
	recTok := httptest.NewRecorder()
	srv.handleListUsers(recTok, reqTok)
	if recTok.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for service token listing users, got %d", recTok.Code)
	}

	// 3. Oversized JSON payload must be rejected by decodeJSONLimit
	oversized := bytes.Repeat([]byte("a"), 2048)
	bodyReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(oversized))
	bodyRec := httptest.NewRecorder()
	var dst map[string]any
	if err := decodeJSONLimit(bodyRec, bodyReq, &dst, 128); err == nil {
		t.Fatal("expected oversized JSON payload to be rejected")
	}

	// 4. OIDC callback rejects empty/invalid state and clears state cookies
	oidcReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=&code=abc", nil)
	oidcReq.AddCookie(&http.Cookie{Name: oidcStateCookieName, Value: ""})
	oidcRec := httptest.NewRecorder()
	srv.handleOIDCCallback(oidcRec, oidcReq)
	if oidcRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty OIDC state, got %d", oidcRec.Code)
	}
	cleared := false
	for _, c := range oidcRec.Result().Cookies() {
		if c.Name == oidcStateCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("expected OIDC state cookie to be cleared on callback")
	}
}

func TestDisableLocalRegistrationBlocksSetupAndInvite(t *testing.T) {
	srv := &Server{cfg: &config.Config{DisableLocalRegistration: true}}

	setupReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", strings.NewReader(`{"email":"owner@example.com","name":"Owner","password":"Password123!"}`))
	setupRec := httptest.NewRecorder()
	srv.handleSetup(setupRec, setupReq)
	if setupRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on setup when DisableLocalRegistration=true, got %d: %s", setupRec.Code, setupRec.Body.String())
	}

	inviteReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invite/bn_inv_test", strings.NewReader(`{"name":"Invitee","password":"Password123!"}`))
	inviteRec := httptest.NewRecorder()
	srv.handleAcceptInvite(inviteRec, inviteReq)
	if inviteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on invite password accept when DisableLocalRegistration=true, got %d: %s", inviteRec.Code, inviteRec.Body.String())
	}
}
