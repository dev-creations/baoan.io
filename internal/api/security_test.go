package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dev-creations/baoan.io/internal/config"
)

func TestStrictCORSAndSecurityHeaders(t *testing.T) {
	srv := &Server{
		cfg: &config.Config{
			AllowedOrigins: []string{"https://app.example.com"},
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
