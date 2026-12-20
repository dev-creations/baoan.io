package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dev-creations/baoan.io/internal/config"
)

func TestRoleSatisfies(t *testing.T) {
	cases := []struct {
		actual   string
		required string
		want     bool
	}{
		{"admin", "admin", true},
		{"admin", "editor", true},
		{"admin", "viewer", true},
		{"editor", "admin", false},
		{"editor", "editor", true},
		{"editor", "viewer", true},
		{"viewer", "admin", false},
		{"viewer", "editor", false},
		{"viewer", "viewer", true},
		{"", "viewer", false},
	}
	for _, tc := range cases {
		if got := RoleSatisfies(tc.actual, tc.required); got != tc.want {
			t.Fatalf("RoleSatisfies(%q, %q) = %v, want %v", tc.actual, tc.required, got, tc.want)
		}
	}
}

func TestClientIPTrustedProxies(t *testing.T) {
	// 1. Without trusted proxies, X-Forwarded-For MUST be ignored (prevents rate-limit bypass & audit spoofing)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req.RemoteAddr = "203.0.113.50:41234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := ClientIPFromRequest(req, nil); got != "203.0.113.50" {
		t.Fatalf("expected RemoteAddr 203.0.113.50 when no trusted proxies configured, got %q", got)
	}

	// 2. With trusted proxies configured, spoofed leftmost XFF entry is ignored and rightmost untrusted IP is selected
	trusted := config.ParseTrustedProxies("127.0.0.1,10.0.0.0/8")
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req2.RemoteAddr = "10.0.1.5:55555"
	req2.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77, 10.0.0.2")
	if got := ClientIPFromRequest(req2, trusted); got != "198.51.100.77" {
		t.Fatalf("expected rightmost untrusted IP 198.51.100.77, got %q", got)
	}

	// 3. Direct request from untrusted client with spoofed XFF still returns RemoteAddr
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req3.RemoteAddr = "198.51.100.99:55555"
	req3.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := ClientIPFromRequest(req3, trusted); got != "198.51.100.99" {
		t.Fatalf("expected direct untrusted RemoteAddr 198.51.100.99, got %q", got)
	}
}

func TestPKCEChallengeDeterministic(t *testing.T) {
	c1 := PKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	// RFC 7636 Appendix B test vector
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if c1 != want {
		t.Fatalf("PKCEChallenge mismatch: got %q want %q", c1, want)
	}
}
