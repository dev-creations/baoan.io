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
		{"owner", "owner", true},
		{"owner", "admin", true},
		{"owner", "editor", true},
		{"owner", "viewer", true},
		{"admin", "owner", false},
		{"admin", "admin", true},
		{"admin", "editor", true},
		{"admin", "viewer", true},
		{"editor", "owner", false},
		{"editor", "admin", false},
		{"editor", "editor", true},
		{"editor", "viewer", true},
		{"viewer", "owner", false},
		{"viewer", "admin", false},
		{"viewer", "editor", false},
		{"viewer", "viewer", true},
		{"", "viewer", false},
		{"owner", "", false},
	}
	for _, tc := range cases {
		if got := RoleSatisfies(tc.actual, tc.required); got != tc.want {
			t.Fatalf("RoleSatisfies(%q, %q) = %v, want %v", tc.actual, tc.required, got, tc.want)
		}
	}
}

func TestOrgRoleHelpers(t *testing.T) {
	if !IsOrgOwner("owner") || !IsOrgOwner("OWNER") || IsOrgOwner("admin") || IsOrgOwner("member") {
		t.Fatalf("unexpected IsOrgOwner result")
	}
	if !IsOrgAdmin("owner") || !IsOrgAdmin("admin") || IsOrgAdmin("member") || IsOrgAdmin("") {
		t.Fatalf("unexpected IsOrgAdmin result")
	}
	if code := HTTPStatusForError(&StatusError{Code: http.StatusForbidden, Message: "denied"}, http.StatusBadRequest); code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", code)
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

func TestSSOStateSigningAndTamperDetection(t *testing.T) {
	svc := NewService(nil, &config.Config{MasterKey: []byte("0123456789abcdef0123456789abcdef")})
	signed, err := svc.SignSSOState(SSOStatePayload{
		Provider:    SSOProviderGitHub,
		State:       "st_abc123",
		Mode:        "link",
		LinkUserID:  "user-42",
		RedirectURI: "https://secrets.example.com/api/v1/auth/sso/github/callback",
	})
	if err != nil {
		t.Fatalf("SignSSOState failed: %v", err)
	}

	got, err := svc.VerifySSOState(signed, SSOProviderGitHub, "st_abc123")
	if err != nil {
		t.Fatalf("VerifySSOState failed: %v", err)
	}
	if got.Mode != "link" || got.LinkUserID != "user-42" {
		t.Fatalf("unexpected payload: %+v", got)
	}

	if _, err := svc.VerifySSOState(signed, SSOProviderGoogle, "st_abc123"); err == nil {
		t.Fatalf("expected provider mismatch to fail")
	}
	if _, err := svc.VerifySSOState(signed, SSOProviderGitHub, "st_wrong"); err == nil {
		t.Fatalf("expected state mismatch to fail")
	}
	if _, err := svc.VerifySSOState(signed+"x", SSOProviderGitHub, "st_abc123"); err == nil {
		t.Fatalf("expected tampered signature to fail")
	}
	expired, _ := svc.SignSSOState(SSOStatePayload{
		Provider:  SSOProviderGitHub,
		State:     "st_old",
		Mode:      "login",
		ExpiresAt: 1,
	})
	if _, err := svc.VerifySSOState(expired, SSOProviderGitHub, "st_old"); err == nil {
		t.Fatalf("expected expired SSO state to fail")
	}
}
