package auth

import (
	"testing"

	"github.com/dev-creations/baoan.io/internal/store"
)

func TestNormalizeAllowedDomainsAndMatching(t *testing.T) {
	doms, err := NormalizeAllowedDomains([]string{"@Contoso.COM", "  subsidiary.de ", "contoso.com", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(doms) != 2 || doms[0] != "contoso.com" || doms[1] != "subsidiary.de" {
		t.Fatalf("unexpected normalized domains: %v", doms)
	}
	if _, err := NormalizeAllowedDomains([]string{"notadomain"}); err == nil {
		t.Fatal("expected invalid domain without TLD to fail")
	}
	if _, err := NormalizeAllowedDomains([]string{"*.contoso.com"}); err == nil {
		t.Fatal("expected wildcard domain to fail")
	}

	if !EmailMatchesAllowedDomains("Alice@CONTOSO.COM", doms) {
		t.Fatal("expected case-insensitive exact domain match")
	}
	if EmailMatchesAllowedDomains("alice@evil-contoso.com", doms) {
		t.Fatal("expected suffix-spoofed domain to fail")
	}
	if !EmailMatchesAllowedDomains("anyone@gmail.com", nil) {
		t.Fatal("expected empty domain allowlist to allow any domain")
	}
}

func TestNormalizeAndResolveSSORoleMappings(t *testing.T) {
	maps, err := NormalizeSSORoleMappings([]store.SSORoleMapping{
		{ClaimValue: "baoan.admin", Role: "ADMIN"},
		{ClaimValue: "grp-owners", Role: "owner"},
		{ClaimValue: "  ", Role: "member"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(maps) != 2 || maps[0].Role != "admin" || maps[1].Role != "owner" {
		t.Fatalf("unexpected normalized mappings: %+v", maps)
	}
	if _, err := NormalizeSSORoleMappings([]store.SSORoleMapping{
		{ClaimValue: "dup", Role: "member"},
		{ClaimValue: "DUP", Role: "admin"},
	}); err == nil {
		t.Fatal("expected duplicate claim_value to fail")
	}
	if _, err := NormalizeSSORoleMappings([]store.SSORoleMapping{
		{ClaimValue: "x", Role: "superadmin"},
	}); err == nil {
		t.Fatal("expected invalid role to fail")
	}

	// Highest-privilege role wins across both roles and groups claims.
	if got := ResolveMappedSSORole(maps, []string{"BAOAN.ADMIN"}, []string{"grp-owners"}); got != "owner" {
		t.Fatalf("expected highest matched role 'owner', got %q", got)
	}
	if got := ResolveMappedSSORole(maps, []string{"baoan.admin"}, nil); got != "admin" {
		t.Fatalf("expected 'admin', got %q", got)
	}
	if got := ResolveMappedSSORole(maps, []string{"unrelated"}, []string{"other"}); got != "" {
		t.Fatalf("expected empty role when no mapping matches, got %q", got)
	}
}
