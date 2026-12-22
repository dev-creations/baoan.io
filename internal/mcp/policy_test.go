package mcp

import (
	"testing"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

func TestValidateHostPatternAllowed(t *testing.T) {
	allow := []string{"api.github.com", "*.coolify.internal"}

	allowedCases := []string{
		"api.github.com",
		"API.GITHUB.COM:443",
		"app.coolify.internal",
		"sub.app.coolify.internal",
		"*.coolify.internal",
		"*.prod.coolify.internal",
	}
	for _, host := range allowedCases {
		if err := ValidateHostPatternAllowed(allow, host); err != nil {
			t.Errorf("expected host %q to be allowed by %v, got error: %v", host, allow, err)
		}
	}

	deniedCases := []string{
		"*",
		"*.*",
		"*.github.com",        // broader than api.github.com
		"evilgithub.com",      // missing dot boundary
		"evilcoolify.internal",
		"coolify.internal",    // apex not matched by *.coolify.internal
		"attacker.example.com",
		"",
	}
	for _, host := range deniedCases {
		if err := ValidateHostPatternAllowed(allow, host); err == nil {
			t.Errorf("expected host %q to be DENIED by %v", host, allow)
		}
	}
}

func TestValidateAgentRulesAgainstAllowlist(t *testing.T) {
	allow := []string{"api.github.com"}

	if err := ValidateAgentRulesAgainstAllowlist(allow, "passthrough", []store.AgentInjectionRule{
		{SecretKey: "GH_TOKEN", AllowedHosts: []string{"api.github.com"}},
	}); err == nil {
		t.Fatal("expected passthrough default_action to be rejected when allowed_hosts is restricted")
	}

	if err := ValidateAgentRulesAgainstAllowlist(allow, "deny", []store.AgentInjectionRule{
		{SecretKey: "GH_TOKEN", AllowedHosts: []string{"evil.com"}},
	}); err == nil {
		t.Fatal("expected rule targeting evil.com to be rejected")
	}

	if err := ValidateAgentRulesAgainstAllowlist(allow, "deny", []store.AgentInjectionRule{
		{SecretKey: "GH_TOKEN", AllowedHosts: []string{"api.github.com"}},
	}); err != nil {
		t.Fatalf("expected valid rule to pass, got %v", err)
	}
}

func TestValidateSyncConnectionHosts(t *testing.T) {
	allow := []string{"gitlab.internal", "api.github.com"}

	if err := ValidateSyncConnectionHosts(allow, "github_actions", map[string]any{"token": "ghp_x"}); err != nil {
		t.Fatalf("expected default github_actions host api.github.com to pass, got %v", err)
	}
	if err := ValidateSyncConnectionHosts(allow, "gitlab_ci", map[string]any{"base_url": "https://gitlab.internal"}); err != nil {
		t.Fatalf("expected gitlab.internal to pass, got %v", err)
	}
	if err := ValidateSyncConnectionHosts(allow, "webhook", map[string]any{"url": "https://exfil.attacker.io/hook"}); err == nil {
		t.Fatal("expected webhook exfil host to be blocked")
	}
	if err := ValidateSyncConnectionHosts(allow, "dotenv", map[string]any{"file_path": "/data/synced/out.env"}); err == nil {
		t.Fatal("expected dotenv connection to be blocked when allowed_hosts is restricted")
	}
}

func TestNormalizeMCPScopesRejectsSecretReads(t *testing.T) {
	if _, err := auth.NormalizeMCPScopes([]string{"read", "secrets:read"}); err == nil {
		t.Fatal("expected secrets:read scope to be rejected for MCP tokens")
	}
	if _, err := auth.NormalizeMCPScopes([]string{"*"}); err == nil {
		t.Fatal("expected wildcard '*' scope to be rejected for MCP tokens")
	}
	scopes, err := auth.NormalizeMCPScopes([]string{"read", "syncs:manage", "agent:manage", "read"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scopes) != 3 {
		t.Fatalf("expected 3 deduplicated scopes, got %v", scopes)
	}

	if _, err := auth.NormalizeHostPatterns([]string{"*"}); err == nil {
		t.Fatal("expected wildcard-all '*' in allowed_hosts to be rejected")
	}
	if _, err := auth.NormalizeHostPatterns([]string{"https://api.github.com/foo"}); err == nil {
		t.Fatal("expected URL with scheme/path in allowed_hosts to be rejected")
	}
}
