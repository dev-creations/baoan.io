package mcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

// @state MCPZeroSecretRead
// @always channel == "mcp" => secret_plaintext_returned == false
// @always channel == "mcp" && token_has_allowed_hosts == true => target_host_within_allowlist == true

func stripPort(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	return strings.Trim(h, "[]")
}

// hostPatternCoveredBy reports whether requestedPattern (an exact host like
// "api.github.com" or wildcard "*.sub.example.com") is strictly covered by
// allowedPattern (an exact host or "*.domain.tld").
func hostPatternCoveredBy(allowedPattern, requestedPattern string) bool {
	a := stripPort(allowedPattern)
	r := stripPort(requestedPattern)
	if a == "" || r == "" || r == "*" || r == "*.*" {
		return false
	}
	if a == r {
		return true
	}
	if strings.HasPrefix(a, "*.") {
		aSuffix := strings.TrimPrefix(a, "*.") // e.g. "example.com"
		if strings.HasPrefix(r, "*.") {
			rSuffix := strings.TrimPrefix(r, "*.") // e.g. "sub.example.com"
			return rSuffix == aSuffix || strings.HasSuffix(rSuffix, "."+aSuffix)
		}
		return strings.HasSuffix(r, "."+aSuffix)
	}
	return false
}

// ValidateHostPatternAllowed checks whether requestedPattern is permitted by
// allowedHosts. When allowedHosts is empty, any valid non-empty pattern is permitted.
func ValidateHostPatternAllowed(allowedHosts []string, requestedPattern string) error {
	r := stripPort(requestedPattern)
	if r == "" {
		return errors.New("host pattern cannot be empty")
	}
	if len(allowedHosts) == 0 {
		return nil
	}
	for _, allowed := range allowedHosts {
		if hostPatternCoveredBy(allowed, r) {
			return nil
		}
	}
	return fmt.Errorf("host %q is not permitted by this MCP token's allowed_hosts policy (%s)", requestedPattern, strings.Join(allowedHosts, ", "))
}

// ValidateURLHostAllowed extracts the hostname from rawURL and verifies it
// against allowedHosts.
func ValidateURLHostAllowed(allowedHosts []string, rawURL string) error {
	if len(allowedHosts) == 0 {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid URL %q", rawURL)
	}
	return ValidateHostPatternAllowed(allowedHosts, u.Hostname())
}

// ValidateAgentRulesAgainstAllowlist verifies that an Agent Vault bundle created
// or updated via MCP stays strictly within the token's allowed_hosts boundary.
func ValidateAgentRulesAgainstAllowlist(allowedHosts []string, defaultAction string, rules []store.AgentInjectionRule) error {
	if len(allowedHosts) == 0 {
		return nil
	}
	if strings.ToLower(strings.TrimSpace(defaultAction)) == "passthrough" {
		return errors.New("MCP tokens with allowed_hosts restrictions can only configure Agent Vault policies with default_action='deny'")
	}
	for _, rule := range rules {
		if len(rule.AllowedHosts) == 0 {
			return fmt.Errorf("rule for %q must specify explicit allowed_hosts", rule.SecretKey)
		}
		for _, h := range rule.AllowedHosts {
			if err := ValidateHostPatternAllowed(allowedHosts, h); err != nil {
				return fmt.Errorf("agent rule for %q: %w", rule.SecretKey, err)
			}
		}
	}
	return nil
}

// ValidateSyncConnectionHosts verifies that a sync connection's destination host
// is allowed by the MCP token's allowed_hosts policy (when configured).
func ValidateSyncConnectionHosts(allowedHosts []string, provider string, cfg map[string]any) error {
	if len(allowedHosts) == 0 {
		return nil
	}
	strField := func(k string) string {
		if v, ok := cfg[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "github_actions":
		base := strField("base_url")
		if base == "" {
			return ValidateHostPatternAllowed(allowedHosts, "api.github.com")
		}
		return ValidateURLHostAllowed(allowedHosts, base)
	case "gitlab_ci":
		base := strField("base_url")
		if base == "" {
			return ValidateHostPatternAllowed(allowedHosts, "gitlab.com")
		}
		return ValidateURLHostAllowed(allowedHosts, base)
	case "cloudflare_workers":
		return ValidateHostPatternAllowed(allowedHosts, "api.cloudflare.com")
	case "vercel":
		return ValidateHostPatternAllowed(allowedHosts, "api.vercel.com")
	case "coolify":
		return ValidateURLHostAllowed(allowedHosts, strField("base_url"))
	case "webhook":
		u := strField("url")
		if u == "" {
			u = strField("endpoint")
		}
		return ValidateURLHostAllowed(allowedHosts, u)
	case "kubernetes":
		return ValidateURLHostAllowed(allowedHosts, strField("api_server"))
	case "dotenv":
		return errors.New("creating local filesystem (dotenv) sync connections is blocked when MCP token allowed_hosts is restricted")
	default:
		for _, k := range []string{"base_url", "url", "endpoint", "api_server"} {
			if raw := strField(k); raw != "" {
				if err := ValidateURLHostAllowed(allowedHosts, raw); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

func (s *Server) resolveProject(ctx context.Context, p *auth.MCPPrincipal, projectIDOrSlug, requiredScope, requiredRole string) (*store.Project, error) {
	if !p.HasScope(requiredScope) {
		return nil, fmt.Errorf("MCP token missing required scope %q", requiredScope)
	}
	idOrSlug := strings.TrimSpace(projectIDOrSlug)
	if idOrSlug == "" {
		return nil, errors.New("project (ID or slug) is required")
	}
	proj, err := s.vault.GetProject(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	if !p.CanAccessProjectID(proj.ID) {
		return nil, errors.New("MCP token is not authorized for this project")
	}
	role, err := s.auth.GetProjectRole(ctx, proj.ID, p.UserID, p.UserRole)
	if err != nil {
		return nil, err
	}
	if !auth.RoleSatisfies(role, requiredRole) {
		return nil, fmt.Errorf("insufficient project permissions (requires %s role)", requiredRole)
	}
	proj.ProjectRole = role
	return proj, nil
}
