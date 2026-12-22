package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

// UpdateSSOPolicyInput is submitted by an org owner/admin to configure organization-wide SSO policies.
type UpdateSSOPolicyInput struct {
	DisableLocalRegistration bool                   `json:"disable_local_registration"`
	EnforceSSO               bool                   `json:"enforce_sso"`
	EnforceSSOAllowOwner     bool                   `json:"enforce_sso_allow_owner"`
	AutoProvision            bool                   `json:"sso_auto_provision"`
	AllowedDomains           []string               `json:"sso_allowed_domains"`
	RoleMappings             []store.SSORoleMapping `json:"sso_role_mappings"`
}

// DefaultSSOPolicy returns the baseline organization SSO policy merged with environment locks.
func (s *Service) DefaultSSOPolicy() store.SSOPolicy {
	envDisableLocal := s != nil && s.cfg != nil && s.cfg.DisableLocalRegistration
	envEnforceSSO := s != nil && s.cfg != nil && s.cfg.EnforceSSO
	return store.SSOPolicy{
		DisableLocalRegistration: envDisableLocal,
		EnforceSSO:               envEnforceSSO,
		EnforceSSOAllowOwner:     true,
		AutoProvision:            true,
		AllowedDomains:           []string{},
		RoleMappings:             []store.SSORoleMapping{},
		Locks: store.SSOPolicyLocks{
			DisableLocalRegistrationEnv: envDisableLocal,
			EnforceSSOEnv:               envEnforceSSO,
		},
	}
}

// EffectiveSSOPolicy loads the persisted organization SSO policy and applies non-overridable env locks.
func (s *Service) EffectiveSSOPolicy(ctx context.Context) store.SSOPolicy {
	pol := s.DefaultSSOPolicy()
	if s == nil || s.store == nil || s.store.Pool == nil {
		return pol
	}

	var (
		dbDisableLocal bool
		dbEnforceSSO   bool
		dbAllowOwner   bool
		dbAutoProv     bool
		domainsRaw     []byte
		mappingsRaw    []byte
	)
	err := s.store.Pool.QueryRow(ctx, `
		SELECT disable_local_registration, enforce_sso, enforce_sso_allow_owner,
		       sso_auto_provision, sso_allowed_domains, sso_role_mappings, updated_at
		FROM global_settings
		WHERE id = 'default'
	`).Scan(&dbDisableLocal, &dbEnforceSSO, &dbAllowOwner, &dbAutoProv, &domainsRaw, &mappingsRaw, &pol.UpdatedAt)
	if err != nil {
		// Row not created yet or transient read error: keep safe defaults + env locks.
		if !errors.Is(err, pgx.ErrNoRows) {
			return pol
		}
		return pol
	}

	pol.DisableLocalRegistration = dbDisableLocal || pol.Locks.DisableLocalRegistrationEnv
	pol.EnforceSSO = dbEnforceSSO || pol.Locks.EnforceSSOEnv
	pol.EnforceSSOAllowOwner = dbAllowOwner
	pol.AutoProvision = dbAutoProv

	var domains []string
	if len(domainsRaw) > 0 && json.Unmarshal(domainsRaw, &domains) == nil && domains != nil {
		pol.AllowedDomains = domains
	}
	var mappings []store.SSORoleMapping
	if len(mappingsRaw) > 0 && json.Unmarshal(mappingsRaw, &mappings) == nil && mappings != nil {
		pol.RoleMappings = mappings
	}
	return pol
}

// NormalizeAllowedDomains validates and deduplicates email domain allowlist entries (e.g. "contoso.com").
func NormalizeAllowedDomains(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := strings.ToLower(strings.TrimSpace(item))
		d = strings.TrimPrefix(d, "@")
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, " \t\r\n/@:*?\\") || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
			return nil, fmt.Errorf("invalid email domain %q (expected e.g. company.com)", item)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) > 50 {
		return nil, errors.New("at most 50 allowed email domains can be configured")
	}
	return out, nil
}

// NormalizeSSORoleMappings validates and deduplicates claim-to-role mappings.
func NormalizeSSORoleMappings(raw []store.SSORoleMapping) ([]store.SSORoleMapping, error) {
	if len(raw) == 0 {
		return []store.SSORoleMapping{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]store.SSORoleMapping, 0, len(raw))
	for _, m := range raw {
		val := strings.TrimSpace(m.ClaimValue)
		if val == "" {
			continue
		}
		if len(val) > 200 {
			return nil, fmt.Errorf("role mapping claim value %q exceeds 200 characters", val)
		}
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role != "owner" && role != "admin" && role != "member" {
			return nil, fmt.Errorf("invalid mapped role %q (allowed: owner, admin, member)", m.Role)
		}
		key := strings.ToLower(val)
		if seen[key] {
			return nil, fmt.Errorf("duplicate SSO role mapping for %q", val)
		}
		seen[key] = true
		out = append(out, store.SSORoleMapping{ClaimValue: val, Role: role})
	}
	if len(out) > 100 {
		return nil, errors.New("at most 100 SSO role mappings can be configured")
	}
	return out, nil
}

// EmailMatchesAllowedDomains checks whether email belongs to one of allowedDomains.
// An empty allowlist allows all domains.
func EmailMatchesAllowedDomains(email string, allowedDomains []string) bool {
	if len(allowedDomains) == 0 {
		return true
	}
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(email, "@")
	if at <= 0 || at >= len(email)-1 {
		return false
	}
	domain := email[at+1:]
	for _, allowed := range allowedDomains {
		if strings.EqualFold(domain, strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func orgRoleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "owner":
		return 3
	case "admin":
		return 2
	case "member":
		return 1
	default:
		return 0
	}
}

// ResolveMappedSSORole returns the highest-privilege Baoan org role matched across
// the external identity's verified OIDC/Entra roles and groups claims (or "" if none match).
func ResolveMappedSSORole(mappings []store.SSORoleMapping, roles, groups []string) string {
	if len(mappings) == 0 || (len(roles) == 0 && len(groups) == 0) {
		return ""
	}
	claims := make(map[string]bool, len(roles)+len(groups))
	for _, r := range roles {
		if s := strings.ToLower(strings.TrimSpace(r)); s != "" {
			claims[s] = true
		}
	}
	for _, g := range groups {
		if s := strings.ToLower(strings.TrimSpace(g)); s != "" {
			claims[s] = true
		}
	}
	bestRole := ""
	bestRank := 0
	for _, m := range mappings {
		if claims[strings.ToLower(strings.TrimSpace(m.ClaimValue))] {
			if r := orgRoleRank(m.Role); r > bestRank {
				bestRank = r
				bestRole = strings.ToLower(strings.TrimSpace(m.Role))
			}
		}
	}
	return bestRole
}

// UpdateSSOPolicy validates and persists organization-wide SSO security policies.
func (s *Service) UpdateSSOPolicy(ctx context.Context, actorRole string, in UpdateSSOPolicyInput) (*store.SSOPolicy, error) {
	current := s.EffectiveSSOPolicy(ctx)

	domains, err := NormalizeAllowedDomains(in.AllowedDomains)
	if err != nil {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
	}
	mappings, err := NormalizeSSORoleMappings(in.RoleMappings)
	if err != nil {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
	}

	// Prevent privilege escalation: only organization owners may map claims to owner or admin roles
	// unless those exact owner/admin mappings already existed untouched.
	if !IsOrgOwner(actorRole) {
		existingPrivileged := map[string]string{}
		for _, m := range current.RoleMappings {
			if m.Role == "owner" || m.Role == "admin" {
				existingPrivileged[strings.ToLower(m.ClaimValue)] = m.Role
			}
		}
		for _, m := range mappings {
			if (m.Role == "owner" || m.Role == "admin") && existingPrivileged[strings.ToLower(m.ClaimValue)] != m.Role {
				return nil, &StatusError{Code: http.StatusForbidden, Message: "only organization owners can configure SSO role mappings for admin or owner roles"}
			}
		}
		for claimKey, prevRole := range existingPrivileged {
			stillPresent := false
			for _, m := range mappings {
				if strings.ToLower(m.ClaimValue) == claimKey && m.Role == prevRole {
					stillPresent = true
					break
				}
			}
			if !stillPresent {
				return nil, &StatusError{Code: http.StatusForbidden, Message: "only organization owners can modify or remove admin or owner SSO role mappings"}
			}
		}
	}

	// Respect env locks: env-locked flags always stay enabled.
	disableLocal := in.DisableLocalRegistration || current.Locks.DisableLocalRegistrationEnv
	enforceSSO := in.EnforceSSO || current.Locks.EnforceSSOEnv

	// Lockout protection: require at least one enabled SSO provider before enforcing SSO via UI/API.
	if enforceSSO && !current.Locks.EnforceSSOEnv {
		providers, err := s.ListEnabledSSOProviders(ctx)
		if err != nil {
			return nil, err
		}
		if len(providers) == 0 {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "enable at least one SSO provider before enforcing SSO sign-in"}
		}
	}

	domainsJSON, _ := json.Marshal(domains)
	mappingsJSON, _ := json.Marshal(mappings)

	var updatedAt = current.UpdatedAt
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO global_settings(
			id, disable_local_registration, enforce_sso, enforce_sso_allow_owner,
			sso_auto_provision, sso_allowed_domains, sso_role_mappings, updated_at
		)
		VALUES('default', $1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (id) DO UPDATE SET
			disable_local_registration = EXCLUDED.disable_local_registration,
			enforce_sso                = EXCLUDED.enforce_sso,
			enforce_sso_allow_owner    = EXCLUDED.enforce_sso_allow_owner,
			sso_auto_provision         = EXCLUDED.sso_auto_provision,
			sso_allowed_domains        = EXCLUDED.sso_allowed_domains,
			sso_role_mappings          = EXCLUDED.sso_role_mappings,
			updated_at                 = NOW()
		RETURNING updated_at
	`, disableLocal, enforceSSO, in.EnforceSSOAllowOwner, in.AutoProvision, domainsJSON, mappingsJSON).Scan(&updatedAt)
	if err != nil {
		return nil, err
	}

	return &store.SSOPolicy{
		DisableLocalRegistration: disableLocal,
		EnforceSSO:               enforceSSO,
		EnforceSSOAllowOwner:     in.EnforceSSOAllowOwner,
		AutoProvision:            in.AutoProvision,
		AllowedDomains:           domains,
		RoleMappings:             mappings,
		Locks:                    current.Locks,
		UpdatedAt:                updatedAt,
	}, nil
}
