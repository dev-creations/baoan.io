package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CompleteSSOLogin authenticates an existing linked user or provisions/links via verified email,
// enforcing organization SSO policies (allowed domains, JIT auto-provisioning, and role mappings).
func (s *Service) CompleteSSOLogin(ctx context.Context, ident *ExternalIdentity) (*store.User, error) {
	if ident == nil || !IsValidSSOProvider(ident.Provider) || strings.TrimSpace(ident.Subject) == "" {
		return nil, errors.New("invalid external identity")
	}

	policy := s.EffectiveSSOPolicy(ctx)
	mappedRole := ResolveMappedSSORole(policy.RoleMappings, ident.Roles, ident.Groups)

	// Enforce allowed email domains when configured.
	if len(policy.AllowedDomains) > 0 {
		if ident.Email == "" || !EmailMatchesAllowedDomains(ident.Email, policy.AllowedDomains) {
			return nil, errors.New("your email domain is not allowed to sign in to this organization")
		}
	}

	// 1. Primary lookup strictly by immutable (provider, provider_subject)
	var u store.User
	err := s.store.Pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.role, u.oidc_sub, u.created_at
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = $1 AND ui.provider_subject = $2
		LIMIT 1
	`, ident.Provider, ident.Subject).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		_, _ = s.store.Pool.Exec(ctx, `
			UPDATE user_identities
			SET provider_email = $3, provider_username = $4, updated_at = NOW()
			WHERE provider = $1 AND provider_subject = $2
		`, ident.Provider, ident.Subject, ident.Email, ident.Username)
		s.syncMappedSSORole(ctx, &u, mappedRole)
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 2. Email-based linking or new user provisioning strictly requires a verified email from the IdP
	if !ident.EmailVerified || ident.Email == "" || !strings.Contains(ident.Email, "@") {
		return nil, fmt.Errorf("your %s account must have a verified email address to sign in", DefaultSSOProviderName(ident.Provider))
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, initialAdminLockKey); err != nil {
		return nil, err
	}

	// Re-check existing user by email under lock
	err = tx.QueryRow(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users WHERE email = $1
		LIMIT 1
	`, ident.Email).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt)
	if err == nil {
		var existingSub string
		subErr := tx.QueryRow(ctx, `
			SELECT provider_subject FROM user_identities WHERE user_id = $1 AND provider = $2
		`, u.ID, ident.Provider).Scan(&existingSub)
		if subErr == nil && existingSub != ident.Subject {
			return nil, fmt.Errorf("this account is already linked to a different %s identity", DefaultSSOProviderName(ident.Provider))
		}
		if subErr != nil && !errors.Is(subErr, pgx.ErrNoRows) {
			return nil, subErr
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
			VALUES($1, $2, $3, $4, $5, $6)
			ON CONFLICT (user_id, provider) DO UPDATE
				SET provider_email = EXCLUDED.provider_email,
				    provider_username = EXCLUDED.provider_username,
				    updated_at = NOW()
		`, uuid.NewString(), u.ID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
			return nil, err
		}
		if ident.Provider == SSOProviderOIDC && (u.OIDCSub == nil || *u.OIDCSub == "") {
			_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = $2, updated_at = NOW() WHERE id = $1`, u.ID, ident.Subject)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		s.syncMappedSSORole(ctx, &u, mappedRole)
		return &u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// 3. Provision new user (first-ever user becomes organization owner; pending invites grant invited role)
	var userCount int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		return nil, err
	}
	role := "member"
	var consumedInviteID string
	if userCount == 0 {
		role = "owner"
	} else {
		var invID, invRole string
		if invErr := tx.QueryRow(ctx, `
			SELECT id, role FROM user_invites
			WHERE email = $1 AND accepted_at IS NULL AND expires_at > NOW()
			ORDER BY created_at DESC LIMIT 1
		`, ident.Email).Scan(&invID, &invRole); invErr == nil {
			role = invRole
			consumedInviteID = invID
		} else if !policy.AutoProvision {
			return nil, errors.New("automatic account creation via SSO is disabled — ask an administrator for an invitation")
		}
		if mappedRole != "" && orgRoleRank(mappedRole) > orgRoleRank(role) {
			role = mappedRole
		}
	}
	name := deriveDisplayName(ident.Name, "", ident.Email)
	var oidcSub *string
	if ident.Provider == SSOProviderOIDC {
		sub := ident.Subject
		oidcSub = &sub
	}
	u = store.User{
		ID:      uuid.NewString(),
		Email:   ident.Email,
		Name:    name,
		Role:    role,
		OIDCSub: oidcSub,
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO users(id, email, name, password_hash, role, oidc_sub)
		VALUES($1, $2, $3, '', $4, $5)
		RETURNING created_at
	`, u.ID, u.Email, u.Name, u.Role, u.OIDCSub).Scan(&u.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("provision SSO user: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
		VALUES($1, $2, $3, $4, $5, $6)
	`, uuid.NewString(), u.ID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
		return nil, err
	}
	if consumedInviteID != "" {
		_, _ = tx.Exec(ctx, `UPDATE user_invites SET accepted_at = NOW() WHERE id = $1`, consumedInviteID)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &u, nil
}

// syncMappedSSORole updates an existing user's org role when an explicit SSO claim mapping matches,
// while strictly preserving the last organization owner invariant.
func (s *Service) syncMappedSSORole(ctx context.Context, u *store.User, mappedRole string) {
	if u == nil || mappedRole == "" || mappedRole == u.Role {
		return
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)

	if u.Role == "owner" && mappedRole != "owner" {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, initialAdminLockKey); err != nil {
			return
		}
		var ownerCount int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'owner'`).Scan(&ownerCount); err != nil || ownerCount <= 1 {
			return
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1`, u.ID, mappedRole); err != nil {
		return
	}
	if err := tx.Commit(ctx); err == nil {
		u.Role = mappedRole
	}
}

// LinkSSOIdentity connects an external SSO identity to an already-authenticated Baoan user.
func (s *Service) LinkSSOIdentity(ctx context.Context, userID string, ident *ExternalIdentity) error {
	if ident == nil || !IsValidSSOProvider(ident.Provider) || strings.TrimSpace(ident.Subject) == "" {
		return &StatusError{Code: http.StatusBadRequest, Message: "invalid external identity"}
	}
	policy := s.EffectiveSSOPolicy(ctx)
	if len(policy.AllowedDomains) > 0 && (ident.Email == "" || !EmailMatchesAllowedDomains(ident.Email, policy.AllowedDomains)) {
		return &StatusError{Code: http.StatusForbidden, Message: "this external account's email domain is not allowed by organization SSO policy"}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "sso-link:"+ident.Provider+":"+ident.Subject); err != nil {
		return err
	}

	var existingOwner string
	err = tx.QueryRow(ctx, `
		SELECT user_id FROM user_identities WHERE provider = $1 AND provider_subject = $2
	`, ident.Provider, ident.Subject).Scan(&existingOwner)
	if err == nil {
		if existingOwner != userID {
			return &StatusError{Code: http.StatusConflict, Message: fmt.Sprintf("this %s account is already connected to another user", DefaultSSOProviderName(ident.Provider))}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE user_identities
			SET provider_email = $3, provider_username = $4, updated_at = NOW()
			WHERE provider = $1 AND provider_subject = $2
		`, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	var existingSub string
	err = tx.QueryRow(ctx, `
		SELECT provider_subject FROM user_identities WHERE user_id = $1 AND provider = $2
	`, userID, ident.Provider).Scan(&existingSub)
	if err == nil && existingSub != ident.Subject {
		return &StatusError{Code: http.StatusConflict, Message: fmt.Sprintf("another %s account is already connected — disconnect it first", DefaultSSOProviderName(ident.Provider))}
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email, provider_username)
		VALUES($1, $2, $3, $4, $5, $6)
	`, uuid.NewString(), userID, ident.Provider, ident.Subject, ident.Email, ident.Username); err != nil {
		return err
	}
	if ident.Provider == SSOProviderOIDC {
		_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = $2, updated_at = NOW() WHERE id = $1`, userID, ident.Subject)
	}
	return tx.Commit(ctx)
}

// ListUserIdentities lists all SSO identities connected to a user.
func (s *Service) ListUserIdentities(ctx context.Context, userID string) ([]store.UserIdentity, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, user_id, provider, provider_email, provider_username, created_at
		FROM user_identities
		WHERE user_id = $1
		ORDER BY created_at ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.UserIdentity{}
	for rows.Next() {
		var id store.UserIdentity
		if err := rows.Scan(&id.ID, &id.UserID, &id.Provider, &id.ProviderEmail, &id.ProviderUsername, &id.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// UnlinkSSOIdentity disconnects an SSO provider from a user, preventing lockout if no other sign-in method exists.
func (s *Service) UnlinkSSOIdentity(ctx context.Context, userID, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !IsValidSSOProvider(provider) {
		return &StatusError{Code: http.StatusNotFound, Message: "unsupported SSO provider"}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "user-auth:"+userID); err != nil {
		return err
	}

	var pwHash string
	err = tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return err
	}

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_identities WHERE user_id = $1 AND provider = $2)`, userID, provider).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return &StatusError{Code: http.StatusNotFound, Message: fmt.Sprintf("%s is not connected to your account", DefaultSSOProviderName(provider))}
	}

	var totalIdentities int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_identities WHERE user_id = $1`, userID).Scan(&totalIdentities); err != nil {
		return err
	}
	if pwHash == "" && totalIdentities <= 1 {
		return &StatusError{Code: http.StatusBadRequest, Message: "cannot disconnect your last sign-in method — set a password or connect another SSO provider first"}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM user_identities WHERE user_id = $1 AND provider = $2`, userID, provider); err != nil {
		return err
	}
	if provider == SSOProviderOIDC {
		_, _ = tx.Exec(ctx, `UPDATE users SET oidc_sub = NULL, updated_at = NOW() WHERE id = $1`, userID)
	}
	return tx.Commit(ctx)
}
