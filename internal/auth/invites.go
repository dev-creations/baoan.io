package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateInvite generates a one-time expiring team invitation link (stored as SHA-256 hash only).
func (s *Service) CreateInvite(ctx context.Context, email, name, role, invitedBy, actingRole string, ttlHours int) (*store.UserInvite, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, "", &StatusError{Code: http.StatusBadRequest, Message: "valid email is required"}
	}
	name = strings.TrimSpace(name)
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = "member"
	}
	if role != "owner" && role != "admin" && role != "member" {
		return nil, "", &StatusError{Code: http.StatusBadRequest, Message: "role must be owner, admin, or member"}
	}
	if !IsOrgOwner(actingRole) && role != "member" {
		return nil, "", &StatusError{Code: http.StatusForbidden, Message: "only organization owners can invite admins or owners"}
	}
	if ttlHours <= 0 {
		ttlHours = 48
	}
	if ttlHours > 168 {
		ttlHours = 168
	}

	var exists bool
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email).Scan(&exists); err != nil {
		return nil, "", err
	}
	if exists {
		return nil, "", &StatusError{Code: http.StatusConflict, Message: "a user with this email already exists"}
	}

	plain, _, hash, err := crypto.GeneratePrefixedToken("bn_inv_")
	if err != nil {
		return nil, "", err
	}

	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback(ctx)

	// Replace any older unaccepted invite for the same email
	if _, err := tx.Exec(ctx, `DELETE FROM user_invites WHERE email = $1 AND accepted_at IS NULL`, email); err != nil {
		return nil, "", err
	}

	var inviter *string
	if strings.TrimSpace(invitedBy) != "" {
		inviter = &invitedBy
	}
	inv := &store.UserInvite{
		ID:        uuid.NewString(),
		Email:     email,
		Name:      name,
		Role:      role,
		InvitedBy: inviter,
		ExpiresAt: time.Now().UTC().Add(time.Duration(ttlHours) * time.Hour),
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO user_invites(id, email, name, role, token_hash, invited_by, expires_at)
		VALUES($1, $2, $3, $4, $5, $6, $7)
		RETURNING created_at
	`, inv.ID, inv.Email, inv.Name, inv.Role, hash, inv.InvitedBy, inv.ExpiresAt).Scan(&inv.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, "", err
	}
	return inv, plain, nil
}

// ListInvites returns active (unaccepted, unexpired) organization invites.
func (s *Service) ListInvites(ctx context.Context) ([]store.UserInvite, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, email, name, role, invited_by, expires_at, accepted_at, created_at
		FROM user_invites
		WHERE accepted_at IS NULL AND expires_at > NOW()
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.UserInvite{}
	for rows.Next() {
		var inv store.UserInvite
		if err := rows.Scan(&inv.ID, &inv.Email, &inv.Name, &inv.Role, &inv.InvitedBy, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, nil
}

// RevokeInvite deletes a pending invitation (org admins may only revoke member invites).
func (s *Service) RevokeInvite(ctx context.Context, inviteID, actingRole string) error {
	var targetRole string
	err := s.store.DB(ctx).QueryRow(ctx, `SELECT role FROM user_invites WHERE id = $1`, inviteID).Scan(&targetRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return &StatusError{Code: http.StatusNotFound, Message: "invite not found"}
	}
	if err != nil {
		return err
	}
	if !IsOrgOwner(actingRole) && targetRole != "member" {
		return &StatusError{Code: http.StatusForbidden, Message: "only organization owners can revoke admin or owner invites"}
	}
	_, err = s.store.DB(ctx).Exec(ctx, `DELETE FROM user_invites WHERE id = $1`, inviteID)
	return err
}

// GetInviteByToken validates a plaintext invite token and returns its non-sensitive metadata.
func (s *Service) GetInviteByToken(ctx context.Context, rawToken string) (*store.UserInvite, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "invitation not found or expired"}
	}
	var inv store.UserInvite
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, role, invited_by, expires_at, accepted_at, created_at
		FROM user_invites
		WHERE token_hash = $1
	`, crypto.HashToken(rawToken)).Scan(
		&inv.ID, &inv.Email, &inv.Name, &inv.Role, &inv.InvitedBy, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "invitation not found or expired"}
	}
	if err != nil {
		return nil, err
	}
	if inv.AcceptedAt != nil {
		return nil, &StatusError{Code: http.StatusGone, Message: "this invitation has already been accepted"}
	}
	if time.Now().UTC().After(inv.ExpiresAt) {
		return nil, &StatusError{Code: http.StatusGone, Message: "this invitation has expired"}
	}
	return &inv, nil
}

// AcceptInvite atomically creates the invited user account and marks the invitation accepted.
func (s *Service) AcceptInvite(ctx context.Context, rawToken, name, password string) (*store.User, error) {
	if len(password) < 8 {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "password must be at least 8 characters"}
	}
	pwHash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, initialAdminLockKey); err != nil {
		return nil, err
	}

	var inv store.UserInvite
	err = tx.QueryRow(ctx, `
		SELECT id, email, name, role, expires_at, accepted_at
		FROM user_invites WHERE token_hash = $1
	`, crypto.HashToken(strings.TrimSpace(rawToken))).Scan(
		&inv.ID, &inv.Email, &inv.Name, &inv.Role, &inv.ExpiresAt, &inv.AcceptedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "invitation not found or expired"}
	}
	if err != nil {
		return nil, err
	}
	if inv.AcceptedAt != nil {
		return nil, &StatusError{Code: http.StatusGone, Message: "this invitation has already been accepted"}
	}
	if time.Now().UTC().After(inv.ExpiresAt) {
		return nil, &StatusError{Code: http.StatusGone, Message: "this invitation has expired"}
	}

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, inv.Email).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, &StatusError{Code: http.StatusConflict, Message: "an account with this email already exists — sign in instead"}
	}

	finalName := strings.TrimSpace(name)
	if finalName == "" {
		finalName = strings.TrimSpace(inv.Name)
	}
	if finalName == "" {
		finalName = strings.Split(inv.Email, "@")[0]
	}

	u := &store.User{
		ID:           uuid.NewString(),
		Email:        inv.Email,
		Name:         finalName,
		PasswordHash: pwHash,
		Role:         inv.Role,
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO users(id, email, name, password_hash, role)
		VALUES($1, $2, $3, $4, $5)
		RETURNING created_at
	`, u.ID, u.Email, u.Name, u.PasswordHash, u.Role).Scan(&u.CreatedAt)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `UPDATE user_invites SET accepted_at = NOW() WHERE id = $1`, inv.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return u, nil
}
