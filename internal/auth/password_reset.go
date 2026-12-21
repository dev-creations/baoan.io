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

var ErrUserNotFound = errors.New("user not found")

// @state PasswordResetLifecycle
// @always reset_completed == true => sessions_revoked == true
// @always reset_completed == true => token_single_use == true
// CreatePasswordReset generates a single-use expiring password reset token (stored as SHA-256 hash only)
// and invalidates any previously issued unused reset tokens for the same user.
func (s *Service) CreatePasswordReset(ctx context.Context, email string, ttl time.Duration) (*store.User, string, time.Time, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, "", time.Time{}, &StatusError{Code: http.StatusBadRequest, Message: "valid email is required"}
	}
	if ttl <= 0 {
		ttl = time.Hour
	}

	var u store.User
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, role, totp_enabled, created_at
		FROM users
		WHERE email = $1
	`, email).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.TOTPEnabled, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", time.Time{}, ErrUserNotFound
	}
	if err != nil {
		return nil, "", time.Time{}, err
	}

	plain, _, hash, err := crypto.GeneratePrefixedToken("bn_rst_")
	if err != nil {
		return nil, "", time.Time{}, err
	}
	expiresAt := time.Now().UTC().Add(ttl)

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM password_reset_tokens WHERE user_id = $1 AND used_at IS NULL`, u.ID); err != nil {
		return nil, "", time.Time{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO password_reset_tokens(id, user_id, token_hash, expires_at)
		VALUES($1, $2, $3, $4)
	`, uuid.NewString(), u.ID, hash, expiresAt); err != nil {
		return nil, "", time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, "", time.Time{}, err
	}
	return &u, plain, expiresAt, nil
}

// GetPasswordResetByToken validates a plaintext password reset token and returns the target account email and expiry.
func (s *Service) GetPasswordResetByToken(ctx context.Context, rawToken string) (string, time.Time, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return "", time.Time{}, &StatusError{Code: http.StatusNotFound, Message: "password reset link is invalid or expired"}
	}
	var email string
	var expiresAt time.Time
	var usedAt *time.Time
	err := s.store.Pool.QueryRow(ctx, `
		SELECT u.email, t.expires_at, t.used_at
		FROM password_reset_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1
	`, crypto.HashToken(rawToken)).Scan(&email, &expiresAt, &usedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", time.Time{}, &StatusError{Code: http.StatusNotFound, Message: "password reset link is invalid or expired"}
	}
	if err != nil {
		return "", time.Time{}, err
	}
	if usedAt != nil {
		return "", time.Time{}, &StatusError{Code: http.StatusGone, Message: "this password reset link has already been used"}
	}
	if time.Now().UTC().After(expiresAt) {
		return "", time.Time{}, &StatusError{Code: http.StatusGone, Message: "this password reset link has expired"}
	}
	return email, expiresAt, nil
}

// CompletePasswordReset atomically consumes the reset token, updates the user's password hash,
// and revokes all active browser sessions for that account.
func (s *Service) CompletePasswordReset(ctx context.Context, rawToken, newPassword string) (*store.User, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "password reset link is invalid or expired"}
	}
	if len(newPassword) < 8 {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "password must be at least 8 characters"}
	}
	pwHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var tokenID, userID string
	var expiresAt time.Time
	var usedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT id, user_id, expires_at, used_at
		FROM password_reset_tokens
		WHERE token_hash = $1
		FOR UPDATE
	`, crypto.HashToken(rawToken)).Scan(&tokenID, &userID, &expiresAt, &usedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "password reset link is invalid or expired"}
	}
	if err != nil {
		return nil, err
	}
	if usedAt != nil {
		return nil, &StatusError{Code: http.StatusGone, Message: "this password reset link has already been used"}
	}
	if time.Now().UTC().After(expiresAt) {
		return nil, &StatusError{Code: http.StatusGone, Message: "this password reset link has expired"}
	}

	var u store.User
	err = tx.QueryRow(ctx, `
		UPDATE users
		SET password_hash = $2, updated_at = NOW()
		WHERE id = $1
		RETURNING id, email, name, role, totp_enabled, created_at
	`, userID, pwHash).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.TOTPEnabled, &u.CreatedAt)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1`, tokenID); err != nil {
		return nil, err
	}
	// Revoke all active sessions so compromised sessions cannot persist across a reset.
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &u, nil
}
