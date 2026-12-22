package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

const orgRoleLockKey int64 = 749182364512099

// StatusError carries an HTTP status code alongside a user-facing error message.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return e.Message }

// HTTPStatusForError returns the HTTP status code attached to err, or fallback if none.
func HTTPStatusForError(err error, fallback int) int {
	var se *StatusError
	if errors.As(err, &se) && se.Code > 0 {
		return se.Code
	}
	return fallback
}

// IsOrgOwner reports whether an organization role is owner.
func IsOrgOwner(role string) bool {
	return strings.EqualFold(strings.TrimSpace(role), "owner")
}

// IsOrgAdmin reports whether an organization role is owner or admin.
func IsOrgAdmin(role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	return r == "owner" || r == "admin"
}

// RoleSatisfies checks whether a project role meets the required privilege level (owner > admin > editor > viewer).
func RoleSatisfies(actual, required string) bool {
	rank := func(r string) int {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "owner":
			return 4
		case "admin":
			return 3
		case "editor":
			return 2
		case "viewer":
			return 1
		default:
			return 0
		}
	}
	return rank(actual) >= rank(required) && rank(required) > 0
}

func (s *Service) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users
		ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.User{}
	for rows.Next() {
		var u store.User
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.OIDCSub, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func (s *Service) UpdateUserRole(ctx context.Context, userID, role, actingRole string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "owner" && role != "admin" && role != "member" {
		return &StatusError{Code: http.StatusBadRequest, Message: "role must be owner, admin, or member"}
	}

	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, orgRoleLockKey); err != nil {
		return err
	}

	var currentRole string
	err = tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, userID).Scan(&currentRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return err
	}

	if !IsOrgOwner(actingRole) {
		if currentRole == "owner" || currentRole == "admin" || role == "owner" || role == "admin" {
			return &StatusError{Code: http.StatusForbidden, Message: "only organization owners can manage owner or admin roles"}
		}
	}

	if currentRole == "owner" && role != "owner" {
		var otherOwners int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'owner' AND id <> $1`, userID).Scan(&otherOwners); err != nil {
			return err
		}
		if otherOwners == 0 {
			return &StatusError{Code: http.StatusBadRequest, Message: "cannot demote the last organization owner"}
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1`, userID, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) DeleteUser(ctx context.Context, targetUserID, actingUserID, actingRole string) error {
	if targetUserID == actingUserID {
		return &StatusError{Code: http.StatusBadRequest, Message: "you cannot delete your own account"}
	}

	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, orgRoleLockKey); err != nil {
		return err
	}

	var targetRole string
	err = tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, targetUserID).Scan(&targetRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return err
	}

	if !IsOrgOwner(actingRole) && (targetRole == "owner" || targetRole == "admin") {
		return &StatusError{Code: http.StatusForbidden, Message: "only organization owners can delete owner or admin accounts"}
	}

	if targetRole == "owner" {
		var otherOwners int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'owner' AND id <> $1`, targetUserID).Scan(&otherOwners); err != nil {
			return err
		}
		if otherOwners == 0 {
			return &StatusError{Code: http.StatusBadRequest, Message: "cannot delete the last organization owner"}
		}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, targetUserID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword, keepSessionToken string) error {
	var pwHash string
	if err := s.store.DB(ctx).QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash); err != nil {
		return errors.New("user not found")
	}
	if pwHash != "" && !crypto.VerifyPassword(currentPassword, pwHash) {
		return errors.New("current password is incorrect")
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.store.DB(ctx).Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, userID, newHash); err != nil {
		return err
	}
	// Revoke all other sessions for this user after password rotation
	if keepSessionToken != "" {
		_, _ = s.store.DB(ctx).Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, crypto.HashToken(keepSessionToken))
	} else {
		_, _ = s.store.DB(ctx).Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	}
	return nil
}

// UserProfile represents the authenticated user's self-service profile view.
type UserProfile struct {
	ID                     string               `json:"id"`
	Email                  string               `json:"email"`
	Name                   string               `json:"name"`
	Role                   string               `json:"role"`
	HasPassword            bool                 `json:"has_password"`
	TOTPEnabled            bool                 `json:"totp_enabled"`
	RecoveryCodesRemaining int                  `json:"recovery_codes_remaining"`
	CreatedAt              string               `json:"created_at"`
	Identities             []store.UserIdentity `json:"identities"`
	AvailableProviders     []PublicSSOProvider  `json:"available_providers"`
}

func (s *Service) GetUserProfile(ctx context.Context, userID string) (*UserProfile, error) {
	var prof UserProfile
	var createdAt store.User
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT id, email, name, role, (password_hash <> ''), totp_enabled, created_at
		FROM users WHERE id = $1
	`, userID).Scan(&prof.ID, &prof.Email, &prof.Name, &prof.Role, &prof.HasPassword, &prof.TOTPEnabled, &createdAt.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return nil, err
	}
	prof.CreatedAt = createdAt.CreatedAt.Format("2006-01-02T15:04:05Z07:00")
	if prof.TOTPEnabled {
		_ = s.store.DB(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).Scan(&prof.RecoveryCodesRemaining)
	}

	identities, err := s.ListUserIdentities(ctx, userID)
	if err != nil {
		return nil, err
	}
	prof.Identities = identities

	providers, err := s.ListEnabledSSOProviders(ctx)
	if err != nil {
		return nil, err
	}
	prof.AvailableProviders = providers
	return &prof, nil
}

func (s *Service) ListUserSessions(ctx context.Context, userID, currentSessionID string) ([]store.UserSession, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, ip_address, user_agent, created_at, last_seen_at, expires_at
		FROM sessions
		WHERE user_id = $1 AND expires_at > NOW()
		ORDER BY last_seen_at DESC, created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.UserSession{}
	for rows.Next() {
		var sess store.UserSession
		if err := rows.Scan(&sess.ID, &sess.IPAddress, &sess.UserAgent, &sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt); err != nil {
			return nil, err
		}
		sess.Current = sess.ID == currentSessionID
		out = append(out, sess)
	}
	return out, nil
}

func (s *Service) RevokeUserSession(ctx context.Context, userID, sessionID string) error {
	tag, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM sessions WHERE id = $1 AND user_id = $2`, sessionID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return &StatusError{Code: http.StatusNotFound, Message: "session not found"}
	}
	return nil
}

func (s *Service) RevokeOtherUserSessions(ctx context.Context, userID, currentSessionID string) (int64, error) {
	tag, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id <> $2`, userID, currentSessionID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Service) UpdateUserProfile(ctx context.Context, userID, name string) (*store.User, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "name is required"}
	}
	if len(name) > 120 {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "name must be 120 characters or fewer"}
	}
	var u store.User
	err := s.store.DB(ctx).QueryRow(ctx, `
		UPDATE users SET name = $2, updated_at = NOW()
		WHERE id = $1
		RETURNING id, email, name, role, created_at
	`, userID, name).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// GetProjectRole resolves a user's effective role on a project.
// Organization owners hold break-glass "owner" access on all projects.
// Organization admins hold at least "admin" on all projects, or "owner" if explicitly assigned as project owner.
func (s *Service) GetProjectRole(ctx context.Context, projectID, userID, globalRole string) (string, error) {
	if IsOrgOwner(globalRole) {
		return "owner", nil
	}
	var role string
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2
	`, projectID, userID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		if IsOrgAdmin(globalRole) {
			return "admin", nil
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if IsOrgAdmin(globalRole) && !RoleSatisfies(role, "admin") {
		return "admin", nil
	}
	return role, nil
}

func (s *Service) ListProjectMembers(ctx context.Context, projectID string) ([]store.ProjectMember, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT pm.project_id, pm.user_id, u.email, u.name, u.role, pm.role, pm.created_at
		FROM project_members pm
		JOIN users u ON u.id = pm.user_id
		WHERE pm.project_id = $1
		ORDER BY CASE pm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'editor' THEN 2 ELSE 3 END, pm.created_at ASC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.ProjectMember{}
	for rows.Next() {
		var m store.ProjectMember
		if err := rows.Scan(&m.ProjectID, &m.UserID, &m.Email, &m.Name, &m.GlobalRole, &m.Role, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *Service) UpsertProjectMember(ctx context.Context, projectID, emailOrUserID, role, actingProjectRole string) (*store.ProjectMember, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "owner" && role != "admin" && role != "editor" && role != "viewer" {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "project role must be owner, admin, editor, or viewer"}
	}
	if role == "owner" && !strings.EqualFold(strings.TrimSpace(actingProjectRole), "owner") {
		return nil, &StatusError{Code: http.StatusForbidden, Message: "only project owners can assign the owner role"}
	}

	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, projectID); err != nil {
		return nil, err
	}

	lookup := strings.ToLower(strings.TrimSpace(emailOrUserID))
	var m store.ProjectMember
	err = tx.QueryRow(ctx, `
		SELECT id, email, name, role FROM users WHERE id::text = $1 OR email = $1 LIMIT 1
	`, lookup).Scan(&m.UserID, &m.Email, &m.Name, &m.GlobalRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "user not found — create the user in Team first"}
	}
	if err != nil {
		return nil, err
	}

	var existingRole string
	err = tx.QueryRow(ctx, `
		SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2
	`, projectID, m.UserID).Scan(&existingRole)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	if existingRole == "owner" {
		if !strings.EqualFold(strings.TrimSpace(actingProjectRole), "owner") {
			return nil, &StatusError{Code: http.StatusForbidden, Message: "only project owners can modify an existing project owner"}
		}
		if role != "owner" {
			var otherOwners int
			if err := tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM project_members WHERE project_id = $1 AND role = 'owner' AND user_id <> $2
			`, projectID, m.UserID).Scan(&otherOwners); err != nil {
				return nil, err
			}
			if otherOwners == 0 {
				return nil, &StatusError{Code: http.StatusBadRequest, Message: "cannot demote the last project owner — assign another owner first"}
			}
		}
	}

	m.ProjectID = projectID
	m.Role = role

	err = tx.QueryRow(ctx, `
		INSERT INTO project_members(project_id, user_id, role)
		VALUES($1, $2, $3)
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role
		RETURNING created_at
	`, projectID, m.UserID, m.Role).Scan(&m.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Service) RemoveProjectMember(ctx context.Context, projectID, userID, actingProjectRole string) error {
	tx, err := s.store.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, projectID); err != nil {
		return err
	}

	var existingRole string
	err = tx.QueryRow(ctx, `
		SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2
	`, projectID, userID).Scan(&existingRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return tx.Commit(ctx)
	}
	if err != nil {
		return err
	}

	if existingRole == "owner" {
		if !strings.EqualFold(strings.TrimSpace(actingProjectRole), "owner") {
			return &StatusError{Code: http.StatusForbidden, Message: "only project owners can remove a project owner"}
		}
		var otherOwners int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM project_members WHERE project_id = $1 AND role = 'owner' AND user_id <> $2
		`, projectID, userID).Scan(&otherOwners); err != nil {
			return err
		}
		if otherOwners == 0 {
			return &StatusError{Code: http.StatusBadRequest, Message: "cannot remove the last project owner — assign another owner first"}
		}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM project_members WHERE project_id = $1 AND user_id = $2`, projectID, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
