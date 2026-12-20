package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

// RoleSatisfies checks whether a project role meets the required privilege level (admin > editor > viewer).
func RoleSatisfies(actual, required string) bool {
	rank := func(r string) int {
		switch strings.ToLower(strings.TrimSpace(r)) {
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
	rows, err := s.store.Pool.Query(ctx, `
		SELECT id, email, name, role, oidc_sub, created_at
		FROM users ORDER BY created_at ASC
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

func (s *Service) UpdateUserRole(ctx context.Context, userID, role string) error {
	if role != "admin" && role != "member" {
		return errors.New("role must be admin or member")
	}
	if role == "member" {
		var otherAdmins int
		if err := s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND id <> $1`, userID).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return errors.New("cannot demote the last organization administrator")
		}
	}
	tag, err := s.store.Pool.Exec(ctx, `UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1`, userID, role)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("user not found")
	}
	return nil
}

func (s *Service) DeleteUser(ctx context.Context, targetUserID, actingUserID string) error {
	if targetUserID == actingUserID {
		return errors.New("you cannot delete your own account")
	}
	var targetRole string
	err := s.store.Pool.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, targetUserID).Scan(&targetRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("user not found")
	}
	if err != nil {
		return err
	}
	if targetRole == "admin" {
		var otherAdmins int
		if err := s.store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND id <> $1`, targetUserID).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return errors.New("cannot delete the last organization administrator")
		}
	}
	_, err = s.store.Pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, targetUserID)
	return err
}

func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword, keepSessionToken string) error {
	var pwHash string
	if err := s.store.Pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash); err != nil {
		return errors.New("user not found")
	}
	if pwHash != "" && !crypto.VerifyPassword(currentPassword, pwHash) {
		return errors.New("current password is incorrect")
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.store.Pool.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, userID, newHash); err != nil {
		return err
	}
	// Revoke all other sessions for this user after password rotation
	if keepSessionToken != "" {
		_, _ = s.store.Pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, crypto.HashToken(keepSessionToken))
	} else {
		_, _ = s.store.Pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	}
	return nil
}

// GetProjectRole resolves a user's effective role on a project. Global admins always hold "admin".
func (s *Service) GetProjectRole(ctx context.Context, projectID, userID, globalRole string) (string, error) {
	if globalRole == "admin" {
		return "admin", nil
	}
	var role string
	err := s.store.Pool.QueryRow(ctx, `
		SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2
	`, projectID, userID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return role, nil
}

func (s *Service) ListProjectMembers(ctx context.Context, projectID string) ([]store.ProjectMember, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT pm.project_id, pm.user_id, u.email, u.name, u.role, pm.role, pm.created_at
		FROM project_members pm
		JOIN users u ON u.id = pm.user_id
		WHERE pm.project_id = $1
		ORDER BY pm.created_at ASC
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

func (s *Service) UpsertProjectMember(ctx context.Context, projectID, emailOrUserID, role string) (*store.ProjectMember, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "admin" && role != "editor" && role != "viewer" {
		return nil, errors.New("project role must be admin, editor, or viewer")
	}
	lookup := strings.ToLower(strings.TrimSpace(emailOrUserID))
	var m store.ProjectMember
	err := s.store.Pool.QueryRow(ctx, `
		SELECT id, email, name, role FROM users WHERE id::text = $1 OR email = $1 LIMIT 1
	`, lookup).Scan(&m.UserID, &m.Email, &m.Name, &m.GlobalRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("user not found — create the user in Team first")
	}
	if err != nil {
		return nil, err
	}
	m.ProjectID = projectID
	m.Role = role

	err = s.store.Pool.QueryRow(ctx, `
		INSERT INTO project_members(project_id, user_id, role)
		VALUES($1, $2, $3)
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role
		RETURNING created_at
	`, projectID, m.UserID, m.Role).Scan(&m.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Service) RemoveProjectMember(ctx context.Context, projectID, userID string) error {
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM project_members WHERE project_id = $1 AND user_id = $2`, projectID, userID)
	return err
}
