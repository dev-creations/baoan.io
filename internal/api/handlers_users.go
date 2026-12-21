package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/store"
)

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions have a profile")
		return
	}
	prof, err := s.auth.GetUserProfile(r.Context(), p.UserID)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusInternalServerError), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can update their profile")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.UpdateUserProfile(r.Context(), p.UserID, req.Name)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.profile.update", "user", p.UserID, nil, map[string]any{"name": u.Name}, p.IPAddress)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can change passwords")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.NewPassword) < 8 {
		writeErr(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	var keepToken string
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		keepToken = c.Value
	} else if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authz, "Bearer bn_sess_") {
		keepToken = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	}

	if err := s.auth.ChangePassword(r.Context(), p.UserID, req.CurrentPassword, req.NewPassword, keepToken); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.password.change", "user", p.UserID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required")
		return
	}
	users, err := s.auth.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required")
		return
	}
	var req struct {
		Email            string `json:"email"`
		Name             string `json:"name"`
		Password         string `json:"password"`
		Role             string `json:"role"`
		SendWelcomeEmail bool   `json:"send_welcome_email"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = "member"
	}
	if role != "owner" && role != "admin" && role != "member" {
		writeErr(w, http.StatusBadRequest, "role must be owner, admin, or member")
		return
	}
	if !auth.IsOrgOwner(p.Role) && role != "member" {
		writeErr(w, http.StatusForbidden, "only organization owners can assign admin or owner roles")
		return
	}
	u, err := s.auth.CreateUser(r.Context(), req.Email, req.Name, req.Password, role, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	emailSent := false
	emailErr := ""
	if req.SendWelcomeEmail && s.mailer != nil && s.mailer.IsEnabled(r.Context()) {
		if _, resetTok, exp, rerr := s.auth.CreatePasswordReset(r.Context(), u.Email, 24*time.Hour); rerr != nil {
			emailErr = rerr.Error()
		} else {
			base := s.publicBaseURL(r)
			setupURL := fmt.Sprintf("%s/reset-password/%s", base, url.PathEscape(resetTok))
			if serr := s.mailer.SendWelcomeSetup(r.Context(), u.Email, u.Name, u.Role, base, setupURL, exp); serr != nil {
				emailErr = serr.Error()
			} else {
				emailSent = true
			}
		}
	}

	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.create", "user", u.ID, nil, map[string]any{
		"email":      u.Email,
		"role":       u.Role,
		"email_sent": emailSent,
	}, p.IPAddress)
	writeJSON(w, http.StatusCreated, struct {
		*store.User
		EmailSent  bool   `json:"email_sent,omitempty"`
		EmailError string `json:"email_error,omitempty"`
	}{
		User:       u,
		EmailSent:  emailSent,
		EmailError: emailErr,
	})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	uid := r.PathValue("userId")
	if err := s.auth.UpdateUserRole(r.Context(), uid, req.Role, p.Role); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.role.update", "user", uid, nil, map[string]any{"role": strings.ToLower(strings.TrimSpace(req.Role))}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]string{"role": strings.ToLower(strings.TrimSpace(req.Role))})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p.Type != "user" || !auth.IsOrgAdmin(p.Role) {
		writeErr(w, http.StatusForbidden, "organization owner or admin role required")
		return
	}
	uid := r.PathValue("userId")
	if err := s.auth.DeleteUser(r.Context(), uid, p.UserID, p.Role); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.delete", "user", uid, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListProjectMembers(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only user sessions can view project members")
		return
	}
	members, err := s.auth.ListProjectMembers(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, members)
}

func (s *Server) handleUpsertProjectMember(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only users can manage project members")
		return
	}
	var req struct {
		Email  string `json:"email"`
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	target := strings.TrimSpace(req.UserID)
	if target == "" {
		target = strings.TrimSpace(req.Email)
	}
	m, err := s.auth.UpsertProjectMember(r.Context(), proj.ID, target, req.Role, proj.ProjectRole)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "project.member.upsert", "project_member", m.UserID, &proj.ID, map[string]any{"email": m.Email, "role": m.Role}, p.IPAddress)
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleRemoveProjectMember(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "*", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.Type != "user" {
		writeErr(w, http.StatusForbidden, "only users can manage project members")
		return
	}
	uid := r.PathValue("userId")
	if err := s.auth.RemoveProjectMember(r.Context(), proj.ID, uid, proj.ProjectRole); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusInternalServerError), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "project.member.remove", "project_member", uid, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}
