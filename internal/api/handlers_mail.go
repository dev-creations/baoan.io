package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/mailer"
)

func (s *Server) handleGetSMTPSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to view SMTP settings"); !ok {
		return
	}
	if s.mailer == nil {
		writeErr(w, http.StatusServiceUnavailable, "email service unavailable")
		return
	}
	cfg, err := s.mailer.GetSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpdateSMTPSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to configure SMTP")
	if !ok {
		return
	}
	if s.mailer == nil {
		writeErr(w, http.StatusServiceUnavailable, "email service unavailable")
		return
	}
	var req mailer.UpdateSMTPInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cfg, err := s.mailer.UpdateSettings(r.Context(), req)
	if err != nil {
		writeErr(w, mailer.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "settings.smtp.update", "smtp_settings", "default", nil, map[string]any{
		"enabled":              cfg.Enabled,
		"host":                 cfg.Host,
		"port":                 cfg.Port,
		"tls_mode":             cfg.TLSMode,
		"alert_radar_findings": cfg.AlertRadarFindings,
		"alert_sync_failures":  cfg.AlertSyncFailures,
	}, p.IPAddress)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleDeleteSMTPSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to remove SMTP settings")
	if !ok {
		return
	}
	if s.mailer == nil {
		writeErr(w, http.StatusServiceUnavailable, "email service unavailable")
		return
	}
	if err := s.mailer.DeleteSettings(r.Context()); err != nil {
		writeErr(w, mailer.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "settings.smtp.delete", "smtp_settings", "default", nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleTestSMTPSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required to test SMTP")
	if !ok {
		return
	}
	if s.mailer == nil {
		writeErr(w, http.StatusServiceUnavailable, "email service unavailable")
		return
	}
	var req struct {
		To string `json:"to"`
	}
	_ = decodeJSON(w, r, &req)
	target := strings.TrimSpace(req.To)
	if target == "" {
		target = p.Email
	}
	if err := s.mailer.SendTest(r.Context(), target); err != nil {
		writeErr(w, mailer.HTTPStatusForError(err, http.StatusBadGateway), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "settings.smtp.test", "smtp_settings", "default", nil, map[string]any{"to": target}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]any{"sent": true, "to": target})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.EnforceSSO && !policy.EnforceSSOAllowOwner {
		writeErr(w, http.StatusForbidden, "password reset is disabled while SSO is enforced")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeErr(w, http.StatusBadRequest, "valid email is required")
		return
	}
	if s.mailer == nil || !s.mailer.IsEnabled(r.Context()) {
		writeErr(w, http.StatusServiceUnavailable, "password reset emails are unavailable because SMTP is not configured")
		return
	}

	u, plainToken, exp, err := s.auth.CreatePasswordReset(r.Context(), email, time.Hour)
	if err != nil && !errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusInternalServerError), err.Error())
		return
	}

	if u != nil && plainToken != "" && (!policy.EnforceSSO || auth.IsOrgOwner(u.Role)) {
		resetURL := fmt.Sprintf("%s/reset-password/%s", s.publicBaseURL(r), url.PathEscape(plainToken))
		ip := s.auth.ClientIP(r)
		s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.password_reset.request", "user", u.ID, nil, nil, ip)

		// Dispatch asynchronously so response timing cannot be used to enumerate valid emails
		// and plaintext reset tokens are never persisted in the background jobs table.
		go func(toEmail, userName, link string, expiresAt time.Time) {
			sendCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := s.mailer.SendPasswordReset(sendCtx, toEmail, userName, link, expiresAt); err != nil {
				slog.Warn("failed to send password reset email", "email", toEmail, "err", err)
			}
		}(u.Email, u.Name, resetURL, exp)
	}

	// Always return the same generic message to prevent email enumeration.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "If an account exists for that email address, a password reset link has been sent.",
	})
}

func (s *Server) handleGetPasswordResetPublic(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	email, exp, err := s.auth.GetPasswordResetByToken(r.Context(), token)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusNotFound), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email":      email,
		"expires_at": exp,
	})
}

func (s *Server) handleCompletePasswordReset(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.EnforceSSO && !policy.EnforceSSOAllowOwner {
		writeErr(w, http.StatusForbidden, "password reset is disabled while SSO is enforced")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if policy.EnforceSSO {
		email, _, err := s.auth.GetPasswordResetByToken(r.Context(), token)
		if err != nil {
			writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
			return
		}
		var role string
		if qErr := s.store.Pool.QueryRow(r.Context(), `SELECT role FROM users WHERE email = $1 LIMIT 1`, email).Scan(&role); qErr != nil || !auth.IsOrgOwner(role) {
			writeErr(w, http.StatusForbidden, "password reset is restricted to organization owners while SSO is enforced")
			return
		}
	}
	u, err := s.auth.CompletePasswordReset(r.Context(), token, req.Password)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.auth.ClearSessionCookie(w)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.password_reset.complete", "user", u.ID, nil, nil, s.auth.ClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Password updated. All existing sessions were signed out; please sign in with your new password.",
	})
}
