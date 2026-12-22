package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/dev-creations/baoan.io/internal/auth"
)

func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userID, err := s.auth.VerifyMFAChallenge(req.ChallengeToken)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusUnauthorized), err.Error())
		return
	}
	usedRecovery, err := s.auth.VerifyUserMFA(r.Context(), userID, req.Code)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusUnauthorized), err.Error())
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), userID)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusUnauthorized), err.Error())
		return
	}
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.EnforceSSO && (!policy.EnforceSSOAllowOwner || !auth.IsOrgOwner(u.Role)) {
		writeErr(w, http.StatusForbidden, "password sign-in is disabled by organization SSO policy — sign in with SSO")
		return
	}
	tok, exp, err := s.auth.CreateSessionWithMeta(r.Context(), u.ID, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, tok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.login", "user", u.ID, nil, map[string]any{
		"mfa":           "totp",
		"used_recovery": usedRecovery,
	}, s.auth.ClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "used_recovery": usedRecovery})
}

func (s *Server) handleBeginTOTPSetup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can configure 2FA")
	if !ok {
		return
	}
	setup, err := s.auth.BeginTOTPSetup(r.Context(), p.UserID)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, setup)
}

func (s *Server) handleEnableTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can enable 2FA")
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	codes, err := s.auth.EnableTOTP(r.Context(), p.UserID, req.Code)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.totp.enable", "user", p.UserID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "recovery_codes": codes})
}

func (s *Server) handleDisableTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can disable 2FA")
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.auth.DisableTOTP(r.Context(), p.UserID, req.Password, req.Code); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.totp.disable", "user", p.UserID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"disabled": true})
}

func (s *Server) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can manage recovery codes")
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), p.UserID, req.Code)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.totp.recovery_regenerate", "user", p.UserID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can view active sessions")
	if !ok {
		return
	}
	sessions, err := s.auth.ListUserSessions(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can revoke sessions")
	if !ok {
		return
	}
	sessID := r.PathValue("sessionId")
	if err := s.auth.RevokeUserSession(r.Context(), p.UserID, sessID); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	if sessID == p.SessionID {
		s.auth.ClearSessionCookie(w)
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.session.revoke", "session", sessID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true, "was_current": sessID == p.SessionID})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireUserSession(w, r, "only user sessions can revoke sessions")
	if !ok {
		return
	}
	n, err := s.auth.RevokeOtherUserSessions(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "auth.session.revoke_others", "user", p.UserID, nil, map[string]any{"count": n}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]int64{"revoked_count": n})
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required"); !ok {
		return
	}
	invites, err := s.auth.ListInvites(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, invites)
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required")
	if !ok {
		return
	}
	var req struct {
		Email     string `json:"email"`
		Name      string `json:"name"`
		Role      string `json:"role"`
		TTLHours  int    `json:"ttl_hours"`
		SendEmail *bool  `json:"send_email"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	inv, plainToken, err := s.auth.CreateInvite(r.Context(), req.Email, req.Name, req.Role, p.UserID, p.Role, req.TTLHours)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	inviteURL := fmt.Sprintf("%s/invite/%s", s.publicBaseURL(r), url.PathEscape(plainToken))

	wantEmail := s.mailer != nil && s.mailer.IsEnabled(r.Context())
	if req.SendEmail != nil {
		wantEmail = *req.SendEmail
	}
	emailSent := false
	emailErr := ""
	if wantEmail && s.mailer != nil {
		if err := s.mailer.SendInvite(r.Context(), inv.Email, inv.Name, inv.Role, p.ActorLabel(), inviteURL, inv.ExpiresAt); err != nil {
			emailErr = err.Error()
		} else {
			emailSent = true
		}
	}

	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.invite.create", "user_invite", inv.ID, nil, map[string]any{
		"email":      inv.Email,
		"role":       inv.Role,
		"email_sent": emailSent,
	}, p.IPAddress)
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":       inv,
		"invite_token": plainToken,
		"invite_url":   inviteURL,
		"email_sent":   emailSent,
		"email_error":  emailErr,
	})
}

func (s *Server) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireOrgAdmin(w, r, "organization owner or admin role required")
	if !ok {
		return
	}
	invID := r.PathValue("inviteId")
	if err := s.auth.RevokeInvite(r.Context(), invID, p.Role); err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "user.invite.revoke", "user_invite", invID, nil, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleGetInvitePublic(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	inv, err := s.auth.GetInviteByToken(r.Context(), token)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusNotFound), err.Error())
		return
	}
	providers, _ := s.auth.ListEnabledSSOProviders(r.Context())
	policy := s.effectiveSSOPolicy(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"email":                       inv.Email,
		"name":                        inv.Name,
		"role":                        inv.Role,
		"expires_at":                  inv.ExpiresAt,
		"sso_providers":               providers,
		"local_registration_disabled": policy.DisableLocalRegistration || policy.EnforceSSO,
	})
}

func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveSSOPolicy(r.Context())
	if policy.DisableLocalRegistration || policy.EnforceSSO {
		writeErr(w, http.StatusForbidden, "local registration without SSO is disabled — accept this invitation with an SSO provider")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, err := s.auth.AcceptInvite(r.Context(), token, req.Name, req.Password)
	if err != nil {
		writeErr(w, auth.HTTPStatusForError(err, http.StatusBadRequest), err.Error())
		return
	}
	sessTok, exp, err := s.auth.CreateSessionWithMeta(r.Context(), u.ID, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, sessTok, exp)
	s.store.WriteAudit(r.Context(), "user", u.ID, u.Email, "auth.invite.accept", "user", u.ID, nil, map[string]any{"role": u.Role}, s.auth.ClientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}
