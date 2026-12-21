package mailer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/jackc/pgx/v5"
)

const smtpSingletonID = "default"

// StatusError carries an HTTP status code for API handler mapping.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return e.Message }

// HTTPStatusForError returns the HTTP status code from a StatusError or fallback.
func HTTPStatusForError(err error, fallback int) int {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	return fallback
}

// UpdateSMTPInput is the admin request payload for saving SMTP & alert settings.
type UpdateSMTPInput struct {
	Enabled              bool   `json:"enabled"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	ClearPassword        bool   `json:"clear_password"`
	FromEmail            string `json:"from_email"`
	FromName             string `json:"from_name"`
	TLSMode              string `json:"tls_mode"`
	SkipTLSVerify        bool   `json:"skip_tls_verify"`
	AlertRadarFindings   bool   `json:"alert_radar_findings"`
	AlertSyncFailures    bool   `json:"alert_sync_failures"`
	AlertExtraRecipients string `json:"alert_extra_recipients"`
}

// RadarAlertItem carries strictly redacted metadata for a newly detected secret finding.
type RadarAlertItem struct {
	RuleID               string `json:"rule_id"`
	RuleName             string `json:"rule_name"`
	Severity             string `json:"severity"`
	FilePath             string `json:"file_path"`
	LineNumber           int    `json:"line_number"`
	CommitSHA            string `json:"commit_sha"`
	Author               string `json:"author"`
	MatchPreviewRedacted string `json:"match_preview_redacted"`
}

type Service struct {
	store  *store.Store
	cipher *crypto.Cipher
	cfg    *config.Config
}

func NewService(st *store.Store, cipher *crypto.Cipher, cfg *config.Config) *Service {
	return &Service{
		store:  st,
		cipher: cipher,
		cfg:    cfg,
	}
}

func (s *Service) envConfigured() bool {
	return s.cfg != nil && s.cfg.SMTPEnvConfigured()
}

// GetSettings returns the sanitized SMTP & alert configuration (env overrides database).
func (s *Service) GetSettings(ctx context.Context) (*store.SMTPSettings, error) {
	if s.envConfigured() {
		tlsMode := normalizeTLSMode(s.cfg.SMTPTLSMode)
		port := s.cfg.SMTPPort
		if port <= 0 {
			port = defaultPortForTLSMode(tlsMode)
		}
		fromName := strings.TrimSpace(s.cfg.SMTPFromName)
		if fromName == "" {
			fromName = "Baoan"
		}
		return &store.SMTPSettings{
			Enabled:              true,
			Host:                 s.cfg.SMTPHost,
			Port:                 port,
			Username:             s.cfg.SMTPUsername,
			HasPassword:          s.cfg.SMTPPassword != "",
			FromEmail:            s.cfg.SMTPFromEmail,
			FromName:             fromName,
			TLSMode:              tlsMode,
			SkipTLSVerify:        s.cfg.SMTPSkipTLSVerify,
			AlertRadarFindings:   s.cfg.SMTPAlertRadarFindings,
			AlertSyncFailures:    s.cfg.SMTPAlertSyncFailures,
			AlertExtraRecipients: s.cfg.SMTPAlertExtraRecipients,
			Source:               "env",
		}, nil
	}

	var out store.SMTPSettings
	var encPW []byte
	err := s.store.Pool.QueryRow(ctx, `
		SELECT enabled, host, port, username, encrypted_password, from_email, from_name,
		       tls_mode, skip_tls_verify, alert_radar_findings, alert_sync_failures,
		       alert_extra_recipients, updated_at
		FROM smtp_settings
		WHERE id = $1
	`, smtpSingletonID).Scan(
		&out.Enabled, &out.Host, &out.Port, &out.Username, &encPW, &out.FromEmail, &out.FromName,
		&out.TLSMode, &out.SkipTLSVerify, &out.AlertRadarFindings, &out.AlertSyncFailures,
		&out.AlertExtraRecipients, &out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return &store.SMTPSettings{
			Enabled:            false,
			Port:               587,
			FromName:           "Baoan",
			TLSMode:            TLSModeStartTLS,
			AlertRadarFindings: true,
			AlertSyncFailures:  true,
			Source:             "unconfigured",
		}, nil
	}
	if err != nil {
		return nil, err
	}
	out.HasPassword = len(encPW) > 0
	out.Source = "database"
	return &out, nil
}

// IsEnabled reports whether outbound SMTP delivery is currently active and valid.
func (s *Service) IsEnabled(ctx context.Context) bool {
	if s == nil {
		return false
	}
	cfg, _, err := s.resolveEffective(ctx)
	return err == nil && cfg != nil
}

// ShouldNotifyRadar reports whether Radar secret-finding email alerts are active.
func (s *Service) ShouldNotifyRadar(ctx context.Context) bool {
	if s == nil {
		return false
	}
	cfg, meta, err := s.resolveEffective(ctx)
	return err == nil && cfg != nil && meta.AlertRadarFindings
}

// ShouldNotifySyncFailure reports whether sync-failure email alerts are active.
func (s *Service) ShouldNotifySyncFailure(ctx context.Context) bool {
	if s == nil {
		return false
	}
	cfg, meta, err := s.resolveEffective(ctx)
	return err == nil && cfg != nil && meta.AlertSyncFailures
}

func (s *Service) resolveEffective(ctx context.Context) (*smtpConfig, *store.SMTPSettings, error) {
	if s.envConfigured() {
		tlsMode := normalizeTLSMode(s.cfg.SMTPTLSMode)
		port := s.cfg.SMTPPort
		if port <= 0 {
			port = defaultPortForTLSMode(tlsMode)
		}
		fromName := strings.TrimSpace(s.cfg.SMTPFromName)
		if fromName == "" {
			fromName = "Baoan"
		}
		meta := &store.SMTPSettings{
			Enabled:              true,
			Host:                 s.cfg.SMTPHost,
			Port:                 port,
			Username:             s.cfg.SMTPUsername,
			HasPassword:          s.cfg.SMTPPassword != "",
			FromEmail:            s.cfg.SMTPFromEmail,
			FromName:             fromName,
			TLSMode:              tlsMode,
			SkipTLSVerify:        s.cfg.SMTPSkipTLSVerify,
			AlertRadarFindings:   s.cfg.SMTPAlertRadarFindings,
			AlertSyncFailures:    s.cfg.SMTPAlertSyncFailures,
			AlertExtraRecipients: s.cfg.SMTPAlertExtraRecipients,
			Source:               "env",
		}
		return &smtpConfig{
			Host:          meta.Host,
			Port:          meta.Port,
			Username:      meta.Username,
			Password:      s.cfg.SMTPPassword,
			FromEmail:     meta.FromEmail,
			FromName:      meta.FromName,
			TLSMode:       meta.TLSMode,
			SkipTLSVerify: meta.SkipTLSVerify,
		}, meta, nil
	}

	var meta store.SMTPSettings
	var encPW, nonce []byte
	err := s.store.Pool.QueryRow(ctx, `
		SELECT enabled, host, port, username, encrypted_password, password_nonce, from_email, from_name,
		       tls_mode, skip_tls_verify, alert_radar_findings, alert_sync_failures,
		       alert_extra_recipients, updated_at
		FROM smtp_settings
		WHERE id = $1
	`, smtpSingletonID).Scan(
		&meta.Enabled, &meta.Host, &meta.Port, &meta.Username, &encPW, &nonce, &meta.FromEmail, &meta.FromName,
		&meta.TLSMode, &meta.SkipTLSVerify, &meta.AlertRadarFindings, &meta.AlertSyncFailures,
		&meta.AlertExtraRecipients, &meta.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, &StatusError{Code: http.StatusServiceUnavailable, Message: "SMTP is not configured"}
	}
	if err != nil {
		return nil, nil, err
	}
	if !meta.Enabled || strings.TrimSpace(meta.Host) == "" || strings.TrimSpace(meta.FromEmail) == "" {
		return nil, &meta, &StatusError{Code: http.StatusServiceUnavailable, Message: "SMTP email delivery is disabled or incomplete"}
	}

	var pw string
	if len(encPW) > 0 && len(nonce) > 0 {
		if s.cipher == nil {
			return nil, nil, errors.New("encryption cipher not initialized")
		}
		pt, err := s.cipher.DecryptWithMaster(encPW, nonce, crypto.SMTPSettingsAAD())
		if err != nil {
			return nil, nil, fmt.Errorf("decrypt SMTP password: %w", err)
		}
		pw = string(pt)
	}
	meta.HasPassword = len(encPW) > 0
	meta.Source = "database"

	return &smtpConfig{
		Host:          meta.Host,
		Port:          meta.Port,
		Username:      meta.Username,
		Password:      pw,
		FromEmail:     meta.FromEmail,
		FromName:      meta.FromName,
		TLSMode:       normalizeTLSMode(meta.TLSMode),
		SkipTLSVerify: meta.SkipTLSVerify,
	}, &meta, nil
}

// UpdateSettings validates and stores SMTP credentials (encrypting the password with AES-256-GCM).
func (s *Service) UpdateSettings(ctx context.Context, in UpdateSMTPInput) (*store.SMTPSettings, error) {
	if s.envConfigured() {
		return nil, &StatusError{Code: http.StatusConflict, Message: "SMTP is managed via BAOAN_SMTP_* environment variables"}
	}
	host := sanitizeHeader(in.Host)
	fromEmail := strings.TrimSpace(in.FromEmail)
	fromName := sanitizeHeader(in.FromName)
	if fromName == "" {
		fromName = "Baoan"
	}
	tlsMode := normalizeTLSMode(in.TLSMode)
	port := in.Port
	if port <= 0 {
		port = defaultPortForTLSMode(tlsMode)
	}
	if port < 1 || port > 65535 {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "SMTP port must be between 1 and 65535"}
	}
	if in.Enabled {
		if host == "" {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "SMTP host is required when email delivery is enabled"}
		}
		parsedFrom, err := parseStrictEmail(fromEmail)
		if err != nil {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "a valid From email address is required"}
		}
		fromEmail = parsedFrom
	} else if fromEmail != "" {
		parsedFrom, err := parseStrictEmail(fromEmail)
		if err != nil {
			return nil, &StatusError{Code: http.StatusBadRequest, Message: "From email must be a valid email address"}
		}
		fromEmail = parsedFrom
	}

	cleanedExtras, err := normalizeEmailList(in.AlertExtraRecipients)
	if err != nil {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: err.Error()}
	}

	var curEncPW, curNonce []byte
	_ = s.store.Pool.QueryRow(ctx, `SELECT encrypted_password, password_nonce FROM smtp_settings WHERE id = $1`, smtpSingletonID).Scan(&curEncPW, &curNonce)

	if in.ClearPassword {
		curEncPW = nil
		curNonce = nil
	} else if in.Password != "" {
		if s.cipher == nil {
			return nil, errors.New("encryption cipher not initialized")
		}
		curEncPW, curNonce, err = s.cipher.EncryptWithMaster([]byte(in.Password), crypto.SMTPSettingsAAD())
		if err != nil {
			return nil, fmt.Errorf("encrypt SMTP password: %w", err)
		}
	}

	_, err = s.store.Pool.Exec(ctx, `
		INSERT INTO smtp_settings(
			id, enabled, host, port, username, encrypted_password, password_nonce,
			from_email, from_name, tls_mode, skip_tls_verify,
			alert_radar_findings, alert_sync_failures, alert_extra_recipients, updated_at
		)
		VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
		ON CONFLICT (id) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			host = EXCLUDED.host,
			port = EXCLUDED.port,
			username = EXCLUDED.username,
			encrypted_password = EXCLUDED.encrypted_password,
			password_nonce = EXCLUDED.password_nonce,
			from_email = EXCLUDED.from_email,
			from_name = EXCLUDED.from_name,
			tls_mode = EXCLUDED.tls_mode,
			skip_tls_verify = EXCLUDED.skip_tls_verify,
			alert_radar_findings = EXCLUDED.alert_radar_findings,
			alert_sync_failures = EXCLUDED.alert_sync_failures,
			alert_extra_recipients = EXCLUDED.alert_extra_recipients,
			updated_at = NOW()
	`, smtpSingletonID, in.Enabled, host, port, strings.TrimSpace(in.Username), curEncPW, curNonce,
		fromEmail, fromName, tlsMode, in.SkipTLSVerify,
		in.AlertRadarFindings, in.AlertSyncFailures, cleanedExtras)
	if err != nil {
		return nil, err
	}
	return s.GetSettings(ctx)
}

// DeleteSettings removes database-stored SMTP settings.
func (s *Service) DeleteSettings(ctx context.Context) error {
	if s.envConfigured() {
		return &StatusError{Code: http.StatusConflict, Message: "SMTP is managed via BAOAN_SMTP_* environment variables"}
	}
	_, err := s.store.Pool.Exec(ctx, `DELETE FROM smtp_settings WHERE id = $1`, smtpSingletonID)
	return err
}

// SendTest sends a verification message using the currently active SMTP configuration.
func (s *Service) SendTest(ctx context.Context, toEmail string) error {
	rcpt, err := parseStrictEmail(toEmail)
	if err != nil {
		return &StatusError{Code: http.StatusBadRequest, Message: "valid recipient email is required"}
	}
	cfg, meta, err := s.resolveEffective(ctx)
	if err != nil {
		return err
	}
	msg := emailMessage{
		Subject: "Baoan SMTP test message",
		TextBody: fmt.Sprintf(
			"This is a test email from your Baoan instance.\n\nSMTP server: %s:%d (%s)\nSender: %s\n\nIf you received this message, outbound emails (invitations, password resets, and security alerts) are working correctly.\n",
			meta.Host, meta.Port, meta.TLSMode, meta.FromEmail,
		),
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "SMTP Test",
			BadgeBg: "#14532d",
			BadgeFg: "#bbf7d0",
			Heading: "Outbound email is configured",
			Paragraphs: []string{
				"This is a test email from your Baoan secret management workspace. Team invitations, password resets, and security alerts can now be delivered.",
			},
			Rows: []emailRow{
				{Label: "SMTP Host", Value: fmt.Sprintf("%s:%d", meta.Host, meta.Port)},
				{Label: "TLS Mode", Value: meta.TLSMode},
				{Label: "Sender", Value: meta.FromEmail},
			},
			Footnote: "Sent by Baoan self-hosted secret management.",
		}),
	}
	return sendSMTP(ctx, *cfg, []string{rcpt}, msg)
}

// SendInvite emails a one-time invitation link to a newly invited team member.
func (s *Service) SendInvite(ctx context.Context, toEmail, inviteeName, role, inviterLabel, inviteURL string, expiresAt time.Time) error {
	cfg, _, err := s.resolveEffective(ctx)
	if err != nil {
		return err
	}
	greeting := "Hello,"
	if strings.TrimSpace(inviteeName) != "" {
		greeting = fmt.Sprintf("Hello %s,", strings.TrimSpace(inviteeName))
	}
	roleLabel := capitalizeRole(role)
	expStr := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	byText := "An administrator"
	if strings.TrimSpace(inviterLabel) != "" {
		byText = strings.TrimSpace(inviterLabel)
	}
	msg := emailMessage{
		Subject: "You've been invited to join Baoan",
		TextBody: fmt.Sprintf(
			"%s\n\n%s invited you to join Baoan as %s.\n\nAccept your invitation and set up your account:\n%s\n\nThis one-time link expires on %s.\n",
			greeting, byText, roleLabel, inviteURL, expStr,
		),
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "Invitation",
			BadgeBg: "#1e3a8a",
			BadgeFg: "#bfdbfe",
			Heading: "You've been invited to Baoan",
			Paragraphs: []string{
				greeting,
				fmt.Sprintf("%s invited you to join your organization's Baoan workspace with the %s role. Use the link below to choose your password or sign in with SSO.", byText, roleLabel),
			},
			Rows: []emailRow{
				{Label: "Email", Value: toEmail},
				{Label: "Role", Value: roleLabel},
				{Label: "Expires", Value: expStr},
			},
			ActionLabel: "Accept invitation",
			ActionURL:   inviteURL,
			Footnote:    "If you were not expecting this invitation, you can safely ignore this email.",
		}),
	}
	return sendSMTP(ctx, *cfg, []string{toEmail}, msg)
}

// SendWelcomeSetup emails a welcome message with a one-time password setup link for manually created accounts.
// Plaintext passwords are never sent over email.
func (s *Service) SendWelcomeSetup(ctx context.Context, toEmail, userName, role, loginURL, setupURL string, expiresAt time.Time) error {
	cfg, _, err := s.resolveEffective(ctx)
	if err != nil {
		return err
	}
	greeting := "Hello,"
	if strings.TrimSpace(userName) != "" {
		greeting = fmt.Sprintf("Hello %s,", strings.TrimSpace(userName))
	}
	roleLabel := capitalizeRole(role)
	expStr := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	msg := emailMessage{
		Subject: "Your Baoan account is ready",
		TextBody: fmt.Sprintf(
			"%s\n\nAn administrator has created a Baoan account for you with the %s role.\n\nSet your personal password using this one-time link (expires %s):\n%s\n\nWorkspace sign-in URL: %s\n",
			greeting, roleLabel, expStr, setupURL, loginURL,
		),
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "Account Created",
			BadgeBg: "#1e3a8a",
			BadgeFg: "#bfdbfe",
			Heading: "Your Baoan account is ready",
			Paragraphs: []string{
				greeting,
				fmt.Sprintf("An administrator created a Baoan workspace account for you with the %s role. For your security, passwords are never emailed — use the one-time link below to choose your own password.", roleLabel),
			},
			Rows: []emailRow{
				{Label: "Email", Value: toEmail},
				{Label: "Role", Value: roleLabel},
				{Label: "Workspace", Value: loginURL},
				{Label: "Link expires", Value: expStr},
			},
			ActionLabel: "Set your password",
			ActionURL:   setupURL,
			Footnote:    "You can also sign in via any configured SSO provider at the workspace URL above.",
		}),
	}
	return sendSMTP(ctx, *cfg, []string{toEmail}, msg)
}

// SendPasswordReset emails a one-time expiring password reset link.
func (s *Service) SendPasswordReset(ctx context.Context, toEmail, userName, resetURL string, expiresAt time.Time) error {
	cfg, _, err := s.resolveEffective(ctx)
	if err != nil {
		return err
	}
	greeting := "Hello,"
	if strings.TrimSpace(userName) != "" {
		greeting = fmt.Sprintf("Hello %s,", strings.TrimSpace(userName))
	}
	expStr := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	msg := emailMessage{
		Subject: "Reset your Baoan password",
		TextBody: fmt.Sprintf(
			"%s\n\nWe received a request to reset the password for your Baoan account (%s).\n\nReset your password:\n%s\n\nThis link expires on %s and can only be used once. Resetting your password will sign out all active sessions.\n\nIf you did not request this, you can safely ignore this email.\n",
			greeting, toEmail, resetURL, expStr,
		),
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "Password Reset",
			BadgeBg: "#713f12",
			BadgeFg: "#fef08a",
			Heading: "Reset your Baoan password",
			Paragraphs: []string{
				greeting,
				fmt.Sprintf("We received a request to reset the password for your Baoan account (%s). Completing this reset will revoke all active sessions.", toEmail),
			},
			Rows: []emailRow{
				{Label: "Account", Value: toEmail},
				{Label: "Expires", Value: expStr},
			},
			ActionLabel: "Reset password",
			ActionURL:   resetURL,
			Footnote:    "If you did not request a password reset, no changes were made and you can safely ignore this email.",
		}),
	}
	return sendSMTP(ctx, *cfg, []string{toEmail}, msg)
}

// NotifyRadarFindings sends a batched security alert email to org/project owners & admins
// whenever Secret Scanning persists one or more brand-new exposed credential findings.
// Only redacted previews are included — raw secret values are never transmitted.
func (s *Service) NotifyRadarFindings(ctx context.Context, projectID string, sourceID *string, findings []RadarAlertItem) error {
	if len(findings) == 0 {
		return nil
	}
	cfg, meta, err := s.resolveEffective(ctx)
	if err != nil || !meta.AlertRadarFindings {
		return nil
	}

	projName, projSlug := s.lookupProjectInfo(ctx, projectID)
	sourceName := ""
	if sourceID != nil && *sourceID != "" {
		_ = s.store.Pool.QueryRow(ctx, `SELECT name FROM radar_sources WHERE id = $1`, *sourceID).Scan(&sourceName)
	}

	recipients, err := s.projectAlertRecipients(ctx, projectID, meta.AlertExtraRecipients)
	if err != nil || len(recipients) == 0 {
		return err
	}

	actionURL := ""
	if s.cfg != nil && s.cfg.PublicURL != "" && projSlug != "" {
		actionURL = fmt.Sprintf("%s/projects/%s/secret-scanning", strings.TrimRight(s.cfg.PublicURL, "/"), url.PathEscape(projSlug))
	}

	noun := "exposed credential"
	if len(findings) != 1 {
		noun = "exposed credentials"
	}
	subject := fmt.Sprintf("[Baoan Security Alert] %d new %s detected in %s", len(findings), noun, projName)
	if sourceName != "" {
		subject += fmt.Sprintf(" (%s)", sourceName)
	}

	var textLines []string
	textLines = append(textLines, fmt.Sprintf("Baoan Secret Scanning detected %d new %s in project %q.", len(findings), noun, projName))
	if sourceName != "" {
		textLines = append(textLines, fmt.Sprintf("Repository / source: %s", sourceName))
	}
	textLines = append(textLines, "")

	rows := []emailRow{
		{Label: "Project", Value: projName},
	}
	if sourceName != "" {
		rows = append(rows, emailRow{Label: "Source", Value: sourceName})
	}
	rows = append(rows, emailRow{Label: "New findings", Value: fmt.Sprintf("%d", len(findings))})

	maxListed := 15
	for i, f := range findings {
		if i >= maxListed {
			more := len(findings) - maxListed
			textLines = append(textLines, fmt.Sprintf("... and %d more finding(s) in Baoan.", more))
			rows = append(rows, emailRow{Label: "Additional", Value: fmt.Sprintf("+%d more findings", more)})
			break
		}
		loc := f.FilePath
		if f.LineNumber > 0 {
			loc = fmt.Sprintf("%s:%d", f.FilePath, f.LineNumber)
		}
		commitNote := ""
		if f.CommitSHA != "" {
			sha := f.CommitSHA
			if len(sha) > 10 {
				sha = sha[:10]
			}
			commitNote = " @ " + sha
		}
		ruleLabel := f.RuleName
		if ruleLabel == "" {
			ruleLabel = f.RuleID
		}
		textLines = append(textLines, fmt.Sprintf("- [%s] %s in %s%s (%s)", strings.ToUpper(f.Severity), ruleLabel, loc, commitNote, f.MatchPreviewRedacted))
		rows = append(rows, emailRow{
			Label: fmt.Sprintf("[%s] %s", strings.ToUpper(f.Severity), ruleLabel),
			Value: fmt.Sprintf("%s%s · %s", loc, commitNote, f.MatchPreviewRedacted),
		})
	}
	if actionURL != "" {
		textLines = append(textLines, "", "Review and rotate affected credentials:", actionURL)
	} else {
		textLines = append(textLines, "", "Open Secret Scanning in Baoan to review and rotate affected credentials.")
	}

	msg := emailMessage{
		Subject:  subject,
		TextBody: strings.Join(textLines, "\n") + "\n",
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "Secret Scanning Alert",
			BadgeBg: "#7f1d1d",
			BadgeFg: "#fecaca",
			Heading: fmt.Sprintf("%d new %s detected", len(findings), noun),
			Paragraphs: []string{
				fmt.Sprintf("Baoan Secret Scanning detected %d new %s in project %s. Rotate any exposed credentials immediately and mark the findings resolved.", len(findings), noun, projName),
			},
			Rows:        rows,
			ActionLabel: "Review findings in Baoan",
			ActionURL:   actionURL,
			Footnote:    "Only redacted previews are shown in alerts. Full credential values are never emailed.",
		}),
	}
	return sendSMTP(ctx, *cfg, recipients, msg)
}

// NotifySyncFailure alerts org/project owners & admins when a secret sync transitions into failed state.
func (s *Service) NotifySyncFailure(ctx context.Context, projectID, syncName, provider, envSlug, errMsg string) error {
	cfg, meta, err := s.resolveEffective(ctx)
	if err != nil || !meta.AlertSyncFailures {
		return nil
	}

	projName, projSlug := s.lookupProjectInfo(ctx, projectID)
	recipients, err := s.projectAlertRecipients(ctx, projectID, meta.AlertExtraRecipients)
	if err != nil || len(recipients) == 0 {
		return err
	}

	actionURL := ""
	if s.cfg != nil && s.cfg.PublicURL != "" && projSlug != "" {
		actionURL = fmt.Sprintf("%s/projects/%s/syncs", strings.TrimRight(s.cfg.PublicURL, "/"), url.PathEscape(projSlug))
	}

	if len(errMsg) > 400 {
		errMsg = errMsg[:400] + "…"
	}
	subject := fmt.Sprintf("[Baoan Sync Alert] Sync %q failed in %s", syncName, projName)
	textBody := fmt.Sprintf(
		"A secret sync failed in project %q.\n\nSync: %s\nProvider: %s\nEnvironment: %s\nError: %s\n",
		projName, syncName, provider, envSlug, errMsg,
	)
	if actionURL != "" {
		textBody += "\nInspect sync logs in Baoan:\n" + actionURL + "\n"
	}

	rows := []emailRow{
		{Label: "Project", Value: projName},
		{Label: "Sync", Value: syncName},
	}
	if provider != "" {
		rows = append(rows, emailRow{Label: "Provider", Value: provider})
	}
	if envSlug != "" {
		rows = append(rows, emailRow{Label: "Environment", Value: envSlug})
	}
	rows = append(rows, emailRow{Label: "Error", Value: errMsg})

	msg := emailMessage{
		Subject:  subject,
		TextBody: textBody,
		HTMLBody: renderHTMLEmail(emailTemplateData{
			Badge:   "Sync Failure",
			BadgeBg: "#713f12",
			BadgeFg: "#fef08a",
			Heading: fmt.Sprintf("Secret sync %q failed", syncName),
			Paragraphs: []string{
				fmt.Sprintf("Baoan could not synchronize secrets for %s in project %s. Check the connection credentials and target configuration.", syncName, projName),
			},
			Rows:        rows,
			ActionLabel: "View syncs in Baoan",
			ActionURL:   actionURL,
			Footnote:    "Further alerts for this sync are suppressed until a sync run succeeds again.",
		}),
	}
	return sendSMTP(ctx, *cfg, recipients, msg)
}

func (s *Service) lookupProjectInfo(ctx context.Context, projectID string) (name, slug string) {
	if err := s.store.Pool.QueryRow(ctx, `SELECT name, slug FROM projects WHERE id = $1`, projectID).Scan(&name, &slug); err != nil {
		return projectID, ""
	}
	return name, slug
}

// projectAlertRecipients returns deduplicated emails of all organization owners & admins,
// explicit project owners & admins for projectID, and optional extra alert recipients.
func (s *Service) projectAlertRecipients(ctx context.Context, projectID, extraCSV string) ([]string, error) {
	rows, err := s.store.Pool.Query(ctx, `
		SELECT DISTINCT LOWER(u.email)
		FROM users u
		LEFT JOIN project_members pm ON pm.user_id = u.id AND pm.project_id = $1
		WHERE u.role IN ('owner', 'admin')
		   OR pm.role IN ('owner', 'admin')
		ORDER BY 1
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := map[string]struct{}{}
	out := []string{}
	add := func(raw string) {
		addr, err := parseStrictEmail(raw)
		if err != nil {
			return
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}

	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err == nil {
			add(email)
		}
	}
	for _, part := range strings.Split(extraCSV, ",") {
		if p := strings.TrimSpace(part); p != "" {
			add(p)
		}
	}
	return out, nil
}

func normalizeTLSMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TLSModeTLS, "smtps", "ssl":
		return TLSModeTLS
	case TLSModeNone, "plain", "insecure":
		return TLSModeNone
	default:
		return TLSModeStartTLS
	}
}

func defaultPortForTLSMode(mode string) int {
	switch mode {
	case TLSModeTLS:
		return 465
	case TLSModeNone:
		return 25
	default:
		return 587
	}
}

func normalizeEmailList(csv string) (string, error) {
	if strings.TrimSpace(csv) == "" {
		return "", nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := parseStrictEmail(part)
		if err != nil {
			return "", fmt.Errorf("invalid extra alert recipient %q", part)
		}
		if _, dup := seen[addr]; !dup {
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	return strings.Join(out, ", "), nil
}

func capitalizeRole(r string) string {
	r = strings.TrimSpace(r)
	if r == "" {
		return "Member"
	}
	return strings.ToUpper(r[:1]) + strings.ToLower(r[1:])
}
