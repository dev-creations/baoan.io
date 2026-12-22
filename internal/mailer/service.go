package mailer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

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
// @state SecurityAlertRedaction
// @always channel == "email" => raw_secret_included == false
// @always channel == "email" => password_emailed == false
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
	return &Service{store: st, cipher: cipher, cfg: cfg}
}

func (s *Service) envConfigured() bool {
	return s.cfg != nil && s.cfg.SMTPEnvConfigured()
}

func (s *Service) envSettings() *store.SMTPSettings {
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
	}
}

// GetSettings returns the sanitized SMTP & alert configuration (env overrides database).
func (s *Service) GetSettings(ctx context.Context) (*store.SMTPSettings, error) {
	if s.envConfigured() {
		return s.envSettings(), nil
	}

	var out store.SMTPSettings
	var encPW []byte
	err := s.store.DB(ctx).QueryRow(ctx, `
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
		meta := s.envSettings()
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
	_ = s.store.DB(ctx).QueryRow(ctx, `SELECT encrypted_password, password_nonce FROM smtp_settings WHERE id = $1`, smtpSingletonID).Scan(&curEncPW, &curNonce)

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

	_, err = s.store.DB(ctx).Exec(ctx, `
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
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM smtp_settings WHERE id = $1`, smtpSingletonID)
	return err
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
