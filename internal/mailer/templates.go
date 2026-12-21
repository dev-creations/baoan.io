package mailer

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SendTest sends a verification message using the currently active SMTP configuration.
func (s *Service) SendTest(ctx context.Context, toEmail string) error {
	rcpt, err := parseStrictEmail(toEmail)
	if err != nil {
		return &StatusError{Code: 400, Message: "valid recipient email is required"}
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
	greeting := formatGreeting(inviteeName)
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
	greeting := formatGreeting(userName)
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
	greeting := formatGreeting(userName)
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

	actionURL := s.projectActionURL(projSlug, "secret-scanning")
	noun := "exposed credential"
	if len(findings) != 1 {
		noun = "exposed credentials"
	}
	subject := fmt.Sprintf("[Baoan Security Alert] %d new %s detected in %s", len(findings), noun, projName)
	if sourceName != "" {
		subject += fmt.Sprintf(" (%s)", sourceName)
	}

	textLines := []string{
		fmt.Sprintf("Baoan Secret Scanning detected %d new %s in project %q.", len(findings), noun, projName),
	}
	rows := []emailRow{{Label: "Project", Value: projName}}
	if sourceName != "" {
		textLines = append(textLines, fmt.Sprintf("Repository / source: %s", sourceName))
		rows = append(rows, emailRow{Label: "Source", Value: sourceName})
	}
	textLines = append(textLines, "")
	rows = append(rows, emailRow{Label: "New findings", Value: fmt.Sprintf("%d", len(findings))})

	const maxListed = 15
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

	actionURL := s.projectActionURL(projSlug, "syncs")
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

func (s *Service) projectActionURL(projSlug, section string) string {
	if s.cfg == nil || s.cfg.PublicURL == "" || projSlug == "" {
		return ""
	}
	return fmt.Sprintf("%s/projects/%s/%s", strings.TrimRight(s.cfg.PublicURL, "/"), url.PathEscape(projSlug), section)
}

func formatGreeting(name string) string {
	if s := strings.TrimSpace(name); s != "" {
		return fmt.Sprintf("Hello %s,", s)
	}
	return "Hello,"
}
