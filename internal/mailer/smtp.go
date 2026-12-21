package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

const (
	TLSModeStartTLS = "starttls"
	TLSModeTLS      = "tls"
	TLSModeNone     = "none"
)

type smtpConfig struct {
	Host          string
	Port          int
	Username      string
	Password      string
	FromEmail     string
	FromName      string
	TLSMode       string
	SkipTLSVerify bool
}

type emailMessage struct {
	Subject  string
	TextBody string
	HTMLBody string
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.TrimSpace(s)
}

func parseStrictEmail(raw string) (string, error) {
	clean := sanitizeHeader(raw)
	if clean == "" {
		return "", errors.New("email address is required")
	}
	addr, err := mail.ParseAddress(clean)
	if err != nil || addr == nil || addr.Address == "" || !strings.Contains(addr.Address, "@") {
		return "", fmt.Errorf("invalid email address: %q", clean)
	}
	if strings.ContainsAny(addr.Address, "\r\n\x00 <>") {
		return "", fmt.Errorf("invalid email address: %q", clean)
	}
	return strings.ToLower(strings.TrimSpace(addr.Address)), nil
}

func ehloDomain(fromEmail string) string {
	if _, dom, ok := strings.Cut(fromEmail, "@"); ok {
		dom = strings.TrimSpace(dom)
		if dom != "" && !strings.ContainsAny(dom, " \t\r\n/\\") {
			return dom
		}
	}
	return "baoan.local"
}

func formatFromHeader(name, email string) string {
	name = sanitizeHeader(name)
	if name == "" {
		return "<" + email + ">"
	}
	return fmt.Sprintf("%s <%s>", mime.QEncoding.Encode("utf-8", name), email)
}

func buildMIMEMessage(fromName, fromEmail, toEmail string, msg emailMessage) ([]byte, error) {
	boundaryBytes := make([]byte, 12)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, err
	}
	boundary := "baoan-" + hex.EncodeToString(boundaryBytes)

	msgIDBytes := make([]byte, 12)
	_, _ = rand.Read(msgIDBytes)
	dom := ehloDomain(fromEmail)

	var buf bytes.Buffer
	buf.WriteString("From: " + formatFromHeader(fromName, fromEmail) + "\r\n")
	buf.WriteString("To: <" + toEmail + ">\r\n")
	buf.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", sanitizeHeader(msg.Subject)) + "\r\n")
	buf.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	buf.WriteString("Message-ID: <" + hex.EncodeToString(msgIDBytes) + "@" + dom + ">\r\n")
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Auto-Submitted: auto-generated\r\n")
	buf.WriteString(fmt.Sprintf("Content-Type: multipart/alternative; boundary=%q\r\n", boundary))
	buf.WriteString("\r\n")

	// Plain text part
	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	buf.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	buf.WriteString(normalizeCRLF(msg.TextBody))
	buf.WriteString("\r\n")

	// HTML part
	if strings.TrimSpace(msg.HTMLBody) != "" {
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
		buf.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
		buf.WriteString(normalizeCRLF(msg.HTMLBody))
		buf.WriteString("\r\n")
	}

	buf.WriteString("--" + boundary + "--\r\n")
	return buf.Bytes(), nil
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// flexiblePlainAuth behaves like smtp.PlainAuth but allows authentication over
// explicitly configured tls_mode="none" connections (e.g. internal relays or Mailpit).
type flexiblePlainAuth struct {
	username       string
	password       string
	host           string
	allowInsecure  bool
}

func (a *flexiblePlainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !a.allowInsecure && !isLocalHost(server.Name) {
		return "", nil, errors.New("refusing unencrypted SMTP AUTH (configure STARTTLS/TLS or explicitly set tls_mode=none)")
	}
	if server.Name != a.host {
		return "", nil, errors.New("SMTP server hostname mismatch")
	}
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *flexiblePlainAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected SMTP PLAIN challenge")
	}
	return nil, nil
}

// loginAuth implements SMTP AUTH LOGIN for relays such as Microsoft 365 / Exchange.
type loginAuth struct {
	username      string
	password      string
	allowInsecure bool
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !a.allowInsecure && !isLocalHost(server.Name) {
		return "", nil, errors.New("refusing unencrypted SMTP AUTH LOGIN")
	}
	return "LOGIN", []byte(a.username), nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	if strings.Contains(prompt, "username") {
		return []byte(a.username), nil
	}
	if strings.Contains(prompt, "password") {
		return []byte(a.password), nil
	}
	return []byte(a.password), nil
}

func isLocalHost(name string) bool {
	return name == "localhost" || name == "127.0.0.1" || name == "::1"
}

func sendSMTP(ctx context.Context, cfg smtpConfig, recipients []string, msg emailMessage) error {
	if len(recipients) == 0 {
		return nil
	}
	fromEmail, err := parseStrictEmail(cfg.FromEmail)
	if err != nil {
		return fmt.Errorf("invalid from_email: %w", err)
	}
	cleanRecipients := make([]string, 0, len(recipients))
	seen := make(map[string]struct{}, len(recipients))
	for _, r := range recipients {
		addr, err := parseStrictEmail(r)
		if err != nil {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		cleanRecipients = append(cleanRecipients, addr)
	}
	if len(cleanRecipients) == 0 {
		return errors.New("no valid recipient email addresses")
	}

	host := sanitizeHeader(cfg.Host)
	if host == "" {
		return errors.New("SMTP host is required")
	}
	port := cfg.Port
	if port <= 0 || port > 65535 {
		port = 587
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec // explicitly opt-in for self-signed internal relays
	}

	timeout := 15 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	dialer := &net.Dialer{Timeout: timeout}

	var conn net.Conn
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode == "" {
		mode = TLSModeStartTLS
	}

	switch mode {
	case TLSModeTLS:
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	case TLSModeStartTLS, TLSModeNone:
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	default:
		return fmt.Errorf("unsupported SMTP TLS mode: %q", mode)
	}
	if err != nil {
		return fmt.Errorf("connect to SMTP server %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP handshake failed: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if err := client.Hello(ehloDomain(fromEmail)); err != nil {
		return fmt.Errorf("SMTP EHLO failed: %w", err)
	}

	if mode == TLSModeStartTLS {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return errors.New("SMTP server does not advertise STARTTLS (switch TLS mode to 'tls' or 'none' if appropriate)")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("SMTP STARTTLS failed: %w", err)
		}
	}

	if cfg.Username != "" || cfg.Password != "" {
		ok, mechanisms := client.Extension("AUTH")
		if ok {
			mechUpper := strings.ToUpper(mechanisms)
			allowInsecure := mode == TLSModeNone
			var auth smtp.Auth
			if strings.Contains(mechUpper, "PLAIN") || !strings.Contains(mechUpper, "LOGIN") {
				auth = &flexiblePlainAuth{
					username:      cfg.Username,
					password:      cfg.Password,
					host:          host,
					allowInsecure: allowInsecure,
				}
			} else {
				auth = &loginAuth{
					username:      cfg.Username,
					password:      cfg.Password,
					allowInsecure: allowInsecure,
				}
			}
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("SMTP authentication failed: %w", err)
			}
		}
	}

	for i, rcpt := range cleanRecipients {
		if i > 0 {
			if err := client.Reset(); err != nil {
				return fmt.Errorf("SMTP RSET failed: %w", err)
			}
		}
		payload, err := buildMIMEMessage(cfg.FromName, fromEmail, rcpt, msg)
		if err != nil {
			return fmt.Errorf("build MIME email: %w", err)
		}
		if err := client.Mail(fromEmail); err != nil {
			return fmt.Errorf("SMTP MAIL FROM rejected: %w", err)
		}
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP RCPT TO <%s> rejected: %w", rcpt, err)
		}
		wc, err := client.Data()
		if err != nil {
			return fmt.Errorf("SMTP DATA rejected: %w", err)
		}
		if _, err := wc.Write(payload); err != nil {
			_ = wc.Close()
			return fmt.Errorf("write SMTP message body: %w", err)
		}
		if err := wc.Close(); err != nil {
			return fmt.Errorf("SMTP message delivery rejected: %w", err)
		}
	}

	_ = client.Quit()
	return nil
}

// Shared clean HTML email layout rendered with html/template (auto-escaped).
var emailShellTmpl = template.Must(template.New("email").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px;background:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:580px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:10px;overflow:hidden;">
    <tr>
      <td style="padding:18px 24px;background:#09090b;color:#fafafa;font-size:15px;font-weight:600;letter-spacing:-0.01em;">
        Baoan
        {{if .Badge}}<span style="display:inline-block;margin-left:10px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:500;background:{{.BadgeBg}};color:{{.BadgeFg}};">{{.Badge}}</span>{{end}}
      </td>
    </tr>
    <tr>
      <td style="padding:24px;">
        <h1 style="margin:0 0 12px 0;font-size:18px;line-height:1.35;color:#09090b;">{{.Heading}}</h1>
        {{range .Paragraphs}}
        <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#3f3f46;">{{.}}</p>
        {{end}}
        {{if .Rows}}
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:16px 0;border:1px solid #e4e4e7;border-radius:6px;border-collapse:separate;border-spacing:0;overflow:hidden;font-size:12.5px;">
          {{range .Rows}}
          <tr>
            <td style="padding:8px 12px;border-bottom:1px solid #f4f4f5;background:#fafafa;color:#52525b;font-weight:600;width:32%;vertical-align:top;">{{.Label}}</td>
            <td style="padding:8px 12px;border-bottom:1px solid #f4f4f5;color:#18181b;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all;">{{.Value}}</td>
          </tr>
          {{end}}
        </table>
        {{end}}
        {{if .ActionURL}}
        <div style="margin:22px 0 18px 0;">
          <a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:#09090b;color:#ffffff;text-decoration:none;border-radius:6px;font-size:14px;font-weight:500;">{{.ActionLabel}}</a>
        </div>
        <p style="margin:0 0 14px 0;font-size:12px;line-height:1.5;color:#71717a;word-break:break-all;">
          If the button does not work, copy and paste this link:<br>{{.ActionURL}}
        </p>
        {{end}}
        {{if .Footnote}}
        <p style="margin:16px 0 0 0;padding-top:14px;border-top:1px solid #f4f4f5;font-size:12px;line-height:1.5;color:#71717a;">{{.Footnote}}</p>
        {{end}}
      </td>
    </tr>
  </table>
</body>
</html>`))

type emailRow struct {
	Label string
	Value string
}

type emailTemplateData struct {
	Badge       string
	BadgeBg     string
	BadgeFg     string
	Heading     string
	Paragraphs  []string
	Rows        []emailRow
	ActionLabel string
	ActionURL   string
	Footnote    string
}

func renderHTMLEmail(data emailTemplateData) string {
	var buf bytes.Buffer
	if err := emailShellTmpl.Execute(&buf, data); err != nil {
		return ""
	}
	return buf.String()
}
