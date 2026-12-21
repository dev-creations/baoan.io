package mailer

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
)

func TestEmailValidationAndSanitization(t *testing.T) {
	if got := sanitizeHeader("Hello\r\nBcc: evil@attacker.test"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("expected CRLF stripped, got %q", got)
	}
	if got, err := parseStrictEmail("  Alice@Example.COM "); err != nil || got != "alice@example.com" {
		t.Fatalf("parseStrictEmail valid failed: %q, %v", got, err)
	}
	if _, err := parseStrictEmail("not-an-email"); err == nil {
		t.Fatalf("expected invalid email error")
	}
	if got, err := normalizeEmailList("sec@a.com, SEC@a.com, ops@b.com"); err != nil || got != "sec@a.com, ops@b.com" {
		t.Fatalf("normalizeEmailList unexpected: %q, %v", got, err)
	}
	if _, err := normalizeEmailList("sec@a.com, bad-addr"); err == nil {
		t.Fatalf("expected error on bad extra recipient")
	}
	if normalizeTLSMode("SMTPS") != TLSModeTLS || normalizeTLSMode("plain") != TLSModeNone || normalizeTLSMode("") != TLSModeStartTLS {
		t.Fatalf("unexpected normalizeTLSMode results")
	}
	if defaultPortForTLSMode(TLSModeTLS) != 465 || defaultPortForTLSMode(TLSModeNone) != 25 || defaultPortForTLSMode(TLSModeStartTLS) != 587 {
		t.Fatalf("unexpected defaultPortForTLSMode results")
	}
	if ehloDomain("alerts@baoan.io") != "baoan.io" || ehloDomain("invalid") != "baoan.local" {
		t.Fatalf("unexpected ehloDomain results")
	}
}

func TestBuildMIMEMessageAndHTMLEscaping(t *testing.T) {
	html := renderHTMLEmail(emailTemplateData{
		Badge:      "Alert",
		BadgeBg:    "#7f1d1d",
		BadgeFg:    "#fecaca",
		Heading:    "<script>alert(1)</script>",
		Paragraphs: []string{"Test & verify"},
		Rows:       []emailRow{{Label: "Key", Value: "<b>val</b>"}},
		ActionURL:  "https://baoan.example.com/test",
		ActionLabel: "Open",
	})
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("HTML template failed to escape script tag: %s", html)
	}

	raw, err := buildMIMEMessage("Baoan\r\nInject", "baoan@example.com", "user@example.com", emailMessage{
		Subject:  "Reset\r\nBcc: evil@example.com",
		TextBody: "Hello\nWorld",
		HTMLBody: html,
	})
	if err != nil {
		t.Fatalf("buildMIMEMessage: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "\r\nBcc:") {
		t.Fatalf("SMTP header injection leaked into MIME headers: %s", s)
	}
	if !strings.Contains(s, "multipart/alternative") || !strings.Contains(s, "text/plain; charset=UTF-8") || !strings.Contains(s, "text/html; charset=UTF-8") {
		t.Fatalf("expected multipart/alternative MIME message")
	}
}

func TestSendSMTPLoginAuthAndMultiRecipient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var deliveries []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				w("220 login.mock.local ESMTP")
				var rcpt string
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					u := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(u, "EHLO"):
						w("250-login.mock.local")
						w("250 AUTH LOGIN")
					case strings.HasPrefix(u, "AUTH LOGIN"):
						w("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
						pwLine, _ := r.ReadString('\n')
						pwBytes, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(pwLine))
						if string(pwBytes) != "s3cr3t" {
							w("535 bad password")
							continue
						}
						w("235 OK")
					case strings.HasPrefix(u, "MAIL FROM:"):
						w("250 OK")
					case strings.HasPrefix(u, "RCPT TO:"):
						rcpt = strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
						w("250 OK")
					case u == "DATA":
						w("354 go")
						for {
							dl, err := r.ReadString('\n')
							if err != nil || strings.TrimRight(dl, "\r\n") == "." {
								break
							}
						}
						mu.Lock()
						deliveries = append(deliveries, rcpt)
						mu.Unlock()
						w("250 OK")
					case u == "RSET":
						rcpt = ""
						w("250 OK")
					case u == "QUIT":
						w("221 bye")
						return
					default:
						w("250 OK")
					}
				}
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	err = sendSMTP(context.Background(), smtpConfig{
		Host:      "127.0.0.1",
		Port:      port,
		Username:  "admin",
		Password:  "s3cr3t",
		FromEmail: "baoan@example.com",
		FromName:  "Baoan",
		TLSMode:   TLSModeNone,
	}, []string{"a@example.com", "b@example.com", "a@example.com"}, emailMessage{
		Subject:  "Multi Test",
		TextBody: "Hello",
	})
	if err != nil {
		t.Fatalf("sendSMTP LOGIN failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 deduplicated deliveries, got %v", deliveries)
	}

	// STARTTLS against a server that does not advertise STARTTLS must fail closed
	if err := sendSMTP(context.Background(), smtpConfig{
		Host:      "127.0.0.1",
		Port:      port,
		FromEmail: "baoan@example.com",
		TLSMode:   TLSModeStartTLS,
	}, []string{"a@example.com"}, emailMessage{Subject: "Fail", TextBody: "Hi"}); err == nil {
		t.Fatalf("expected STARTTLS failure when server does not advertise STARTTLS")
	}
}
