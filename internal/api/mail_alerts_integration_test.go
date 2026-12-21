package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/agentvault"
	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/mailer"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/dev-creations/baoan.io/internal/worker"
)

type capturedEmail struct {
	From string
	To   []string
	Data string
}

type mockSMTPServer struct {
	ln       net.Listener
	host     string
	port     int
	wantUser string
	wantPass string

	mu       sync.Mutex
	messages []capturedEmail
}

func startMockSMTPServer(t *testing.T, wantUser, wantPass string) *mockSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	m := &mockSMTPServer{
		ln:       ln,
		host:     "127.0.0.1",
		port:     tcpAddr.Port,
		wantUser: wantUser,
		wantPass: wantPass,
	}
	go m.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockSMTPServer) serve() {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handleConn(conn)
	}
}

func (m *mockSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 mock.smtp.local ESMTP ready")

	var cur capturedEmail
	authed := m.wantUser == ""
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			write("250-mock.smtp.local")
			write("250 AUTH PLAIN LOGIN")
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			parts := strings.Fields(line)
			if len(parts) < 3 {
				write("535 missing credentials")
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil {
				write("535 invalid base64")
				continue
			}
			segs := bytes.Split(raw, []byte{0})
			if len(segs) != 3 || string(segs[1]) != m.wantUser || string(segs[2]) != m.wantPass {
				write("535 authentication failed")
				continue
			}
			authed = true
			write("235 2.7.0 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if !authed {
				write("530 authentication required")
				continue
			}
			cur = capturedEmail{From: strings.TrimSpace(line[len("MAIL FROM:"):])}
			write("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcpt := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			cur.To = append(cur.To, strings.ToLower(rcpt))
			write("250 OK")
		case upper == "DATA":
			write("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				dl, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dl, "\r\n") == "." {
					break
				}
				body.WriteString(dl)
			}
			cur.Data = body.String()
			m.mu.Lock()
			m.messages = append(m.messages, cur)
			m.mu.Unlock()
			write("250 queued")
		case upper == "RSET":
			cur = capturedEmail{}
			write("250 OK")
		case upper == "QUIT":
			write("221 Bye")
			return
		default:
			write("250 OK")
		}
	}
}

func (m *mockSMTPServer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.messages)
}

func (m *mockSMTPServer) waitForCount(t *testing.T, want int, timeout time.Duration) []capturedEmail {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := len(m.messages)
		if n >= want {
			out := append([]capturedEmail(nil), m.messages...)
			m.mu.Unlock()
			return out
		}
		m.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	m.mu.Lock()
	got := len(m.messages)
	m.mu.Unlock()
	t.Fatalf("timed out waiting for %d SMTP emails (got %d)", want, got)
	return nil
}

func (m *mockSMTPServer) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = nil
}

func TestSMTPInvitesPasswordResetAndSecurityAlerts(t *testing.T) {
	st := openIsolatedAPIStore(t)
	oldKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	oldCipher, err := crypto.NewCipher(oldKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	tmpDir := t.TempDir()
	smtpSrv := startMockSMTPServer(t, "mailer-user", "super-secret-smtp-pass")

	cfg := &config.Config{
		MasterKey:      oldKey,
		DataDir:        tmpDir,
		AgentProxyPort: "8443",
		PublicURL:      "https://baoan.example.test",
	}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, oldCipher)
	syncSvc := bsync.NewService(st, oldCipher, vaultSvc, tmpDir, true)
	agentSvc, err := agentvault.NewService(st, vaultSvc, tmpDir, false)
	if err != nil {
		t.Fatalf("agentvault.NewService: %v", err)
	}
	radarSvc := radar.NewService(st, oldCipher, true)
	mailerSvc := mailer.NewService(st, oldCipher, cfg)
	worker.WireEmailAlertHooks(st, radarSvc, syncSvc, mailerSvc)

	workerCtx, cancelWorker := context.WithCancel(context.Background())
	defer cancelWorker()
	bgWorker := worker.New(st, syncSvc, radarSvc, mailerSvc)
	go bgWorker.Run(workerCtx)

	srv := api.NewServer(cfg, st, authSvc, vaultSvc, syncSvc, agentSvc, radarSvc)
	srv.SetMailer(mailerSvc)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Setup Owner + additional org Admin, Project Admin, and Project Viewer
	ownerClient := newTestHTTPClient(t)
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}

	// Initially smtp_enabled must be false
	code, raw := doJSON(t, newTestHTTPClient(t), http.MethodGet, ts.URL+"/api/v1/auth/status", nil)
	if code != http.StatusOK || strings.Contains(string(raw), `"smtp_enabled":true`) {
		t.Fatalf("expected smtp_enabled=false before config, got %d: %s", code, raw)
	}

	// 2. Configure SMTP via API, confirm password encrypted in Postgres, and send test email
	code, raw = doJSON(t, ownerClient, http.MethodPut, ts.URL+"/api/v1/settings/smtp", map[string]any{
		"enabled":                true,
		"host":                   smtpSrv.host,
		"port":                   smtpSrv.port,
		"username":               "mailer-user",
		"password":               "super-secret-smtp-pass",
		"from_email":             "baoan@example.com",
		"from_name":              "Baoan Security",
		"tls_mode":               "none",
		"alert_radar_findings":   true,
		"alert_sync_failures":    true,
		"alert_extra_recipients": "secops@example.com",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT smtp settings expected 200, got %d: %s", code, raw)
	}
	if strings.Contains(string(raw), "super-secret-smtp-pass") {
		t.Fatalf("SMTP password leaked in API response")
	}

	var encPW []byte
	if err := st.Pool.QueryRow(context.Background(), `SELECT encrypted_password FROM smtp_settings WHERE id = 'default'`).Scan(&encPW); err != nil {
		t.Fatalf("query encrypted_password: %v", err)
	}
	if bytes.Contains(encPW, []byte("super-secret-smtp-pass")) {
		t.Fatalf("plaintext SMTP password leaked in Postgres")
	}

	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/settings/smtp/test", map[string]string{
		"to": "owner@example.com",
	}); code != http.StatusOK {
		t.Fatalf("test smtp expected 200, got %d: %s", code, raw)
	}
	msgs := smtpSrv.waitForCount(t, 1, 3*time.Second)
	if !strings.Contains(msgs[0].Data, "Baoan SMTP test message") || msgs[0].To[0] != "owner@example.com" {
		t.Fatalf("unexpected test email: %+v", msgs[0])
	}
	smtpSrv.reset()

	// 3. Invite user with send_email=true -> email delivered containing invite URL
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/invites", map[string]any{
		"email": "orgadmin@example.com", "name": "Org Admin", "role": "admin", "ttl_hours": 24, "send_email": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", code, raw)
	}
	var invResp struct {
		EmailSent bool   `json:"email_sent"`
		InviteURL string `json:"invite_url"`
	}
	_ = json.Unmarshal(raw, &invResp)
	if !invResp.EmailSent {
		t.Fatalf("expected email_sent=true, got %s", raw)
	}
	msgs = smtpSrv.waitForCount(t, 1, 3*time.Second)
	if msgs[0].To[0] != "orgadmin@example.com" || !strings.Contains(msgs[0].Data, invResp.InviteURL) {
		t.Fatalf("invite email missing recipient or invite URL: %+v", msgs[0])
	}
	// Accept invite so orgadmin exists for alert recipient tests
	invTok := invResp.InviteURL[strings.LastIndex(invResp.InviteURL, "/")+1:]
	if code, raw = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/invite/"+invTok+"/accept", map[string]string{
		"name": "Org Admin", "password": "AdminPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("accept invite expected 201, got %d: %s", code, raw)
	}
	smtpSrv.reset()

	// 4. Manual user creation with send_welcome_email=true -> welcome email has setup link, NEVER plaintext password
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]any{
		"email":              "projadmin@example.com",
		"name":               "Project Admin",
		"password":           "InitialTempPass999!",
		"role":               "member",
		"send_welcome_email": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create manual user expected 201, got %d: %s", code, raw)
	}
	msgs = smtpSrv.waitForCount(t, 1, 3*time.Second)
	if msgs[0].To[0] != "projadmin@example.com" || !strings.Contains(msgs[0].Data, "/reset-password/bn_rst_") {
		t.Fatalf("welcome email missing setup link: %+v", msgs[0])
	}
	if strings.Contains(msgs[0].Data, "InitialTempPass999!") {
		t.Fatalf("plaintext initial password leaked in welcome email!")
	}
	smtpSrv.reset()

	// Create a plain viewer user who must NOT receive admin/owner alerts and must get 403 on SMTP settings
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]any{
		"email": "viewer@example.com", "name": "Viewer User", "password": "ViewerPassword123!", "role": "member",
	}); code != http.StatusCreated {
		t.Fatalf("create viewer expected 201, got %d: %s", code, raw)
	}
	viewerClient := newTestHTTPClient(t)
	if code, _ = doJSON(t, viewerClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "viewer@example.com", "password": "ViewerPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("viewer login expected 200, got %d", code)
	}
	if code, _ = doJSON(t, viewerClient, http.MethodGet, ts.URL+"/api/v1/settings/smtp", nil); code != http.StatusForbidden {
		t.Fatalf("member GET smtp expected 403, got %d", code)
	}

	// 5. Forgot Password flow (anti-enumeration + reset + revoke existing sessions + single-use)
	if code, _ = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", map[string]string{
		"email": "nobody-here@example.com",
	}); code != http.StatusOK {
		t.Fatalf("forgot password nonexistent expected 200 anti-enumeration, got %d", code)
	}
	time.Sleep(150 * time.Millisecond)
	if smtpSrv.count() != 0 {
		t.Fatalf("expected 0 emails for nonexistent user, got %d", smtpSrv.count())
	}

	if code, raw = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", map[string]string{
		"email": "viewer@example.com",
	}); code != http.StatusOK {
		t.Fatalf("forgot password existing expected 200, got %d: %s", code, raw)
	}
	msgs = smtpSrv.waitForCount(t, 1, 3*time.Second)
	reReset := regexp.MustCompile(`/reset-password/(bn_rst_[A-Za-z0-9_-]+)`)
	m := reReset.FindStringSubmatch(msgs[0].Data)
	if len(m) < 2 {
		t.Fatalf("reset token not found in password reset email: %s", msgs[0].Data)
	}
	resetToken := m[1]

	// Inspect public reset endpoint
	if code, raw = doJSON(t, newTestHTTPClient(t), http.MethodGet, ts.URL+"/api/v1/auth/reset-password/"+resetToken, nil); code != http.StatusOK || !strings.Contains(string(raw), "viewer@example.com") {
		t.Fatalf("GET reset-password expected 200 with email, got %d: %s", code, raw)
	}
	// Complete password reset
	if code, raw = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/reset-password/"+resetToken, map[string]string{
		"password": "BrandNewPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("POST reset-password expected 200, got %d: %s", code, raw)
	}
	// Reusing token must return 410 Gone
	if code, _ = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/reset-password/"+resetToken, map[string]string{
		"password": "AnotherPassword123!",
	}); code != http.StatusGone {
		t.Fatalf("reusing reset token expected 410, got %d", code)
	}
	// Existing viewer session must have been revoked by password reset!
	if code, _ = doJSON(t, viewerClient, http.MethodGet, ts.URL+"/api/v1/auth/me", nil); code != http.StatusUnauthorized {
		t.Fatalf("existing session should be revoked after password reset, got %d", code)
	}
	// New password signs in cleanly
	if code, _ = doJSON(t, viewerClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "viewer@example.com", "password": "BrandNewPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("login with reset password expected 200, got %d", code)
	}
	smtpSrv.reset()

	// 6. Secret Scanning (Radar) Finding Alert -> notifies Org Owner + Org Admin + Project Admin + Extra (NOT Viewer!)
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{"name": "Payments API"})
	if code != http.StatusCreated {
		t.Fatalf("create project expected 201, got %d", code)
	}
	var proj store.Project
	_ = json.Unmarshal(raw, &proj)

	// Assign projadmin as project admin and viewer as project viewer
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/members", map[string]string{
		"email": "projadmin@example.com", "role": "admin",
	}); code != http.StatusOK {
		t.Fatalf("assign projadmin expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/members", map[string]string{
		"email": "viewer@example.com", "role": "viewer",
	}); code != http.StatusOK {
		t.Fatalf("assign viewer expected 200, got %d: %s", code, raw)
	}

	rawLeakedSecret := "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/radar/scan", map[string]any{
		"content":   fmt.Sprintf("GITHUB_TOKEN=%s\n", rawLeakedSecret),
		"file_path": "deploy/prod.env",
		"persist":   true,
	}); code != http.StatusOK {
		t.Fatalf("inline radar scan expected 200, got %d: %s", code, raw)
	}

	// Expected 4 recipients: owner@example.com, orgadmin@example.com, projadmin@example.com, secops@example.com
	msgs = smtpSrv.waitForCount(t, 4, 5*time.Second)
	gotRcpts := map[string]bool{}
	for _, em := range msgs {
		if len(em.To) != 1 {
			t.Fatalf("expected 1 recipient per message, got %v", em.To)
		}
		gotRcpts[em.To[0]] = true
		if strings.Contains(em.Data, rawLeakedSecret) {
			t.Fatalf("RAW SECRET VALUE LEAKED IN RADAR ALERT EMAIL!")
		}
		if !strings.Contains(em.Data, "deploy/prod.env") || !strings.Contains(em.Data, "Payments API") {
			t.Fatalf("radar alert missing finding details: %s", em.Data)
		}
		if !strings.Contains(em.Data, "https://baoan.example.test/projects/"+proj.Slug+"/secret-scanning") {
			t.Fatalf("radar alert missing dashboard link: %s", em.Data)
		}
	}
	for _, want := range []string{"owner@example.com", "orgadmin@example.com", "projadmin@example.com", "secops@example.com"} {
		if !gotRcpts[want] {
			t.Fatalf("expected radar alert recipient %s, got %+v", want, gotRcpts)
		}
	}
	if gotRcpts["viewer@example.com"] {
		t.Fatalf("project viewer should NOT receive radar alert email")
	}

	// Re-scanning the exact same finding must NOT send duplicate alert emails!
	smtpSrv.reset()
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/radar/scan", map[string]any{
		"content":   fmt.Sprintf("GITHUB_TOKEN=%s\n", rawLeakedSecret),
		"file_path": "deploy/prod.env",
		"persist":   true,
	}); code != http.StatusOK {
		t.Fatalf("rescan expected 200, got %d: %s", code, raw)
	}
	time.Sleep(1500 * time.Millisecond)
	if smtpSrv.count() != 0 {
		t.Fatalf("expected 0 duplicate alert emails on rescan, got %d", smtpSrv.count())
	}

	// 7. Sync Failure Alert -> notifies on failure transition, suppresses repeat alerts while still failing
	failTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream webhook down", http.StatusInternalServerError)
	}))
	defer failTarget.Close()

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/sync/connections", map[string]any{
		"name": "Broken Hook", "provider": "webhook", "config": map[string]any{"url": failTarget.URL},
	})
	if code != http.StatusCreated {
		t.Fatalf("create conn expected 201, got %d: %s", code, raw)
	}
	var conn store.SyncConnection
	_ = json.Unmarshal(raw, &conn)

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs", map[string]any{
		"name": "Prod Webhook", "env": "production", "folder_path": "*", "connection_id": conn.ID, "auto_sync": false,
	})
	if code != http.StatusCreated {
		t.Fatalf("create sync expected 201, got %d: %s", code, raw)
	}
	var sy store.SecretSync
	_ = json.Unmarshal(raw, &sy)

	// Trigger failing sync run (first transition to failed -> sends 4 alert emails)
	_, _ = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+sy.ID+"/run", nil)
	msgs = smtpSrv.waitForCount(t, 4, 5*time.Second)
	if !strings.Contains(msgs[0].Data, "Prod Webhook") || !strings.Contains(msgs[0].Data, "Payments API") {
		t.Fatalf("unexpected sync failure alert email: %s", msgs[0].Data)
	}

	// Second consecutive failure while already failed must NOT spam
	smtpSrv.reset()
	_, _ = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+sy.ID+"/run", nil)
	time.Sleep(1500 * time.Millisecond)
	if smtpSrv.count() != 0 {
		t.Fatalf("expected 0 repeat sync failure alerts, got %d", smtpSrv.count())
	}

	// 8. Master Key Rotation re-wraps smtp_settings.encrypted_password cleanly
	newKey, _ := crypto.GenerateKey()
	newCipher, _ := crypto.NewCipher(newKey)
	rep, err := st.RotateMasterKey(context.Background(), oldCipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if rep.SMTPSettingsRewrapped != 1 {
		t.Fatalf("expected SMTPSettingsRewrapped=1, got %+v", rep)
	}
	newMailer := mailer.NewService(st, newCipher, &config.Config{MasterKey: newKey, PublicURL: cfg.PublicURL})
	if err := newMailer.SendTest(context.Background(), "owner@example.com"); err != nil {
		t.Fatalf("expected SMTP send to succeed after master key rotation: %v", err)
	}
	smtpSrv.waitForCount(t, 1, 3*time.Second)
}
