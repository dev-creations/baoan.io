package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/agentvault"
	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestInvitesTOTPSessionsEditsAndMasterKeyRotation(t *testing.T) {
	st := openIsolatedAPIStore(t)
	oldKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate old master key: %v", err)
	}
	oldCipher, err := crypto.NewCipher(oldKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	tmpDir := t.TempDir()
	cfg := &config.Config{MasterKey: oldKey, DataDir: tmpDir, AgentProxyPort: "8443"}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, oldCipher)
	syncSvc := bsync.NewService(st, oldCipher, vaultSvc, tmpDir, true)
	agentSvc, err := agentvault.NewService(st, vaultSvc, tmpDir, false)
	if err != nil {
		t.Fatalf("agentvault.NewService: %v", err)
	}
	radarSvc := radar.NewService(st, oldCipher, true)

	srv := api.NewServer(cfg, st, authSvc, vaultSvc, syncSvc, agentSvc, radarSvc)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ownerClient := newTestHTTPClient(t)
	if code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}

	// 1. Team Invite Links lifecycle
	code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/invites", map[string]any{
		"email": "invited@example.com", "name": "Invited Dev", "role": "admin", "ttl_hours": 24,
	})
	if code != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", code, raw)
	}
	var invResp struct {
		Invite      store.UserInvite `json:"invite"`
		InviteToken string           `json:"invite_token"`
		InviteURL   string           `json:"invite_url"`
	}
	_ = json.Unmarshal(raw, &invResp)
	if invResp.InviteToken == "" || !strings.Contains(invResp.InviteURL, "/invite/") {
		t.Fatalf("unexpected invite response: %+v", invResp)
	}

	// Inspect public invite metadata
	invitedClient := newTestHTTPClient(t)
	if code, raw = doJSON(t, invitedClient, http.MethodGet, ts.URL+"/api/v1/auth/invite/"+invResp.InviteToken, nil); code != http.StatusOK {
		t.Fatalf("GET invite expected 200, got %d: %s", code, raw)
	}
	// Accept invite -> creates admin account and signs in immediately
	if code, raw = doJSON(t, invitedClient, http.MethodPost, ts.URL+"/api/v1/auth/invite/"+invResp.InviteToken+"/accept", map[string]string{
		"name": "Invited Admin", "password": "InvitedPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("accept invite expected 201, got %d: %s", code, raw)
	}
	// Re-accepting the same invite must return 410 Gone
	if code, _ = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/invite/"+invResp.InviteToken+"/accept", map[string]string{
		"name": "Duplicate", "password": "InvitedPassword123!",
	}); code != http.StatusGone {
		t.Fatalf("re-accepting invite expected 410, got %d", code)
	}

	// 2. 2FA TOTP enrollment, login challenge, replay protection, recovery code, and disable
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/totp/setup", nil)
	if code != http.StatusOK {
		t.Fatalf("totp setup expected 200, got %d: %s", code, raw)
	}
	var setupTOTP auth.TOTPSetupResponse
	_ = json.Unmarshal(raw, &setupTOTP)
	if setupTOTP.Secret == "" || !strings.Contains(setupTOTP.QRSVG, "<svg") {
		t.Fatalf("unexpected totp setup response")
	}

	totpNow, err := auth.GenerateTOTPCode(setupTOTP.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/totp/enable", map[string]string{"code": totpNow})
	if code != http.StatusOK {
		t.Fatalf("totp enable expected 200, got %d: %s", code, raw)
	}
	var enableResp struct {
		Enabled       bool     `json:"enabled"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal(raw, &enableResp)
	if !enableResp.Enabled || len(enableResp.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %+v", enableResp)
	}

	// Second login from a new device must require MFA
	secondDevice := newTestHTTPClient(t)
	code, raw = doJSON(t, secondDevice, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "owner@example.com", "password": "OwnerPassword123!",
	})
	if code != http.StatusOK {
		t.Fatalf("password step expected 200, got %d: %s", code, raw)
	}
	var mfaPrompt struct {
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	_ = json.Unmarshal(raw, &mfaPrompt)
	if !mfaPrompt.MFARequired || mfaPrompt.ChallengeToken == "" {
		t.Fatalf("expected mfa_required=true with challenge_token, got %s", raw)
	}

	// Replaying the same TOTP code used during enable must fail
	if code, _ = doJSON(t, secondDevice, http.MethodPost, ts.URL+"/api/v1/auth/login/totp", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            totpNow,
	}); code != http.StatusUnauthorized {
		t.Fatalf("expected replayed TOTP code to return 401, got %d", code)
	}

	// Signing in with a one-time recovery code succeeds once and fails on reuse
	rc := enableResp.RecoveryCodes[0]
	if code, raw = doJSON(t, secondDevice, http.MethodPost, ts.URL+"/api/v1/auth/login/totp", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            rc,
	}); code != http.StatusOK {
		t.Fatalf("recovery code login expected 200, got %d: %s", code, raw)
	}
	if code, _ = doJSON(t, newTestHTTPClient(t), http.MethodPost, ts.URL+"/api/v1/auth/login/totp", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            rc,
	}); code != http.StatusUnauthorized {
		t.Fatalf("expected used recovery code to fail with 401, got %d", code)
	}

	// 3. Active Sessions: owner now has 2 sessions; revoking others leaves only 1
	code, raw = doJSON(t, ownerClient, http.MethodGet, ts.URL+"/api/v1/auth/sessions", nil)
	if code != http.StatusOK {
		t.Fatalf("list sessions expected 200, got %d: %s", code, raw)
	}
	var sessions []store.UserSession
	_ = json.Unmarshal(raw, &sessions)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(sessions))
	}
	if code, raw = doJSON(t, ownerClient, http.MethodDelete, ts.URL+"/api/v1/auth/sessions", nil); code != http.StatusOK {
		t.Fatalf("revoke other sessions expected 200, got %d: %s", code, raw)
	}
	// Second device session is now invalidated
	if code, _ = doJSON(t, secondDevice, http.MethodGet, ts.URL+"/api/v1/auth/me", nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked second device session expected 401, got %d", code)
	}

	// 4. Edit endpoints: project, environment, secret copy, sync connection/sync, agent bundle, private radar source, SSO provider
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{"name": "Core"})
	if code != http.StatusCreated {
		t.Fatalf("create project expected 201, got %d", code)
	}
	var proj store.Project
	_ = json.Unmarshal(raw, &proj)

	// Rename project
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID, map[string]string{
		"name": "Core Platform", "description": "Updated description",
	}); code != http.StatusOK {
		t.Fatalf("update project expected 200, got %d: %s", code, raw)
	}

	// Rename & delete an environment
	env0 := proj.Environments[0]
	env2 := proj.Environments[2]
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/environments/"+env0.ID, map[string]string{"name": "Local Dev"}); code != http.StatusOK {
		t.Fatalf("update env expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, ownerClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+proj.ID+"/environments/"+env2.ID, nil); code != http.StatusOK {
		t.Fatalf("delete env expected 200, got %d: %s", code, raw)
	}

	// Add secret & copy across environments
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets", map[string]string{
		"env": "development", "folder_path": "/", "key": "API_TOKEN", "value": "secret-val-123",
	}); code != http.StatusOK {
		t.Fatalf("upsert secret expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/copy", map[string]any{
		"source_env": "development", "target_env": "staging", "keys": []string{"API_TOKEN"}, "overwrite": false,
	}); code != http.StatusOK {
		t.Fatalf("copy secrets expected 200, got %d: %s", code, raw)
	}

	// Create & edit sync connection + sync
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/sync/connections", map[string]any{
		"name": "Local Hook", "provider": "webhook", "config": map[string]any{"url": "https://example.com/hook", "signing_secret": "whsec_initial"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create conn expected 201, got %d: %s", code, raw)
	}
	var conn store.SyncConnection
	_ = json.Unmarshal(raw, &conn)
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/sync/connections/"+conn.ID, map[string]any{
		"name": "Local Hook v2", "config": map[string]any{"url": "https://example.com/hook2"},
	}); code != http.StatusOK {
		t.Fatalf("update conn expected 200, got %d: %s", code, raw)
	}

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs", map[string]any{
		"name": "Dev Hook", "env": "development", "folder_path": "*", "connection_id": conn.ID, "auto_sync": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create sync expected 201, got %d: %s", code, raw)
	}
	var sy store.SecretSync
	_ = json.Unmarshal(raw, &sy)
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+sy.ID, map[string]any{
		"name": "Staging Hook", "env": "staging", "folder_path": "*", "connection_id": conn.ID, "auto_sync": false, "enabled": true,
	}); code != http.StatusOK {
		t.Fatalf("update sync expected 200, got %d: %s", code, raw)
	}

	// Create & edit Agent Vault policy
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/agent/bundles", map[string]any{
		"name": "Agent Policy", "env": "development", "default_action": "deny",
	})
	if code != http.StatusCreated {
		t.Fatalf("create bundle expected 201, got %d: %s", code, raw)
	}
	var bundle store.AgentBundle
	_ = json.Unmarshal(raw, &bundle)
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/agent/bundles/"+bundle.ID, map[string]any{
		"name": "Agent Policy v2", "env": "staging", "default_action": "deny",
	}); code != http.StatusOK {
		t.Fatalf("update bundle expected 200, got %d: %s", code, raw)
	}

	// Private Radar repository source with encrypted access token + update
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/radar/sources", map[string]string{
		"name": "Private Repo", "provider": "github", "repo_url": "https://127.0.0.1/org/private-repo.git", "branch": "main", "access_token": "ghp_supersecretpat123456",
	})
	if code != http.StatusCreated {
		t.Fatalf("create radar source expected 201, got %d: %s", code, raw)
	}
	if strings.Contains(string(raw), "ghp_supersecretpat123456") {
		t.Fatalf("radar access token leaked in create response")
	}
	var radarResp struct {
		Source store.RadarSource `json:"source"`
	}
	_ = json.Unmarshal(raw, &radarResp)
	if !radarResp.Source.HasAccessToken {
		t.Fatalf("expected has_access_token=true")
	}
	var rawTokCT []byte
	if err := st.Pool.QueryRow(context.Background(), `SELECT encrypted_access_token FROM radar_sources WHERE id = $1`, radarResp.Source.ID).Scan(&rawTokCT); err != nil {
		t.Fatalf("query encrypted_access_token: %v", err)
	}
	if bytes.Contains(rawTokCT, []byte("ghp_supersecretpat123456")) {
		t.Fatalf("plaintext radar access token leaked in Postgres")
	}
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/radar/sources/"+radarResp.Source.ID, map[string]any{
		"branch": "develop",
	}); code != http.StatusOK {
		t.Fatalf("update radar source expected 200, got %d: %s", code, raw)
	}

	// Also seed an SSO provider secret so master key rotation covers all 6 encrypted columns
	if code, raw = doJSON(t, ownerClient, http.MethodPut, ts.URL+"/api/v1/sso/providers/github", map[string]any{
		"enabled": true, "client_id": "gh-cid", "client_secret": "gh-csec-rotate-me",
	}); code != http.StatusOK {
		t.Fatalf("seed sso provider expected 200, got %d: %s", code, raw)
	}

	// 5. Atomic Master Key Rotation
	newKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate new master key: %v", err)
	}
	newCipher, err := crypto.NewCipher(newKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	report, err := st.RotateMasterKey(context.Background(), oldCipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey failed: %v", err)
	}
	if report.ProjectsRewrapped != 1 || report.SyncConnectionsRewrapped != 1 || report.RadarWebhooksRewrapped != 1 ||
		report.RadarTokensRewrapped != 1 || report.SSOProvidersRewrapped != 1 || report.UserTOTPsRewrapped != 1 {
		t.Fatalf("unexpected rotation report: %+v", report)
	}

	// Old cipher must NO LONGER decrypt secrets, while new cipher decrypts everything cleanly!
	if _, err := vaultSvc.ListSecrets(context.Background(), proj.ID, proj.Environments[0].ID, "*"); err == nil {
		t.Fatalf("expected old cipher to fail decrypting project DEK after rotation")
	}

	newVaultSvc := vault.NewService(st, newCipher)
	secs, err := newVaultSvc.ListSecrets(context.Background(), proj.ID, proj.Environments[1].ID, "*")
	if err != nil || len(secs) != 1 || secs[0].Value != "secret-val-123" {
		t.Fatalf("expected new cipher to decrypt copied staging secret, got (%+v, %v)", secs, err)
	}

	newCfg := &config.Config{MasterKey: newKey, DataDir: tmpDir, AgentProxyPort: "8443"}
	newAuthSvc := auth.NewService(st, newCfg)
	// Verify user TOTP still decrypts and verifies with new master key (using a second unused recovery code or fresh code)
	if err := newAuthSvc.DisableTOTP(context.Background(), sessions[0].ID, "OwnerPassword123!", enableResp.RecoveryCodes[1]); err == nil {
		t.Fatalf("expected bogus userID to fail")
	}
	// Verify owner's TOTP secret decrypts & disables cleanly under new master key
	var ownerID string
	_ = st.Pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email = 'owner@example.com'`).Scan(&ownerID)
	if err := newAuthSvc.DisableTOTP(context.Background(), ownerID, "OwnerPassword123!", enableResp.RecoveryCodes[1]); err != nil {
		t.Fatalf("expected TOTP disable with new master key to succeed, got %v", err)
	}
}
