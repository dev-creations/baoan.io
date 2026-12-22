package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestSecretRevealAuditingAndTokenObfuscation(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	cfg := &config.Config{MasterKey: masterKey, AgentProxyPort: "8443"}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, nil, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	owner := newTestHTTPClient(t)

	// 1. Setup owner, create project, upsert a secret.
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}

	code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{
		"name": "Audit Test",
	})
	if code != http.StatusCreated {
		t.Fatalf("create project expected 201, got %d: %s", code, raw)
	}
	var proj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(raw), &proj)

	const secretVal = "super-sensitive-db-password-999"
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets", map[string]string{
		"env":   "development",
		"key":   "DATABASE_URL",
		"value": secretVal,
	})
	if code != http.StatusOK {
		t.Fatalf("upsert secret expected 200, got %d: %s", code, raw)
	}
	var sec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(raw), &sec)

	// 2. Masked list (Web UI default): omits plaintext value, provides value_hash, writes NO secret.read audit entry.
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets?env=development&include_values=false", nil)
	if code != http.StatusOK {
		t.Fatalf("masked list expected 200, got %d: %s", code, raw)
	}
	if strings.Contains(string(raw), secretVal) {
		t.Fatalf("masked list leaked plaintext secret value: %s", raw)
	}
	var masked []struct {
		Key       string `json:"key"`
		Value     string `json:"value"`
		ValueHash string `json:"value_hash"`
	}
	if err := json.Unmarshal(raw, &masked); err != nil || len(masked) != 1 {
		t.Fatalf("unexpected masked list response: %v %s", err, raw)
	}
	if masked[0].Value != "" || masked[0].ValueHash == "" {
		t.Fatalf("expected empty value and populated value_hash, got %+v", masked[0])
	}

	code, auditRaw := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/audit?project_id="+proj.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("list audit expected 200, got %d: %s", code, auditRaw)
	}
	if strings.Contains(string(auditRaw), "secret.read") {
		t.Fatalf("masked list should not create secret.read audit entry: %s", auditRaw)
	}
	if strings.Contains(string(auditRaw), `"ip_address"`) {
		t.Fatalf("audit response must not expose ip_address: %s", auditRaw)
	}

	// 3. Explicit single-secret reveal logs secret.read with key, env, and reason (and no IP).
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/"+sec.ID+"?reason=reveal", nil)
	if code != http.StatusOK {
		t.Fatalf("get secret expected 200, got %d: %s", code, raw)
	}
	if !strings.Contains(string(raw), secretVal) {
		t.Fatalf("get secret did not return plaintext value: %s", raw)
	}

	// 4. Version history read logs secret.versions.read.
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/"+sec.ID+"/versions", nil)
	if code != http.StatusOK {
		t.Fatalf("versions expected 200, got %d: %s", code, raw)
	}

	// 5. Service token reading single + bulk secrets logs obfuscated token prefix only (never raw token).
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/tokens", map[string]any{
		"name":              "GitHub Actions",
		"scopes":            []string{"secrets:read"},
		"environment_slugs": []string{"development"},
		"ttl_days":          7,
	})
	if code != http.StatusCreated {
		t.Fatalf("create token expected 201, got %d: %s", code, raw)
	}
	var tokResp struct {
		PlaintextToken string `json:"plaintext_token"`
	}
	_ = json.Unmarshal([]byte(raw), &tokResp)
	if tokResp.PlaintextToken == "" {
		t.Fatalf("expected plaintext token")
	}

	doBearerGET := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("bearer request %s failed: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if stCode, body := doBearerGET("/api/v1/projects/" + proj.ID + "/secrets/" + sec.ID); stCode != http.StatusOK || !strings.Contains(body, secretVal) {
		t.Fatalf("service token single get expected 200 with secret, got %d: %s", stCode, body)
	}
	if stCode, body := doBearerGET("/api/v1/projects/" + proj.ID + "/secrets?env=development"); stCode != http.StatusOK || !strings.Contains(body, secretVal) {
		t.Fatalf("service token bulk list expected 200 with secret, got %d: %s", stCode, body)
	}

	// 6. Inspect final audit log: verify all events, NO raw token, NO IP address, obfuscated token actor.
	code, auditRaw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/audit?project_id="+proj.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("final list audit expected 200, got %d: %s", code, auditRaw)
	}
	if strings.Contains(string(auditRaw), tokResp.PlaintextToken) {
		t.Fatalf("CRITICAL: raw service token leaked into audit log!")
	}
	if strings.Contains(string(auditRaw), secretVal) {
		t.Fatalf("CRITICAL: raw secret value leaked into audit log!")
	}
	if strings.Contains(string(auditRaw), `"ip_address"`) {
		t.Fatalf("audit response exposed ip_address field: %s", auditRaw)
	}

	var entries []struct {
		ActorType  string         `json:"actor_type"`
		ActorLabel string         `json:"actor_label"`
		Action     string         `json:"action"`
		Metadata   map[string]any `json:"metadata"`
	}
	if err := json.Unmarshal(auditRaw, &entries); err != nil {
		t.Fatalf("unmarshal audit logs: %v", err)
	}

	var sawUserReveal, sawVersionsRead, sawTokenRead, sawTokenBulk bool
	for _, e := range entries {
		switch e.Action {
		case "secret.read":
			if e.ActorType == "user" && e.ActorLabel == "owner@example.com" && e.Metadata["key"] == "DATABASE_URL" && e.Metadata["env"] == "development" && e.Metadata["reason"] == "reveal" {
				sawUserReveal = true
			}
			if e.ActorType == "service_token" && strings.HasPrefix(e.ActorLabel, "token:GitHub Actions (bn_live_") && strings.HasSuffix(e.ActorLabel, "…)") {
				sawTokenRead = true
			}
		case "secret.versions.read":
			if e.Metadata["key"] == "DATABASE_URL" && e.Metadata["env"] == "development" {
				sawVersionsRead = true
			}
		case "secret.read.bulk":
			if e.ActorType == "service_token" && e.Metadata["env"] == "development" {
				sawTokenBulk = true
			}
		}
	}
	if !sawUserReveal || !sawVersionsRead || !sawTokenRead || !sawTokenBulk {
		t.Fatalf("missing expected audit entries: userReveal=%v versionsRead=%v tokenRead=%v tokenBulk=%v\nentries=%s",
			sawUserReveal, sawVersionsRead, sawTokenRead, sawTokenBulk, auditRaw)
	}

	// 7. Verify server-side search, env/action/actor_type filters, and pagination envelope.
	code, pageRaw := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/audit?project_id="+proj.ID+"&paginated=true&page=1&limit=2", nil)
	if code != http.StatusOK {
		t.Fatalf("paginated audit expected 200, got %d: %s", code, pageRaw)
	}
	var pageResp struct {
		Items      []map[string]any `json:"items"`
		Total      int              `json:"total"`
		Page       int              `json:"page"`
		Limit      int              `json:"limit"`
		TotalPages int              `json:"total_pages"`
	}
	if err := json.Unmarshal(pageRaw, &pageResp); err != nil {
		t.Fatalf("unmarshal paginated audit: %v", err)
	}
	if len(pageResp.Items) != 2 || pageResp.Total < 6 || pageResp.TotalPages < 3 || pageResp.Page != 1 {
		t.Fatalf("unexpected pagination envelope: %+v", pageResp)
	}

	// Filter by env=development + actor_type=service_token + action=secret.read
	code, filteredRaw := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/audit?project_id="+proj.ID+"&paginated=true&env=development&actor_type=service_token&action=secret.read&q=DATABASE_URL", nil)
	if code != http.StatusOK {
		t.Fatalf("filtered audit expected 200, got %d: %s", code, filteredRaw)
	}
	if err := json.Unmarshal(filteredRaw, &pageResp); err != nil {
		t.Fatalf("unmarshal filtered audit: %v", err)
	}
	if pageResp.Total != 1 || len(pageResp.Items) != 1 {
		t.Fatalf("expected exactly 1 filtered secret.read entry for service_token, got total=%d items=%s", pageResp.Total, filteredRaw)
	}

	// Filter by non-matching env=production should return 0 items.
	code, emptyRaw := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/audit?project_id="+proj.ID+"&paginated=true&env=production", nil)
	if code != http.StatusOK {
		t.Fatalf("empty env filter expected 200, got %d: %s", code, emptyRaw)
	}
	if err := json.Unmarshal(emptyRaw, &pageResp); err != nil {
		t.Fatalf("unmarshal empty env filter: %v", err)
	}
	if pageResp.Total != 0 || len(pageResp.Items) != 0 {
		t.Fatalf("expected 0 entries for production env, got %+v", pageResp)
	}
}
