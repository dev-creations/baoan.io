package sync

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComputeDiff(t *testing.T) {
	src := map[string]string{"A": "1", "B": "2-new", "C": "3"}
	rem := map[string]string{"A": "1", "B": "2-old", "D": "4"}

	d := ComputeDiff(src, rem, true, true)
	if len(d.Added) != 1 || d.Added[0] != "C" {
		t.Fatalf("expected C added, got %v", d.Added)
	}
	if len(d.Updated) != 1 || d.Updated[0] != "B" {
		t.Fatalf("expected B updated, got %v", d.Updated)
	}
	if len(d.Deleted) != 1 || d.Deleted[0] != "D" {
		t.Fatalf("expected D deleted, got %v", d.Deleted)
	}
	if len(d.Unchanged) != 1 || d.Unchanged[0] != "A" {
		t.Fatalf("expected A unchanged, got %v", d.Unchanged)
	}
}

func TestWebhookAndDotenvFileProviders(t *testing.T) {
	// 1. Test signed WebhookProvider
	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Baoan-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wh := &WebhookProvider{AllowPrivate: true}
	secret := "my-hmac-key"
	err := wh.Push(context.Background(),
		map[string]any{"url": srv.URL, "signing_secret": secret},
		nil,
		map[string]string{"API_KEY": "sk_test_123"},
		SecretDiff{Added: []string{"API_KEY"}},
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != expectedSig {
		t.Fatalf("signature mismatch: got %s want %s", gotSig, expectedSig)
	}

	// 1b. WebhookProvider rejects SSRF to loopback by default and rejects path_suffix traversal
	whStrict := &WebhookProvider{AllowPrivate: false}
	if err := whStrict.Push(context.Background(), map[string]any{"url": srv.URL}, nil, map[string]string{"A": "1"}, SecretDiff{}, false); err == nil {
		t.Fatal("expected strict WebhookProvider to block loopback SSRF")
	}
	if err := wh.Push(context.Background(), map[string]any{"url": srv.URL}, map[string]any{"path_suffix": "/../admin"}, map[string]string{"A": "1"}, SecretDiff{}, false); err == nil {
		t.Fatal("expected path_suffix traversal to be rejected")
	}

	// 2. Test DotenvFileProvider roundtrip inside AllowedBaseDir + per-project isolation
	tmpDir := t.TempDir()
	fp := &DotenvFileProvider{AllowedBaseDir: tmpDir}
	connCfgA := map[string]any{"base_dir": tmpDir, "_project_id": "proj-a"}
	connCfgB := map[string]any{"base_dir": tmpDir, "_project_id": "proj-b"}
	targetCfg := map[string]any{"filename": "prod.env", "format": "dotenv"}
	if err := fp.Push(context.Background(), connCfgA, targetCfg, map[string]string{"DB_PASS": "s3cr3t!", "APP_NAME": "Baoan Vault"}, SecretDiff{}, false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(tmpDir, "proj-a", "prod.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `APP_NAME="Baoan Vault"`) {
		t.Fatalf("unexpected dotenv output: %s", string(raw))
	}
	fetched, known, err := fp.FetchRemote(context.Background(), connCfgA, targetCfg)
	if err != nil || !known || fetched["DB_PASS"] != "s3cr3t!" {
		t.Fatalf("unexpected fetch remote: %v %v %v", fetched, known, err)
	}
	// Project B must NOT see Project A's file
	fetchedB, _, err := fp.FetchRemote(context.Background(), connCfgB, targetCfg)
	if err != nil || len(fetchedB) != 0 {
		t.Fatalf("project isolation violated: project B saw %v (err=%v)", fetchedB, err)
	}
	// Escaping AllowedBaseDir or writing via symlink must be rejected
	if err := fp.ValidateConnection(context.Background(), map[string]any{"base_dir": "/etc", "_project_id": "proj-a"}); err == nil {
		t.Fatal("expected base_dir outside AllowedBaseDir to be rejected")
	}
	if err := fp.ValidateConnection(context.Background(), map[string]any{"base_dir": "../outside", "_project_id": "proj-a"}); err == nil {
		t.Fatal("expected relative traversal base_dir to be rejected")
	}
	symlinkFile := filepath.Join(tmpDir, "proj-a", "evil.env")
	if err := os.Symlink("/etc/hosts", symlinkFile); err == nil {
		if _, _, err := fp.FetchRemote(context.Background(), connCfgA, map[string]any{"filename": "evil.env"}); err == nil {
			t.Fatal("expected symlink target file to be rejected")
		}
	}
}

func TestCoolifyProviderLifecycle(t *testing.T) {
	var bulkCalled, deleteCalled, restartCalled bool
	var gotAuth string
	var gotMultiline bool

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/applications/app-123/envs", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"uuid":"env-1","key":"OLD_KEY","value":"stale","is_preview":false},
			{"uuid":"env-2","key":"DATABASE_URL","value":"old-db","is_preview":false},
			{"uuid":"env-3","key":"PREVIEW_ONLY","value":"p","is_preview":true}
		]`))
	})
	mux.HandleFunc("PATCH /api/v1/applications/app-123/envs/bulk", func(w http.ResponseWriter, r *http.Request) {
		bulkCalled = true
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"is_multiline":true`) {
			gotMultiline = true
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"message":"ok"}`))
	})
	mux.HandleFunc("DELETE /api/v1/applications/app-123/envs/env-1", func(w http.ResponseWriter, r *http.Request) {
		deleteCalled = true
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /api/v1/applications/app-123/restart", func(w http.ResponseWriter, r *http.Request) {
		restartCalled = true
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cp := &CoolifyProvider{AllowPrivate: true}
	if _, err := cp.resourcePath(map[string]any{"resource_type": "application", "resource_uuid": "../../servers"}); err == nil {
		t.Fatal("expected Coolify resource_uuid path traversal to be rejected")
	}
	connCfg := map[string]any{"base_url": srv.URL, "api_token": "coolify-secret-tok"}
	targetCfg := map[string]any{
		"resource_type":      "application",
		"resource_uuid":      "app-123",
		"is_preview":         "false",
		"restart_after_sync": "true",
	}

	remote, known, err := cp.FetchRemote(context.Background(), connCfg, targetCfg)
	if err != nil || !known {
		t.Fatalf("fetch remote failed: %v", err)
	}
	if gotAuth != "Bearer coolify-secret-tok" {
		t.Fatalf("unexpected auth header: %s", gotAuth)
	}
	if _, hasPreview := remote["PREVIEW_ONLY"]; hasPreview {
		t.Fatal("preview env should be filtered out when is_preview=false")
	}
	if remote["OLD_KEY"] != "stale" {
		t.Fatalf("expected OLD_KEY in remote map, got %v", remote)
	}

	source := map[string]string{
		"DATABASE_URL": "postgres://new",
		"PRIVATE_KEY":  "line1\nline2",
	}
	diff := ComputeDiff(source, remote, true, known)
	if err := cp.Push(context.Background(), connCfg, targetCfg, source, diff, true); err != nil {
		t.Fatalf("coolify push failed: %v", err)
	}
	if !bulkCalled || !deleteCalled || !restartCalled || !gotMultiline {
		t.Fatalf("expected bulk=%v delete=%v restart=%v multiline=%v to all be true", bulkCalled, deleteCalled, restartCalled, gotMultiline)
	}
}
