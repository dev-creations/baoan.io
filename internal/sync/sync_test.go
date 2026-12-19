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

	wh := &WebhookProvider{}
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

	// 2. Test DotenvFileProvider roundtrip
	tmpDir := t.TempDir()
	fp := &DotenvFileProvider{}
	connCfg := map[string]any{"base_dir": tmpDir}
	targetCfg := map[string]any{"filename": "prod.env", "format": "dotenv"}
	if err := fp.Push(context.Background(), connCfg, targetCfg, map[string]string{"DB_PASS": "s3cr3t!", "APP_NAME": "Baoan Vault"}, SecretDiff{}, false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(tmpDir, "prod.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `APP_NAME="Baoan Vault"`) {
		t.Fatalf("unexpected dotenv output: %s", string(raw))
	}
	fetched, known, err := fp.FetchRemote(context.Background(), connCfg, targetCfg)
	if err != nil || !known || fetched["DB_PASS"] != "s3cr3t!" {
		t.Fatalf("unexpected fetch remote: %v %v %v", fetched, known, err)
	}
}
