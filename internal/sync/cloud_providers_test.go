package sync

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestGitHubActionsProviderSealedBox(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	var putCiphertext string
	var deletedKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/actions/secrets"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"secrets": []map[string]string{{"name": "OLD_KEY"}},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/public-key"):
			_ = json.NewEncoder(w).Encode(map[string]string{
				"key_id": "key-42",
				"key":    base64.StdEncoding.EncodeToString(pub[:]),
			})
		case r.Method == http.MethodPut:
			var body struct {
				EncryptedValue string `json:"encrypted_value"`
				KeyID          string `json:"key_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.KeyID != "key-42" {
				http.Error(w, "wrong key_id", http.StatusBadRequest)
				return
			}
			putCiphertext = body.EncryptedValue
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			deletedKey = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := &GitHubActionsProvider{AllowPrivate: true}
	conn := map[string]any{"token": "ghp_test", "api_base": srv.URL}
	target := map[string]any{"owner": "acme", "repo": "api"}
	if err := p.ValidateConnection(context.Background(), conn); err != nil {
		t.Fatalf("ValidateConnection: %v", err)
	}
	remote, known, err := p.FetchRemote(context.Background(), conn, target)
	if err != nil || !known || len(remote) != 1 {
		t.Fatalf("FetchRemote: (%v, %v, %v)", remote, known, err)
	}
	diff := ComputeDiff(map[string]string{"DB_PASS": "s3cr3t-value"}, remote, true, known)
	if err := p.Push(context.Background(), conn, target, map[string]string{"DB_PASS": "s3cr3t-value"}, diff, true); err != nil {
		t.Fatalf("Push: %v", err)
	}
	ctBytes, err := base64.StdEncoding.DecodeString(putCiphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	pt, ok := box.OpenAnonymous(nil, ctBytes, pub, priv)
	if !ok || string(pt) != "s3cr3t-value" {
		t.Fatalf("SealedBox decrypt failed: ok=%v pt=%q", ok, string(pt))
	}
	if deletedKey != "OLD_KEY" {
		t.Fatalf("expected OLD_KEY deleted, got %q", deletedKey)
	}
}

func TestKubernetesProviderCreateUpdateAndFetch(t *testing.T) {
	stored := map[string]string{}
	created := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k8s-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if !created {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": stored})
		case http.MethodPut:
			if !created {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var obj struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&obj)
			stored = obj.Data
			w.WriteHeader(http.StatusOK)
		case http.MethodPost:
			var obj struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&obj)
			stored = obj.Data
			created = true
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer srv.Close()

	p := &KubernetesProvider{AllowPrivate: true}
	conn := map[string]any{"api_server": srv.URL, "bearer_token": "k8s-tok"}
	target := map[string]any{"namespace": "prod", "secret_name": "app-env"}
	if err := p.ValidateConnection(context.Background(), conn); err != nil {
		t.Fatalf("ValidateConnection: %v", err)
	}

	// First fetch returns empty map on 404
	rem, known, err := p.FetchRemote(context.Background(), conn, target)
	if err != nil || !known || len(rem) != 0 {
		t.Fatalf("initial FetchRemote: (%v, %v, %v)", rem, known, err)
	}
	// First push hits PUT 404 -> falls back to POST 201
	if err := p.Push(context.Background(), conn, target, map[string]string{"KEY": "v1"}, SecretDiff{}, false); err != nil {
		t.Fatalf("initial Push: %v", err)
	}
	// Second push updates via PUT 200
	if err := p.Push(context.Background(), conn, target, map[string]string{"KEY": "v2"}, SecretDiff{}, false); err != nil {
		t.Fatalf("update Push: %v", err)
	}
	// Fetch decodes base64 cleanly
	rem, known, err = p.FetchRemote(context.Background(), conn, target)
	if err != nil || !known || rem["KEY"] != "v2" {
		t.Fatalf("FetchRemote after update: (%v, %v, %v)", rem, known, err)
	}
}

func TestCloudProviderValidation(t *testing.T) {
	cf := &CloudflareWorkersProvider{}
	if err := cf.ValidateConnection(context.Background(), map[string]any{"api_token": "t", "account_id": "a"}); err != nil {
		t.Fatalf("cf valid failed: %v", err)
	}
	if err := cf.ValidateConnection(context.Background(), map[string]any{}); err == nil {
		t.Fatalf("cf invalid expected error")
	}

	vc := &VercelProvider{}
	if err := vc.ValidateConnection(context.Background(), map[string]any{"token": "v"}); err != nil {
		t.Fatalf("vercel valid failed: %v", err)
	}
	if err := vc.ValidateConnection(context.Background(), map[string]any{}); err == nil {
		t.Fatalf("vercel invalid expected error")
	}
}
