package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestGlobalDefaultEnvironmentsAndProjectCreation(t *testing.T) {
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
	member := newTestHTTPClient(t)

	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "member@example.com", "name": "Member", "password": "MemberPassword123!", "role": "member",
	}); code != http.StatusCreated {
		t.Fatalf("create member expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, member, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "member@example.com", "password": "MemberPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("member login expected 200, got %d: %s", code, raw)
	}

	// 1. Default global settings start with Development, Staging, Production.
	code, raw := doJSON(t, member, http.MethodGet, ts.URL+"/api/v1/settings/global", nil)
	if code != http.StatusOK {
		t.Fatalf("member get global settings expected 200, got %d: %s", code, raw)
	}
	var gs struct {
		DefaultEnvironments []struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		} `json:"default_environments"`
	}
	if err := json.Unmarshal(raw, &gs); err != nil {
		t.Fatalf("unmarshal global settings: %v", err)
	}
	if len(gs.DefaultEnvironments) != 3 || gs.DefaultEnvironments[0].Slug != "development" || gs.DefaultEnvironments[2].Slug != "production" {
		t.Fatalf("unexpected initial default environments: %+v", gs.DefaultEnvironments)
	}

	// 2. Non-admin member cannot update global settings (403).
	if code, _ := doJSON(t, member, http.MethodPut, ts.URL+"/api/v1/settings/global", map[string]any{
		"default_environments": []map[string]string{{"name": "Local"}},
	}); code != http.StatusForbidden {
		t.Fatalf("member updating global settings expected 403, got %d", code)
	}

	// 3. Invalid inputs (empty list or duplicate slugs) return 400.
	if code, _ := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/global", map[string]any{
		"default_environments": []map[string]string{},
	}); code != http.StatusBadRequest {
		t.Fatalf("empty default_environments expected 400, got %d", code)
	}
	if code, _ := doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/global", map[string]any{
		"default_environments": []map[string]string{
			{"name": "QA", "slug": "qa"},
			{"name": "QA Copy", "slug": "qa"},
		},
	}); code != http.StatusBadRequest {
		t.Fatalf("duplicate slugs expected 400, got %d", code)
	}

	// 4. Create an existing project BEFORE changing defaults.
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{"name": "Before Change"})
	if code != http.StatusCreated {
		t.Fatalf("create project 1 expected 201, got %d: %s", code, raw)
	}
	var p1 struct {
		ID           string `json:"id"`
		Environments []struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		} `json:"environments"`
	}
	_ = json.Unmarshal(raw, &p1)
	if len(p1.Environments) != 3 {
		t.Fatalf("expected 3 envs on p1, got %+v", p1.Environments)
	}

	// 5. Owner customizes default project environments to [Local, QA, Preview, Prod].
	code, raw = doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/settings/global", map[string]any{
		"default_environments": []map[string]string{
			{"name": "Local"},
			{"name": "QA"},
			{"name": "Preview", "slug": "preview-env"},
			{"name": "Production", "slug": "prod"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update global settings expected 200, got %d: %s", code, raw)
	}

	// 6. Newly created project MUST inherit the exact configured default environments in order.
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{"name": "After Change"})
	if code != http.StatusCreated {
		t.Fatalf("create project 2 expected 201, got %d: %s", code, raw)
	}
	var p2 struct {
		ID           string `json:"id"`
		Environments []struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		} `json:"environments"`
	}
	_ = json.Unmarshal(raw, &p2)
	wantSlugs := []string{"local", "qa", "preview-env", "prod"}
	if len(p2.Environments) != len(wantSlugs) {
		t.Fatalf("expected %d envs on p2, got %+v", len(wantSlugs), p2.Environments)
	}
	for i, slug := range wantSlugs {
		if p2.Environments[i].Slug != slug {
			t.Fatalf("env[%d] expected slug %q, got %q", i, slug, p2.Environments[i].Slug)
		}
	}
}
