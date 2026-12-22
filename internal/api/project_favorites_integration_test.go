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

func TestProjectFavoritesPerUserAndBatchedProjectListing(t *testing.T) {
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
	anon := newTestHTTPClient(t)

	// Setup org owner and a standard member user.
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Org Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "member@example.com", "name": "Member User", "password": "MemberPassword123!", "role": "member",
	}); code != http.StatusCreated {
		t.Fatalf("create member expected 201, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, member, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "member@example.com", "password": "MemberPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("member login expected 200, got %d: %s", code, raw)
	}

	// Create 3 projects to verify batched environment loading + per-user favorites.
	createProj := func(name string) string {
		code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{"name": name})
		if code != http.StatusCreated {
			t.Fatalf("create project %s expected 201, got %d: %s", name, code, raw)
		}
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &p)
		return p.ID
	}
	p1 := createProj("Alpha Service")
	p2 := createProj("Beta API")
	p3 := createProj("Gamma Worker")

	// Grant member viewer access ONLY to p2.
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+p2+"/members", map[string]string{
		"email": "member@example.com", "role": "viewer",
	}); code != http.StatusOK {
		t.Fatalf("add member to p2 expected 200, got %d: %s", code, raw)
	}

	// Unauthenticated request is rejected with 401.
	if code, _ := doJSON(t, anon, http.MethodPut, ts.URL+"/api/v1/projects/"+p2+"/favorite", nil); code != http.StatusUnauthorized {
		t.Fatalf("anon favorite expected 401, got %d", code)
	}

	// Member cannot favorite p1 (no access -> 403 or 404 under DB-level RLS).
	if code, _ := doJSON(t, member, http.MethodPut, ts.URL+"/api/v1/projects/"+p1+"/favorite", nil); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("member favoriting inaccessible p1 expected 403 or 404, got %d", code)
	}

	// Service tokens cannot favorite projects (403).
	code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+p2+"/tokens", map[string]any{
		"name": "CI Reader", "scopes": []string{"secrets:read"}, "ttl_days": 7,
	})
	if code != http.StatusCreated {
		t.Fatalf("create token expected 201, got %d: %s", code, raw)
	}
	var tokResp struct {
		Plain string `json:"plaintext_token"`
	}
	_ = json.Unmarshal(raw, &tokResp)
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/projects/"+p2+"/favorite", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.Plain)
	resp, err := anon.Do(req)
	if err != nil {
		t.Fatalf("service token favorite request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("service token favorite expected 403, got %d", resp.StatusCode)
	}

	// Owner pins p2 (idempotent on repeat PUT).
	for i := 0; i < 2; i++ {
		code, raw = doJSON(t, owner, http.MethodPut, ts.URL+"/api/v1/projects/"+p2+"/favorite", nil)
		if code != http.StatusOK {
			t.Fatalf("owner favorite p2 attempt %d expected 200, got %d: %s", i+1, code, raw)
		}
	}

	type listedProject struct {
		ID           string `json:"id"`
		IsFavorite   bool   `json:"is_favorite"`
		Environments []struct {
			Slug string `json:"slug"`
		} `json:"environments"`
	}
	listFor := func(client *http.Client) map[string]listedProject {
		c, b := doJSON(t, client, http.MethodGet, ts.URL+"/api/v1/projects", nil)
		if c != http.StatusOK {
			t.Fatalf("list projects expected 200, got %d: %s", c, b)
		}
		var arr []listedProject
		if err := json.Unmarshal(b, &arr); err != nil {
			t.Fatalf("unmarshal projects: %v", err)
		}
		m := make(map[string]listedProject, len(arr))
		for _, item := range arr {
			m[item.ID] = item
		}
		return m
	}

	ownerProjects := listFor(owner)
	if len(ownerProjects) != 3 {
		t.Fatalf("expected 3 projects for owner, got %d", len(ownerProjects))
	}
	for _, id := range []string{p1, p2, p3} {
		if len(ownerProjects[id].Environments) != 3 {
			t.Fatalf("expected 3 batched environments for project %s, got %+v", id, ownerProjects[id].Environments)
		}
	}
	if !ownerProjects[p2].IsFavorite || ownerProjects[p1].IsFavorite || ownerProjects[p3].IsFavorite {
		t.Fatalf("unexpected owner favorite flags: p1=%v p2=%v p3=%v", ownerProjects[p1].IsFavorite, ownerProjects[p2].IsFavorite, ownerProjects[p3].IsFavorite)
	}

	// Favorites are isolated per user: member sees p2 as NOT favorited yet.
	memberProjects := listFor(member)
	if len(memberProjects) != 1 || memberProjects[p2].IsFavorite {
		t.Fatalf("member should see only p2 with is_favorite=false, got %+v", memberProjects)
	}

	// Member (viewer role) CAN favorite p2; owner un-favoriting p2 does NOT clear member's favorite.
	if code, raw := doJSON(t, member, http.MethodPut, ts.URL+"/api/v1/projects/"+p2+"/favorite", nil); code != http.StatusOK {
		t.Fatalf("member favorite p2 expected 200, got %d: %s", code, raw)
	}
	if code, raw := doJSON(t, owner, http.MethodDelete, ts.URL+"/api/v1/projects/"+p2+"/favorite", nil); code != http.StatusOK {
		t.Fatalf("owner unfavorite p2 expected 200, got %d: %s", code, raw)
	}

	if listFor(owner)[p2].IsFavorite {
		t.Fatalf("owner p2 should now be unfavorited")
	}
	if !listFor(member)[p2].IsFavorite {
		t.Fatalf("member p2 should still be favorited after owner unfavorited it")
	}
}
