package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIsolatedAPIStore(t *testing.T) *store.Store {
	t.Helper()
	baseURL := strings.TrimSpace(os.Getenv("BAOAN_TEST_DATABASE_URL"))
	if baseURL == "" {
		t.Skip("BAOAN_TEST_DATABASE_URL not set; skipping PostgreSQL HTTP RBAC integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("generate schema suffix: %v", err)
	}
	schema := "baoan_api_test_" + hex.EncodeToString(randBytes[:])

	adminPool, err := pgxpool.New(ctx, baseURL)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %s`, schema)); err != nil {
		adminPool.Close()
		t.Fatalf("create schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_, _ = adminPool.Exec(dropCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, schema))
		adminPool.Close()
	})

	parsed, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse BAOAN_TEST_DATABASE_URL: %v", err)
	}
	q := parsed.Query()
	q.Set("search_path", schema)
	parsed.RawQuery = q.Encode()

	st, err := store.New(ctx, parsed.String())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		st.CleanupIsolatedRLSRole(dropCtx)
		st.Close()
	})
	return st
}

func newTestHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func doJSON(t *testing.T, client *http.Client, method, endpoint string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, endpoint, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestOwnerRoleHTTPAuthorizationMatrix(t *testing.T) {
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

	ownerClient := newTestHTTPClient(t)
	orgAdminClient := newTestHTTPClient(t)
	projAdminClient := newTestHTTPClient(t)

	// 1. Initial setup creates organization owner
	code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email":    "owner@example.com",
		"name":     "Org Owner",
		"password": "OwnerPassword123!",
	})
	if code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}
	var setupResp struct {
		User store.User `json:"user"`
	}
	_ = json.Unmarshal(raw, &setupResp)
	if setupResp.User.Role != "owner" {
		t.Fatalf("expected setup user role 'owner', got %q", setupResp.User.Role)
	}
	ownerID := setupResp.User.ID

	// 2. Org owner creates org admin, project admin candidate, and developer member
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "orgadmin@example.com", "name": "Org Admin", "password": "AdminPassword123!", "role": "admin",
	})
	if code != http.StatusCreated {
		t.Fatalf("create org admin expected 201, got %d: %s", code, raw)
	}
	var orgAdmin store.User
	_ = json.Unmarshal(raw, &orgAdmin)

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "projadmin@example.com", "name": "Project Admin", "password": "ProjAdminPassword123!", "role": "member",
	})
	if code != http.StatusCreated {
		t.Fatalf("create projadmin member expected 201, got %d: %s", code, raw)
	}
	var projAdmin store.User
	_ = json.Unmarshal(raw, &projAdmin)

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "dev@example.com", "name": "Developer", "password": "DevPassword123!", "role": "member",
	})
	if code != http.StatusCreated {
		t.Fatalf("create dev member expected 201, got %d: %s", code, raw)
	}

	// Sign in org admin and project admin candidate
	if code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "orgadmin@example.com", "password": "AdminPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("orgAdmin login expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"email": "projadmin@example.com", "password": "ProjAdminPassword123!",
	}); code != http.StatusOK {
		t.Fatalf("projAdmin login expected 200, got %d: %s", code, raw)
	}

	// 3. Org admin user-management boundaries
	if code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "rogue-owner@example.com", "name": "Rogue", "password": "Password123!", "role": "owner",
	}); code != http.StatusForbidden {
		t.Fatalf("org admin creating owner expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "rogue-admin@example.com", "name": "Rogue", "password": "Password123!", "role": "admin",
	}); code != http.StatusForbidden {
		t.Fatalf("org admin creating admin expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]string{
		"email": "newmember@example.com", "name": "New Member", "password": "Password123!", "role": "member",
	}); code != http.StatusCreated {
		t.Fatalf("org admin creating member expected 201, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodPatch, ts.URL+"/api/v1/users/"+ownerID, map[string]string{"role": "member"}); code != http.StatusForbidden {
		t.Fatalf("org admin demoting owner expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodDelete, ts.URL+"/api/v1/users/"+ownerID, nil); code != http.StatusForbidden {
		t.Fatalf("org admin deleting owner expected 403, got %d: %s", code, raw)
	}

	// 4. Org owner creates project "Billing" -> automatically project owner
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{
		"name": "Billing", "description": "Billing service",
	})
	if code != http.StatusCreated {
		t.Fatalf("create project expected 201, got %d: %s", code, raw)
	}
	var billing store.Project
	_ = json.Unmarshal(raw, &billing)
	if billing.ProjectRole != "owner" {
		t.Fatalf("expected created project role 'owner', got %q", billing.ProjectRole)
	}

	// Assign projAdmin as project admin
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"email": "projadmin@example.com", "role": "admin",
	}); code != http.StatusOK {
		t.Fatalf("assign project admin expected 200, got %d: %s", code, raw)
	}

	// Last project owner cannot be demoted or removed
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"user_id": ownerID, "role": "admin",
	}); code != http.StatusBadRequest {
		t.Fatalf("demoting last project owner expected 400, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, ownerClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+billing.ID+"/members/"+ownerID, nil); code != http.StatusBadRequest {
		t.Fatalf("removing last project owner expected 400, got %d: %s", code, raw)
	}

	// 5. Project admin can manage editors/tokens, but CANNOT promote to owner, touch owner, or delete project
	if code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"email": "dev@example.com", "role": "editor",
	}); code != http.StatusOK {
		t.Fatalf("project admin adding editor expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"user_id": projAdmin.ID, "role": "owner",
	}); code != http.StatusForbidden {
		t.Fatalf("project admin self-promoting to owner expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"user_id": ownerID, "role": "viewer",
	}); code != http.StatusForbidden {
		t.Fatalf("project admin demoting owner expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+billing.ID+"/members/"+ownerID, nil); code != http.StatusForbidden {
		t.Fatalf("project admin removing owner expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+billing.ID, nil); code != http.StatusForbidden {
		t.Fatalf("project admin deleting project expected 403, got %d: %s", code, raw)
	}

	// 6. Org admin (not explicit project owner of Billing) sees project_role='admin' and CANNOT delete Billing
	code, raw = doJSON(t, orgAdminClient, http.MethodGet, ts.URL+"/api/v1/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("org admin list projects expected 200, got %d: %s", code, raw)
	}
	var listed []store.Project
	_ = json.Unmarshal(raw, &listed)
	if len(listed) != 1 || listed[0].ProjectRole != "admin" {
		t.Fatalf("expected org admin to see Billing with project_role='admin', got %+v", listed)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+billing.ID, nil); code != http.StatusForbidden {
		t.Fatalf("org admin deleting another owner's project expected 403, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"user_id": orgAdmin.ID, "role": "owner",
	}); code != http.StatusForbidden {
		t.Fatalf("org admin self-promoting to project owner expected 403, got %d: %s", code, raw)
	}

	// 7. Org admin creates their OWN project -> becomes its project owner and CAN delete it
	code, raw = doJSON(t, orgAdminClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{
		"name": "Sandbox", "description": "Owned by org admin",
	})
	if code != http.StatusCreated {
		t.Fatalf("org admin creating own project expected 201, got %d: %s", code, raw)
	}
	var sandboxProj store.Project
	_ = json.Unmarshal(raw, &sandboxProj)
	if sandboxProj.ProjectRole != "owner" {
		t.Fatalf("expected org admin's own project to have role 'owner', got %q", sandboxProj.ProjectRole)
	}
	if code, raw = doJSON(t, orgAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+sandboxProj.ID, nil); code != http.StatusOK {
		t.Fatalf("org admin deleting own project expected 200, got %d: %s", code, raw)
	}

	// 8. Org owner grants project owner to projAdmin -> projAdmin can now delete Billing
	if code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+billing.ID+"/members", map[string]string{
		"user_id": projAdmin.ID, "role": "owner",
	}); code != http.StatusOK {
		t.Fatalf("owner granting project owner expected 200, got %d: %s", code, raw)
	}
	if code, raw = doJSON(t, projAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+billing.ID, nil); code != http.StatusOK {
		t.Fatalf("promoted project owner deleting Billing expected 200, got %d: %s", code, raw)
	}

	// 9. Last org owner cannot be demoted
	if code, raw = doJSON(t, ownerClient, http.MethodPatch, ts.URL+"/api/v1/users/"+ownerID, map[string]string{"role": "admin"}); code != http.StatusBadRequest {
		t.Fatalf("demoting last org owner expected 400, got %d: %s", code, raw)
	}
}
