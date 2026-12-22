package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestSecretBuildRuntimeScopeAndSyncFiltering(t *testing.T) {
	st := openIsolatedAPIStore(t)
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	// Stateful mock GitLab CI/CD server storing variables per environment_scope.
	var (
		glMu   sync.Mutex
		glEnvs = map[string]bool{}
		// scope -> key -> value
		glVars = map[string]map[string]string{}
	)
	glMux := http.NewServeMux()
	glMux.HandleFunc("GET /api/v4/projects/42/environments", func(w http.ResponseWriter, r *http.Request) {
		glMu.Lock()
		defer glMu.Unlock()
		name := r.URL.Query().Get("name")
		if glEnvs[name] {
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 1, "name": name}})
			return
		}
		_, _ = w.Write([]byte(`[]`))
	})
	glMux.HandleFunc("POST /api/v4/projects/42/environments", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		glMu.Lock()
		glEnvs[body.Name] = true
		glMu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 10, "name": body.Name})
	})
	glMux.HandleFunc("GET /api/v4/projects/42/variables", func(w http.ResponseWriter, r *http.Request) {
		glMu.Lock()
		defer glMu.Unlock()
		out := []map[string]any{}
		for scope, kv := range glVars {
			for k, v := range kv {
				out = append(out, map[string]any{
					"key":               k,
					"value":             v,
					"environment_scope": scope,
				})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	glMux.HandleFunc("POST /api/v4/projects/42/variables", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Key              string `json:"key"`
			Value            string `json:"value"`
			EnvironmentScope string `json:"environment_scope"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		glMu.Lock()
		if glVars[body.EnvironmentScope] == nil {
			glVars[body.EnvironmentScope] = map[string]string{}
		}
		glVars[body.EnvironmentScope][body.Key] = body.Value
		glMu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	glMux.HandleFunc("PUT /api/v4/projects/42/variables/{key}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		var body struct {
			Value            string `json:"value"`
			EnvironmentScope string `json:"environment_scope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		scope := r.URL.Query().Get("filter[environment_scope]")
		if scope == "" {
			scope = body.EnvironmentScope
		}
		glMu.Lock()
		if glVars[scope] == nil {
			glVars[scope] = map[string]string{}
		}
		glVars[scope][key] = body.Value
		glMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	glMux.HandleFunc("DELETE /api/v4/projects/42/variables/{key}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		scope := r.URL.Query().Get("filter[environment_scope]")
		glMu.Lock()
		if glVars[scope] != nil {
			delete(glVars[scope], key)
		}
		glMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	glSrv := httptest.NewServer(glMux)
	defer glSrv.Close()

	cfg := &config.Config{
		MasterKey:      masterKey,
		DataDir:        t.TempDir(),
		CookieSecure:   false,
		AgentProxyPort: "8443",
	}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, cipher)
	syncSvc := bsync.NewService(st, cipher, vaultSvc, cfg.DataDir, true)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, syncSvc, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	owner := newTestHTTPClient(t)
	if code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]string{
		"email": "owner@example.com", "name": "Owner", "password": "OwnerPassword123!",
	}); code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", code, raw)
	}

	code, raw := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects", map[string]string{
		"name": "Scoped App",
	})
	if code != http.StatusCreated {
		t.Fatalf("create project expected 201, got %d: %s", code, raw)
	}
	var proj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &proj)

	// 1. Reject invalid usage_scope on secret upsert and import.
	if code, _ := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets", map[string]any{
		"env": "production", "key": "BAD_KEY", "value": "x", "usage_scope": "invalid",
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid secret usage_scope, got %d", code)
	}
	if code, _ := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/import", map[string]any{
		"env": "production", "format": "dotenv", "content": "A=1", "usage_scope": "invalid",
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid import usage_scope, got %d", code)
	}

	// 2. Create secrets with default (runtime), explicit runtime, build, and both scopes.
	upsert := func(key, value, scope string) struct {
		ID         string `json:"id"`
		UsageScope string `json:"usage_scope"`
	} {
		body := map[string]any{"env": "production", "key": key, "value": value}
		if scope != "" {
			body["usage_scope"] = scope
		}
		c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets", body)
		if c != http.StatusOK {
			t.Fatalf("upsert %s expected 200, got %d: %s", key, c, b)
		}
		var out struct {
			ID         string `json:"id"`
			UsageScope string `json:"usage_scope"`
		}
		_ = json.Unmarshal(b, &out)
		return out
	}

	dbSec := upsert("DATABASE_URL", "postgres://prod", "")
	if dbSec.UsageScope != "runtime" {
		t.Fatalf("default usage_scope expected runtime, got %q", dbSec.UsageScope)
	}
	sessSec := upsert("SESSION_SECRET", "super-secret", "runtime")
	if sessSec.UsageScope != "runtime" {
		t.Fatalf("explicit runtime usage_scope expected runtime, got %q", sessSec.UsageScope)
	}
	npmSec := upsert("NPM_TOKEN", "npm_v1", "build")
	if npmSec.UsageScope != "build" {
		t.Fatalf("explicit build usage_scope expected build, got %q", npmSec.UsageScope)
	}
	apiURLSec := upsert("PUBLIC_API_URL", "https://api.example.com", "both")
	if apiURLSec.UsageScope != "both" {
		t.Fatalf("explicit both usage_scope expected both, got %q", apiURLSec.UsageScope)
	}

	// Updating value without specifying usage_scope preserves "build", and rollback preserves "build".
	npmUpdated := upsert("NPM_TOKEN", "npm_v2", "")
	if npmUpdated.UsageScope != "build" {
		t.Fatalf("updating secret without usage_scope should preserve build, got %q", npmUpdated.UsageScope)
	}
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/"+npmSec.ID+"/rollback", map[string]any{"version": 1})
	if code != http.StatusOK {
		t.Fatalf("rollback expected 200, got %d: %s", code, raw)
	}
	var rolled struct {
		UsageScope string `json:"usage_scope"`
	}
	_ = json.Unmarshal(raw, &rolled)
	if rolled.UsageScope != "build" {
		t.Fatalf("rollback should preserve usage_scope=build, got %q", rolled.UsageScope)
	}

	// 3. Verify list & export ?scope= filters.
	assertListKeys := func(query string, want []string) {
		t.Helper()
		c, b := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets?env=production&include_values=false"+query, nil)
		if c != http.StatusOK {
			t.Fatalf("list %s expected 200, got %d: %s", query, c, b)
		}
		var list []struct {
			Key string `json:"key"`
		}
		_ = json.Unmarshal(b, &list)
		got := make([]string, 0, len(list))
		for _, item := range list {
			got = append(got, item.Key)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("list%s keys = %v, want %v", query, got, want)
		}
	}
	assertListKeys("", []string{"DATABASE_URL", "NPM_TOKEN", "PUBLIC_API_URL", "SESSION_SECRET"})
	assertListKeys("&scope=all", []string{"DATABASE_URL", "NPM_TOKEN", "PUBLIC_API_URL", "SESSION_SECRET"})
	assertListKeys("&scope=build", []string{"NPM_TOKEN", "PUBLIC_API_URL"})
	assertListKeys("&scope=runtime", []string{"DATABASE_URL", "PUBLIC_API_URL", "SESSION_SECRET"})

	// Export ?scope=build returns ONLY build + both.
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/export?env=production&format=json&scope=build", nil)
	if code != http.StatusOK {
		t.Fatalf("export build expected 200, got %d: %s", code, raw)
	}
	var exported map[string]string
	_ = json.Unmarshal(raw, &exported)
	if len(exported) != 2 || exported["NPM_TOKEN"] != "npm_v1" || exported["PUBLIC_API_URL"] != "https://api.example.com" {
		t.Fatalf("unexpected build export: %+v", exported)
	}

	// 4. CopySecrets preserves usage_scope across environments, and bulk import respects usage_scope.
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/copy", map[string]any{
		"source_env": "production", "target_env": "staging", "overwrite": true,
	})
	if code != http.StatusOK {
		t.Fatalf("copy secrets expected 200, got %d: %s", code, raw)
	}
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets?env=staging&include_values=false", nil)
	if code != http.StatusOK {
		t.Fatalf("list staging expected 200, got %d: %s", code, raw)
	}
	var stgSecrets []struct {
		Key        string `json:"key"`
		UsageScope string `json:"usage_scope"`
	}
	_ = json.Unmarshal(raw, &stgSecrets)
	stgScopes := map[string]string{}
	for _, s := range stgSecrets {
		stgScopes[s.Key] = s.UsageScope
	}
	if stgScopes["NPM_TOKEN"] != "build" || stgScopes["PUBLIC_API_URL"] != "both" || stgScopes["DATABASE_URL"] != "runtime" {
		t.Fatalf("copied staging scopes did not preserve usage_scope: %+v", stgScopes)
	}

	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets/import", map[string]any{
		"env": "development", "format": "dotenv", "content": "DOCKER_AUTH=abc\nBUILD_ID=42\n", "usage_scope": "build",
	})
	if code != http.StatusOK {
		t.Fatalf("import build secrets expected 200, got %d: %s", code, raw)
	}
	code, raw = doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/secrets?env=development&scope=build&include_values=false", nil)
	if code != http.StatusOK {
		t.Fatalf("list dev build secrets expected 200, got %d: %s", code, raw)
	}
	var devBuild []struct {
		Key        string `json:"key"`
		UsageScope string `json:"usage_scope"`
	}
	_ = json.Unmarshal(raw, &devBuild)
	if len(devBuild) != 2 || devBuild[0].UsageScope != "build" || devBuild[1].UsageScope != "build" {
		t.Fatalf("expected 2 imported build secrets in dev, got %+v", devBuild)
	}

	// 5. Create GitLab CI/CD connection and 3 syncs: default (all), build-only, runtime-only.
	code, raw = doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/sync/connections", map[string]any{
		"name":     "GitLab Mock",
		"provider": "gitlab_ci",
		"config": map[string]any{
			"base_url": glSrv.URL,
			"token":    "glpat-test-token",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create gitlab connection expected 201, got %d: %s", code, raw)
	}
	var conn struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &conn)

	// Invalid secret_scope on sync creation returns 400.
	if code, _ := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs", map[string]any{
		"name":          "Bad Sync",
		"env":           "production",
		"connection_id": conn.ID,
		"secret_scope":  "bogus",
		"target_config": map[string]any{"project_id": "42", "environment_scope": "prod-bad"},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sync secret_scope, got %d", code)
	}

	createSync := func(name, scope, glEnv string, deleteRemoved bool) struct {
		ID          string `json:"id"`
		SecretScope string `json:"secret_scope"`
	} {
		payload := map[string]any{
			"name":           name,
			"env":            "production",
			"folder_path":    "*",
			"connection_id":  conn.ID,
			"auto_sync":      false,
			"delete_removed": deleteRemoved,
			"target_config": map[string]any{
				"project_id":        "42",
				"environment_scope": glEnv,
			},
		}
		if scope != "" {
			payload["secret_scope"] = scope
		}
		c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs", payload)
		if c != http.StatusCreated {
			t.Fatalf("create sync %s expected 201, got %d: %s", name, c, b)
		}
		var out struct {
			ID          string `json:"id"`
			SecretScope string `json:"secret_scope"`
		}
		_ = json.Unmarshal(b, &out)
		return out
	}

	syncAll := createSync("GitLab All", "", "prod-all", true)
	if syncAll.SecretScope != "all" {
		t.Fatalf("default sync secret_scope expected 'all', got %q", syncAll.SecretScope)
	}
	syncBuild := createSync("GitLab Build Only", "build", "prod-build", true)
	if syncBuild.SecretScope != "build" {
		t.Fatalf("expected sync secret_scope 'build', got %q", syncBuild.SecretScope)
	}
	syncRuntime := createSync("GitLab Runtime Only", "runtime", "prod-runtime", true)
	if syncRuntime.SecretScope != "runtime" {
		t.Fatalf("expected sync secret_scope 'runtime', got %q", syncRuntime.SecretScope)
	}

	// Verify DiffSync respects secret_scope BEFORE pushing.
	assertDiff := func(syncID string, wantAdded, wantDeleted []string) {
		t.Helper()
		c, b := doJSON(t, owner, http.MethodGet, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+syncID+"/diff", nil)
		if c != http.StatusOK {
			t.Fatalf("diff sync %s expected 200, got %d: %s", syncID, c, b)
		}
		var res struct {
			Diff struct {
				Added   []string `json:"added"`
				Deleted []string `json:"deleted"`
			} `json:"diff"`
		}
		_ = json.Unmarshal(b, &res)
		sort.Strings(res.Diff.Added)
		sort.Strings(wantAdded)
		sort.Strings(res.Diff.Deleted)
		sort.Strings(wantDeleted)
		if strings.Join(res.Diff.Added, ",") != strings.Join(wantAdded, ",") {
			t.Fatalf("diff %s added = %v, want %v", syncID, res.Diff.Added, wantAdded)
		}
		if strings.Join(res.Diff.Deleted, ",") != strings.Join(wantDeleted, ",") {
			t.Fatalf("diff %s deleted = %v, want %v", syncID, res.Diff.Deleted, wantDeleted)
		}
	}

	assertDiff(syncAll.ID, []string{"DATABASE_URL", "NPM_TOKEN", "PUBLIC_API_URL", "SESSION_SECRET"}, nil)
	assertDiff(syncBuild.ID, []string{"NPM_TOKEN", "PUBLIC_API_URL"}, nil)
	assertDiff(syncRuntime.ID, []string{"DATABASE_URL", "PUBLIC_API_URL", "SESSION_SECRET"}, nil)

	// Run all 3 syncs and verify exact pushed key sets per GitLab environment_scope.
	for _, id := range []string{syncAll.ID, syncBuild.ID, syncRuntime.ID} {
		c, b := doJSON(t, owner, http.MethodPost, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+id+"/run", nil)
		if c != http.StatusOK {
			t.Fatalf("run sync %s expected 200, got %d: %s", id, c, b)
		}
	}

	mapKeys := func(m map[string]string) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return strings.Join(keys, ",")
	}
	glMu.Lock()
	gotAll := mapKeys(glVars["prod-all"])
	gotBuild := mapKeys(glVars["prod-build"])
	gotRuntime := mapKeys(glVars["prod-runtime"])
	glMu.Unlock()

	if gotAll != "DATABASE_URL,NPM_TOKEN,PUBLIC_API_URL,SESSION_SECRET" {
		t.Fatalf("prod-all pushed keys = %q, want all 4 keys", gotAll)
	}
	if gotBuild != "NPM_TOKEN,PUBLIC_API_URL" {
		t.Fatalf("prod-build pushed keys = %q, want ONLY build+both keys", gotBuild)
	}
	if gotRuntime != "DATABASE_URL,PUBLIC_API_URL,SESSION_SECRET" {
		t.Fatalf("prod-runtime pushed keys = %q, want ONLY runtime+both keys", gotRuntime)
	}

	// 6. Updating syncBuild from "build" -> "runtime" updates diff (adds runtime keys, removes build-only NPM_TOKEN).
	code, raw = doJSON(t, owner, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+syncBuild.ID, map[string]any{
		"name":           "GitLab Switched to Runtime",
		"env":            "production",
		"folder_path":    "*",
		"connection_id":  conn.ID,
		"secret_scope":   "runtime",
		"auto_sync":      false,
		"delete_removed": true,
		"enabled":        true,
		"target_config": map[string]any{
			"project_id":        "42",
			"environment_scope": "prod-build",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update sync secret_scope expected 200, got %d: %s", code, raw)
	}
	assertDiff(syncBuild.ID, []string{"DATABASE_URL", "SESSION_SECRET"}, []string{"NPM_TOKEN"})

	// Updating syncRuntime WITHOUT specifying secret_scope preserves "runtime".
	code, raw = doJSON(t, owner, http.MethodPatch, ts.URL+"/api/v1/projects/"+proj.ID+"/syncs/"+syncRuntime.ID, map[string]any{
		"name":           "GitLab Runtime Renamed",
		"env":            "production",
		"folder_path":    "*",
		"connection_id":  conn.ID,
		"auto_sync":      false,
		"delete_removed": true,
		"enabled":        true,
		"target_config": map[string]any{
			"project_id":        "42",
			"environment_scope": "prod-runtime",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update sync preserving secret_scope expected 200, got %d: %s", code, raw)
	}
	var updatedRuntime struct {
		SecretScope string `json:"secret_scope"`
	}
	_ = json.Unmarshal(raw, &updatedRuntime)
	if updatedRuntime.SecretScope != "runtime" {
		t.Fatalf("omitting secret_scope on PATCH should preserve 'runtime', got %q", updatedRuntime.SecretScope)
	}
}
