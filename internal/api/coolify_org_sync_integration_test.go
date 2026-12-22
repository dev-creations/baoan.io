package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dev-creations/baoan.io/internal/api"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
)

func TestCoolifyOrgConnectionMultiEnvSyncAndRotation(t *testing.T) {
	st := openIsolatedAPIStore(t)
	oldKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate old master key: %v", err)
	}
	oldCipher, err := crypto.NewCipher(oldKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	// Mock Coolify v4 API server tracking every application/service push, delete, and restart.
	type pushRecord struct {
		Path   string
		Values map[string]string
	}
	var (
		mu       sync.Mutex
		pushes   []pushRecord
		deletes  []string
		restarts []string
	)
	coolifyMux := http.NewServeMux()
	coolifyMux.HandleFunc("GET /api/v1/applications/app-stg-1/envs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer team-coolify-token-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[{"uuid":"e1","key":"API_KEY","value":"old-stg","is_preview":false}]`))
	})
	coolifyMux.HandleFunc("GET /api/v1/services/svc-stg-worker/envs", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	coolifyMux.HandleFunc("GET /api/v1/applications/app-prod-1/envs", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"uuid":"p1","key":"STALE_PROD","value":"remove-me","is_preview":false},
			{"uuid":"p2","key":"PREVIEW_VAR","value":"keep-me","is_preview":true}
		]`))
	})
	coolifyMux.HandleFunc("GET /api/v1/applications/legacy-app-99/envs", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	recordBulk := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer team-coolify-token-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Data []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		vals := map[string]string{}
		for _, item := range payload.Data {
			vals[item.Key] = item.Value
		}
		mu.Lock()
		pushes = append(pushes, pushRecord{Path: r.URL.Path, Values: vals})
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
	coolifyMux.HandleFunc("PATCH /api/v1/applications/app-stg-1/envs/bulk", recordBulk)
	coolifyMux.HandleFunc("PATCH /api/v1/services/svc-stg-worker/envs/bulk", recordBulk)
	coolifyMux.HandleFunc("PATCH /api/v1/applications/app-prod-1/envs/bulk", recordBulk)
	coolifyMux.HandleFunc("PATCH /api/v1/applications/legacy-app-99/envs/bulk", recordBulk)
	coolifyMux.HandleFunc("DELETE /api/v1/applications/app-prod-1/envs/p1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deletes = append(deletes, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	recordRestart := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		restarts = append(restarts, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
	coolifyMux.HandleFunc("POST /api/v1/applications/app-stg-1/restart", recordRestart)
	coolifyMux.HandleFunc("POST /api/v1/services/svc-stg-worker/restart", recordRestart)
	coolifyMux.HandleFunc("POST /api/v1/applications/app-prod-1/restart", recordRestart)

	coolifySrv := httptest.NewServer(coolifyMux)
	defer coolifySrv.Close()

	cfg := &config.Config{
		MasterKey:      oldKey,
		DataDir:        t.TempDir(),
		CookieSecure:   false,
		AgentProxyPort: "8443",
	}
	authSvc := auth.NewService(st, cfg)
	vaultSvc := vault.NewService(st, oldCipher)
	syncSvc := bsync.NewService(st, oldCipher, vaultSvc, cfg.DataDir, true)
	srv := api.NewServer(cfg, st, authSvc, vaultSvc, syncSvc, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Bootstrap org owner and create a project-scoped admin user (non-org-admin)
	ownerClient := newTestHTTPClient(t)
	code, raw := doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/auth/setup", map[string]any{
		"email":    "owner@example.com",
		"name":     "Org Owner",
		"password": "owner-password-123",
	})
	if code != http.StatusCreated {
		t.Fatalf("setup owner: status=%d body=%s", code, raw)
	}

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/users", map[string]any{
		"email":    "projadmin@example.com",
		"name":     "Project Admin",
		"password": "projadmin-password-123",
		"role":     "member",
	})
	if code != http.StatusCreated {
		t.Fatalf("create project admin user: status=%d body=%s", code, raw)
	}
	var projAdminUser store.User
	_ = json.Unmarshal(raw, &projAdminUser)

	// Create two projects: alpha (assigned to projAdmin as admin) and beta (unassigned)
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]any{"name": "Alpha"})
	if code != http.StatusCreated {
		t.Fatalf("create alpha: status=%d body=%s", code, raw)
	}
	var alpha store.Project
	_ = json.Unmarshal(raw, &alpha)

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects", map[string]any{"name": "Beta"})
	if code != http.StatusCreated {
		t.Fatalf("create beta: status=%d body=%s", code, raw)
	}
	var beta store.Project
	_ = json.Unmarshal(raw, &beta)

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/members", map[string]any{
		"user_id": projAdminUser.ID,
		"role":    "admin",
	})
	if code != http.StatusOK {
		t.Fatalf("assign projAdmin to alpha: status=%d body=%s", code, raw)
	}

	// Sign in as projAdmin
	projAdminClient := newTestHTTPClient(t)
	code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]any{
		"email":    "projadmin@example.com",
		"password": "projadmin-password-123",
	})
	if code != http.StatusOK {
		t.Fatalf("login projAdmin: status=%d body=%s", code, raw)
	}

	// 2. Org owner creates an org-wide Coolify connection; also creates a private Beta connection
	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/sync/connections", map[string]any{
		"name":     "Coolify Main Team",
		"provider": "coolify",
		"config": map[string]any{
			"base_url":  coolifySrv.URL,
			"api_token": "team-coolify-token-secret",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create org coolify conn: status=%d body=%s", code, raw)
	}
	var orgConn store.SyncConnection
	_ = json.Unmarshal(raw, &orgConn)
	if orgConn.Scope != "organization" || orgConn.ProjectID != "" {
		t.Fatalf("expected organization scope with empty project_id, got scope=%q project_id=%q", orgConn.Scope, orgConn.ProjectID)
	}

	code, raw = doJSON(t, ownerClient, http.MethodPost, ts.URL+"/api/v1/projects/"+beta.ID+"/sync/connections", map[string]any{
		"name":     "Beta Private Coolify",
		"provider": "coolify",
		"config": map[string]any{
			"base_url":  coolifySrv.URL,
			"api_token": "beta-private-token",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create beta private conn: status=%d body=%s", code, raw)
	}
	var betaPrivateConn store.SyncConnection
	_ = json.Unmarshal(raw, &betaPrivateConn)

	// 3. RBAC enforcement for non-org-admin project admin
	if code, _ = doJSON(t, projAdminClient, http.MethodGet, ts.URL+"/api/v1/sync/connections", nil); code != http.StatusForbidden {
		t.Fatalf("expected non-org-admin GET /api/v1/sync/connections to be 403, got %d", code)
	}
	if code, _ = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/sync/connections", map[string]any{
		"name": "Sneaky", "provider": "coolify", "config": map[string]any{"base_url": coolifySrv.URL, "api_token": "x"},
	}); code != http.StatusForbidden {
		t.Fatalf("expected non-org-admin POST /api/v1/sync/connections to be 403, got %d", code)
	}
	if code, _ = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/sync/connections", map[string]any{
		"name": "Sneaky Org", "provider": "coolify", "scope": "organization",
		"config": map[string]any{"base_url": coolifySrv.URL, "api_token": "x"},
	}); code != http.StatusForbidden {
		t.Fatalf("expected non-org-admin project-route org connection creation to be 403, got %d", code)
	}
	if code, _ = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/sync/connections/"+orgConn.ID, map[string]any{
		"name": "Hijacked",
	}); code != http.StatusBadRequest {
		t.Fatalf("expected project route PATCH on org connection to be rejected (400), got %d", code)
	}
	if code, _ = doJSON(t, projAdminClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+alpha.ID+"/sync/connections/"+orgConn.ID, nil); code != http.StatusNotFound {
		t.Fatalf("expected project route DELETE on org connection to be rejected (404), got %d", code)
	}
	// projAdmin CAN list connections in Alpha and sees the org connection (redacted!)
	code, raw = doJSON(t, projAdminClient, http.MethodGet, ts.URL+"/api/v1/projects/"+alpha.ID+"/sync/connections", nil)
	if code != http.StatusOK {
		t.Fatalf("list alpha connections: status=%d body=%s", code, raw)
	}
	if strings.Contains(string(raw), "team-coolify-token-secret") {
		t.Fatalf("plaintext API token leaked in connection list response: %s", raw)
	}
	var listedConns []store.SyncConnection
	_ = json.Unmarshal(raw, &listedConns)
	if len(listedConns) != 1 || listedConns[0].ID != orgConn.ID || listedConns[0].Scope != "organization" {
		t.Fatalf("expected only org connection in alpha list, got %+v", listedConns)
	}
	// Cross-project isolation: Alpha CANNOT attach Beta's private connection
	if code, _ = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs", map[string]any{
		"name":          "Cross Project Theft",
		"env":           "*",
		"folder_path":   "*",
		"connection_id": betaPrivateConn.ID,
		"target_config": map[string]any{},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected cross-project private connection reference to be rejected (400), got %d", code)
	}

	// 4. Configure per-environment Coolify targets in Alpha (staging = 2 targets, production = 1 target, development = 0)
	envBySlug := map[string]store.Environment{}
	for _, e := range alpha.Environments {
		envBySlug[e.Slug] = e
	}
	// Reject traversal UUID and duplicate targets
	if code, _ = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/environments/"+envBySlug["staging"].ID, map[string]any{
		"coolify_targets": []map[string]any{{"resource_type": "application", "resource_uuid": "../../servers"}},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected path traversal resource_uuid to be rejected (400), got %d", code)
	}
	if code, _ = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/environments/"+envBySlug["staging"].ID, map[string]any{
		"coolify_targets": []map[string]any{
			{"resource_type": "application", "resource_uuid": "app-stg-1"},
			{"resource_type": "application", "resource_uuid": "app-stg-1"},
		},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected duplicate coolify target to be rejected (400), got %d", code)
	}

	code, raw = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/environments/"+envBySlug["staging"].ID, map[string]any{
		"coolify_targets": []map[string]any{
			{"label": "API", "resource_type": "application", "resource_uuid": "app-stg-1", "is_preview": false},
			{"label": "Worker", "resource_type": "service", "resource_uuid": "svc-stg-worker", "is_preview": false},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update staging coolify targets: status=%d body=%s", code, raw)
	}
	var updatedStg store.Environment
	_ = json.Unmarshal(raw, &updatedStg)
	if len(updatedStg.CoolifyTargets) != 2 || updatedStg.Name != "Staging" {
		t.Fatalf("unexpected updated staging env: %+v", updatedStg)
	}

	code, raw = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/environments/"+envBySlug["production"].ID, map[string]any{
		"coolify_targets": []map[string]any{
			{"label": "Prod API", "resource_type": "application", "resource_uuid": "app-prod-1", "is_preview": false},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update production coolify targets: status=%d body=%s", code, raw)
	}

	// Renaming an environment without passing coolify_targets must preserve configured targets
	code, raw = doJSON(t, projAdminClient, http.MethodPatch, ts.URL+"/api/v1/projects/"+alpha.ID+"/environments/"+envBySlug["production"].ID, map[string]any{
		"name": "Production EU",
	})
	if code != http.StatusOK {
		t.Fatalf("rename production env: status=%d body=%s", code, raw)
	}
	var renamedProd store.Environment
	_ = json.Unmarshal(raw, &renamedProd)
	if renamedProd.Name != "Production EU" || len(renamedProd.CoolifyTargets) != 1 {
		t.Fatalf("expected rename to preserve coolify_targets, got %+v", renamedProd)
	}

	// 5. Reject invalid '*' sync combinations (manual resource_uuid or non-Coolify provider)
	if code, _ = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs", map[string]any{
		"name":          "Invalid Wildcard Override",
		"env":           "*",
		"folder_path":   "*",
		"connection_id": orgConn.ID,
		"target_config": map[string]any{"resource_uuid": "app-prod-1"},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected wildcard sync with manual resource_uuid to fail (400), got %d", code)
	}

	// Create valid all-environments ('*') Coolify sync using the shared org connection!
	code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs", map[string]any{
		"name":           "Coolify All Envs",
		"env":            "*",
		"folder_path":    "*",
		"connection_id":  orgConn.ID,
		"target_config":  map[string]any{"restart_after_sync": "true"},
		"auto_sync":      true,
		"delete_removed": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create all-envs coolify sync: status=%d body=%s", code, raw)
	}
	var allEnvSync store.SecretSync
	_ = json.Unmarshal(raw, &allEnvSync)
	if allEnvSync.EnvironmentSlug != "*" || allEnvSync.EnvironmentID != "" {
		t.Fatalf("expected '*' sync, got slug=%q id=%q", allEnvSync.EnvironmentSlug, allEnvSync.EnvironmentID)
	}

	// Add distinct secrets to development, staging, and production
	for _, item := range []struct{ env, k, v string }{
		{"development", "DEV_ONLY", "local-dev"},
		{"staging", "API_KEY", "stg-key-v2"},
		{"staging", "STAGE_FLAG", "true"},
		{"production", "API_KEY", "prod-key-v9"},
		{"production", "DATABASE_URL", "postgres://prod-db"},
	} {
		code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/secrets", map[string]any{
			"env":         item.env,
			"folder_path": "/",
			"key":         item.k,
			"value":       item.v,
		})
		if code != http.StatusOK {
			t.Fatalf("upsert secret %s/%s: status=%d body=%s", item.env, item.k, code, raw)
		}
	}

	// 6. Verify auto-sync job queue behavior: development (0 targets) must NOT enqueue a job, while staging & production DO!
	var queuedEnvs []string
	rows, err := st.Pool.Query(context.Background(), `SELECT payload->>'env_id' FROM jobs WHERE kind = 'sync.run' ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("query jobs: %v", err)
	}
	for rows.Next() {
		var eid string
		if err := rows.Scan(&eid); err == nil {
			queuedEnvs = append(queuedEnvs, eid)
		}
	}
	rows.Close()
	for _, eid := range queuedEnvs {
		if eid == envBySlug["development"].ID {
			t.Fatalf("expected development (0 coolify targets) to NOT enqueue auto-sync jobs, got %v", queuedEnvs)
		}
	}
	if len(queuedEnvs) != 4 { // 2 staging secrets + 2 production secrets
		t.Fatalf("expected 4 auto-sync jobs (2 staging + 2 production), got %d: %v", len(queuedEnvs), queuedEnvs)
	}

	// 7. Diff preview across all configured environments
	code, raw = doJSON(t, projAdminClient, http.MethodGet, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs/"+allEnvSync.ID+"/diff", nil)
	if code != http.StatusOK {
		t.Fatalf("diff multi-env sync: status=%d body=%s", code, raw)
	}
	var diffResp struct {
		Diff        bsync.SecretDiff `json:"diff"`
		RemoteKnown bool             `json:"remote_known"`
	}
	_ = json.Unmarshal(raw, &diffResp)
	if !diffResp.RemoteKnown {
		t.Fatal("expected remote_known=true for Coolify diff")
	}
	diffStr := strings.Join(append(append(diffResp.Diff.Added, diffResp.Diff.Updated...), diffResp.Diff.Deleted...), ",")
	if !strings.Contains(diffStr, "[staging · API] API_KEY") ||
		!strings.Contains(diffStr, "[staging · Worker] STAGE_FLAG") ||
		!strings.Contains(diffStr, "[production · Prod API] DATABASE_URL") ||
		!strings.Contains(diffStr, "[production · Prod API] STALE_PROD") ||
		strings.Contains(diffStr, "DEV_ONLY") {
		t.Fatalf("unexpected multi-env diff: %+v", diffResp.Diff)
	}

	// 8. Run manual full sync across all environments
	code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs/"+allEnvSync.ID+"/run", nil)
	if code != http.StatusOK {
		t.Fatalf("run multi-env sync: status=%d body=%s", code, raw)
	}
	mu.Lock()
	gotPushes := append([]pushRecord(nil), pushes...)
	gotDeletes := append([]string(nil), deletes...)
	gotRestarts := append([]string(nil), restarts...)
	pushes, deletes, restarts = nil, nil, nil
	mu.Unlock()

	if len(gotPushes) != 3 {
		t.Fatalf("expected 3 Coolify target pushes (stg API, stg Worker, prod API), got %d: %+v", len(gotPushes), gotPushes)
	}
	byPath := map[string]map[string]string{}
	for _, p := range gotPushes {
		byPath[p.Path] = p.Values
	}
	if byPath["/api/v1/applications/app-stg-1/envs/bulk"]["API_KEY"] != "stg-key-v2" ||
		byPath["/api/v1/applications/app-stg-1/envs/bulk"]["DATABASE_URL"] != "" {
		t.Fatalf("staging API received wrong secrets: %+v", byPath["/api/v1/applications/app-stg-1/envs/bulk"])
	}
	if byPath["/api/v1/services/svc-stg-worker/envs/bulk"]["STAGE_FLAG"] != "true" {
		t.Fatalf("staging Worker service received wrong secrets: %+v", byPath["/api/v1/services/svc-stg-worker/envs/bulk"])
	}
	if byPath["/api/v1/applications/app-prod-1/envs/bulk"]["API_KEY"] != "prod-key-v9" ||
		byPath["/api/v1/applications/app-prod-1/envs/bulk"]["STAGE_FLAG"] != "" {
		t.Fatalf("production API received wrong secrets: %+v", byPath["/api/v1/applications/app-prod-1/envs/bulk"])
	}
	if len(gotDeletes) != 1 || gotDeletes[0] != "/api/v1/applications/app-prod-1/envs/p1" {
		t.Fatalf("expected stale prod key deletion, got %v", gotDeletes)
	}
	if len(gotRestarts) != 3 {
		t.Fatalf("expected 3 restarts (all pushed targets), got %v", gotRestarts)
	}

	// 9. RunSyncForEnv (auto-sync scoped to staging only) must push ONLY staging targets, NOT production!
	if _, err := syncSvc.RunSyncForEnv(context.Background(), allEnvSync.ID, "auto", envBySlug["staging"].ID); err != nil {
		t.Fatalf("RunSyncForEnv staging: %v", err)
	}
	mu.Lock()
	stgOnlyPushes := append([]pushRecord(nil), pushes...)
	pushes, deletes, restarts = nil, nil, nil
	mu.Unlock()
	if len(stgOnlyPushes) != 2 {
		t.Fatalf("expected RunSyncForEnv(staging) to push only 2 staging targets, got %d: %+v", len(stgOnlyPushes), stgOnlyPushes)
	}
	for _, p := range stgOnlyPushes {
		if strings.Contains(p.Path, "app-prod-1") {
			t.Fatalf("staging auto-sync must not push to production: %+v", p)
		}
	}

	// 10. Backward compatibility: legacy single-env sync with explicit resource_uuid override
	code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs", map[string]any{
		"name":          "Legacy Single Override",
		"env":           "production",
		"folder_path":   "*",
		"connection_id": orgConn.ID,
		"target_config": map[string]any{
			"resource_type": "application",
			"resource_uuid": "legacy-app-99",
			"is_preview":    "false",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create legacy override sync: status=%d body=%s", code, raw)
	}
	var legacySync store.SecretSync
	_ = json.Unmarshal(raw, &legacySync)
	code, raw = doJSON(t, projAdminClient, http.MethodPost, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs/"+legacySync.ID+"/run", nil)
	if code != http.StatusOK {
		t.Fatalf("run legacy override sync: status=%d body=%s", code, raw)
	}
	mu.Lock()
	legacyPushes := append([]pushRecord(nil), pushes...)
	pushes, deletes, restarts = nil, nil, nil
	mu.Unlock()
	if len(legacyPushes) != 1 || legacyPushes[0].Path != "/api/v1/applications/legacy-app-99/envs/bulk" {
		t.Fatalf("expected legacy override push to legacy-app-99, got %+v", legacyPushes)
	}

	// 11. Master-key rotation must rewrap BOTH org-wide (project_id IS NULL) and project-scoped sync_connections!
	newKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate new master key: %v", err)
	}
	newCipher, err := crypto.NewCipher(newKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	rep, err := st.RotateMasterKey(context.Background(), oldCipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey with org-wide sync connection failed: %v", err)
	}
	if rep.SyncConnectionsRewrapped != 2 {
		t.Fatalf("expected 2 sync connections rewrapped (1 org + 1 project), got %d", rep.SyncConnectionsRewrapped)
	}

	// Verify decrypted execution works under newCipher!
	rotatedVault := vault.NewService(st, newCipher)
	rotatedSync := bsync.NewService(st, newCipher, rotatedVault, cfg.DataDir, true)
	connsAfter, err := rotatedSync.ListConnections(context.Background(), "")
	if err != nil || len(connsAfter) != 1 || connsAfter[0].ConfigPreview["base_url"] != coolifySrv.URL {
		t.Fatalf("org connection list after master-key rotation failed: err=%v conns=%+v", err, connsAfter)
	}
	if _, err := rotatedSync.RunSyncForProject(context.Background(), alpha.ID, allEnvSync.ID, "manual"); err != nil {
		t.Fatalf("running org-connection Coolify sync after master-key rotation failed: %v", err)
	}

	// 12. Project sync_providers accurately advertises "coolify" only for projects with an active Coolify sync.
	code, raw = doJSON(t, ownerClient, http.MethodGet, ts.URL+"/api/v1/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("list projects expected 200, got %d: %s", code, raw)
	}
	var listedProjs []store.Project
	_ = json.Unmarshal(raw, &listedProjs)
	hasProv := func(p store.Project, want string) bool {
		for _, pr := range p.SyncProviders {
			if pr == want {
				return true
			}
		}
		return false
	}
	for _, p := range listedProjs {
		if p.ID == alpha.ID && !hasProv(p, "coolify") {
			t.Fatalf("expected alpha project sync_providers to include 'coolify', got %v", p.SyncProviders)
		}
		if p.ID == beta.ID && hasProv(p, "coolify") {
			t.Fatalf("expected beta project (no syncs) sync_providers NOT to include 'coolify', got %v", p.SyncProviders)
		}
	}
	// Deleting Alpha's Coolify syncs removes 'coolify' from alpha.sync_providers.
	for _, sid := range []string{allEnvSync.ID, legacySync.ID} {
		if c, b := doJSON(t, ownerClient, http.MethodDelete, ts.URL+"/api/v1/projects/"+alpha.ID+"/syncs/"+sid, nil); c != http.StatusOK {
			t.Fatalf("delete sync %s expected 200, got %d: %s", sid, c, b)
		}
	}
	code, raw = doJSON(t, ownerClient, http.MethodGet, ts.URL+"/api/v1/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("list projects after sync delete expected 200, got %d", code)
	}
	var listedAfter []store.Project
	_ = json.Unmarshal(raw, &listedAfter)
	for _, p := range listedAfter {
		if p.ID == alpha.ID && hasProv(p, "coolify") {
			t.Fatalf("expected alpha sync_providers to drop 'coolify' once syncs are deleted, got %v", p.SyncProviders)
		}
	}
}
