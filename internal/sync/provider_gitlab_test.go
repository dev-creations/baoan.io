package sync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitLabCIProviderValidationAndMasking(t *testing.T) {
	p := &GitLabCIProvider{AllowPrivate: true}

	if err := p.ValidateConnection(context.Background(), map[string]any{}); err == nil {
		t.Fatal("expected error for missing GitLab token")
	}
	if err := p.ValidateConnection(context.Background(), map[string]any{"token": "glpat-123", "base_url": "ftp://gitlab.example.com"}); err == nil {
		t.Fatal("expected error for non-http base_url")
	}
	if err := p.ValidateConnection(context.Background(), map[string]any{"token": "glpat-123", "base_url": "https://gitlab.internal.corp"}); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	// Target validation: environment_scope is mandatory and must be a concrete environment (never wildcard).
	badTargets := []map[string]any{
		{},
		{"project_id": "12345"},
		{"project_id": "12345", "environment_scope": ""},
		{"project_id": "12345", "environment_scope": "*"},
		{"project_id": "12345", "environment_scope": "review/*"},
		{"project_id": "acme/../../etc", "environment_scope": "production"},
	}
	for _, tc := range badTargets {
		if err := p.ValidateTarget(tc); err == nil {
			t.Fatalf("expected target validation error for %+v", tc)
		}
	}
	if err := p.ValidateTarget(map[string]any{"project_id": "acme-org/backend-api", "environment_scope": "production"}); err != nil {
		t.Fatalf("expected valid target, got %v", err)
	}

	// Masking helper checks
	if !resolveGitLabMasked("auto", "super_secret_token_1234") {
		t.Fatal("expected strong single-line secret to be auto-masked")
	}
	if resolveGitLabMasked("auto", "short") {
		t.Fatal("expected <8 char value not to be auto-masked")
	}
	if resolveGitLabMasked("auto", "value with spaces 1234") {
		t.Fatal("expected value with spaces not to be auto-masked")
	}
	if !resolveGitLabMasked("true", "short") {
		t.Fatal("expected explicit true mode to force masked=true")
	}
	if resolveGitLabMasked("false", "super_secret_token_1234") {
		t.Fatal("expected explicit false mode to force masked=false")
	}
}

func TestGitLabCIProviderAutoCreatesEnvironmentAndSyncsScopedVariables(t *testing.T) {
	type glVar struct {
		Key              string `json:"key"`
		Value            string `json:"value"`
		EnvironmentScope string `json:"environment_scope"`
		Protected        bool   `json:"protected"`
		Masked           bool   `json:"masked"`
		Raw              bool   `json:"raw"`
	}

	environments := map[string]bool{
		"production": true, // staging does NOT exist initially
	}
	envCreateCalls := 0

	// Seed variables across multiple environments & pages
	vars := []glVar{
		{Key: "SHARED_KEY", Value: "prod-val", EnvironmentScope: "production"},
		{Key: "STALE_KEY", Value: "old-staging", EnvironmentScope: "staging"},
		{Key: "UPDATE_ME", Value: "v1-secret-val", EnvironmentScope: "staging"},
		{Key: "UNCHANGED_KEY", Value: "same-secret-val", EnvironmentScope: "staging"},
		{Key: "GLOBAL_KEY", Value: "wildcard-val", EnvironmentScope: "*"},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Ensure project path "acme/api" was URL-encoded cleanly.
		if !strings.HasPrefix(r.URL.RawPath, "/api/v4/projects/acme%2Fapi/") &&
			!strings.HasPrefix(r.URL.Path, "/api/v4/projects/acme/api/") {
			http.Error(w, "wrong project path: "+r.URL.RawPath+" / "+r.URL.Path, http.StatusNotFound)
			return
		}

		// Environments endpoints
		if strings.HasSuffix(r.URL.Path, "/environments") {
			switch r.Method {
			case http.MethodGet:
				name := r.URL.Query().Get("name")
				out := []map[string]any{}
				if environments[name] {
					out = append(out, map[string]any{"id": 42, "name": name, "state": "available"})
				}
				_ = json.NewEncoder(w).Encode(out)
				return
			case http.MethodPost:
				var req struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				environments[req.Name] = true
				envCreateCalls++
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 99, "name": req.Name, "state": "available"})
				return
			}
		}

		// Variables list (paginated: page 1 returns first 2, page 2 returns remainder)
		if strings.HasSuffix(r.URL.Path, "/variables") && r.Method == http.MethodGet {
			page := r.URL.Query().Get("page")
			if page == "" || page == "1" {
				w.Header().Set("X-Next-Page", "2")
				_ = json.NewEncoder(w).Encode(vars[:2])
				return
			}
			_ = json.NewEncoder(w).Encode(vars[2:])
			return
		}

		// Create variable
		if strings.HasSuffix(r.URL.Path, "/variables") && r.Method == http.MethodPost {
			var req glVar
			_ = json.NewDecoder(r.Body).Decode(&req)
			vars = append(vars, req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(req)
			return
		}

		// Update / Delete single variable (must carry filter[environment_scope]=staging)
		if strings.Contains(r.URL.Path, "/variables/") {
			scope := r.URL.Query().Get("filter[environment_scope]")
			if scope != "staging" {
				http.Error(w, "missing or wrong filter[environment_scope]: "+scope, http.StatusConflict)
				return
			}
			parts := strings.Split(r.URL.Path, "/variables/")
			key := parts[len(parts)-1]

			switch r.Method {
			case http.MethodPut:
				var req glVar
				_ = json.NewDecoder(r.Body).Decode(&req)
				for i := range vars {
					if vars[i].Key == key && vars[i].EnvironmentScope == scope {
						vars[i].Value = req.Value
						vars[i].Masked = req.Masked
						vars[i].Protected = req.Protected
						vars[i].Raw = req.Raw
						_ = json.NewEncoder(w).Encode(vars[i])
						return
					}
				}
				http.NotFound(w, r)
				return
			case http.MethodDelete:
				kept := make([]glVar, 0, len(vars))
				for _, v := range vars {
					if v.Key == key && v.EnvironmentScope == scope {
						continue
					}
					kept = append(kept, v)
				}
				vars = kept
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		http.NotFound(w, r)
	}))
	defer srv.Close()

	p := &GitLabCIProvider{AllowPrivate: true}
	connCfg := map[string]any{
		"base_url": srv.URL,
		"token":    "glpat-test-token",
	}
	targetCfg := map[string]any{
		"project_id":        "acme/api",
		"environment_scope": "staging",
		"masked":            "auto",
		"protected":         "true",
		"raw":               "true",
	}

	// 1. FetchRemote should paginate and return ONLY staging variables (ignoring production & *).
	remote, known, err := p.FetchRemote(context.Background(), connCfg, targetCfg)
	if err != nil || !known {
		t.Fatalf("FetchRemote failed: known=%v err=%v", known, err)
	}
	if len(remote) != 3 || remote["STALE_KEY"] != "old-staging" || remote["UPDATE_ME"] != "v1-secret-val" || remote["UNCHANGED_KEY"] != "same-secret-val" {
		t.Fatalf("unexpected staging remote map: %+v", remote)
	}
	if _, leaked := remote["SHARED_KEY"]; leaked {
		t.Fatalf("FetchRemote leaked production variable into staging scope")
	}

	// 2. Push should auto-create the missing "staging" environment and apply add/update/delete strictly in staging.
	source := map[string]string{
		"UPDATE_ME":     "v2-new-secret-999",
		"UNCHANGED_KEY": "same-secret-val",
		"NEW_KEY":       "brand_new_secret_1234",
		"SHORT_KEY":     "abc",
	}
	diff := ComputeDiff(source, remote, true, known)
	if err := p.Push(context.Background(), connCfg, targetCfg, source, diff, true); err != nil {
		t.Fatalf("Push failed: %v", err)
	}

	if envCreateCalls != 1 || !environments["staging"] {
		t.Fatalf("expected staging environment to be auto-created once, calls=%d exists=%v", envCreateCalls, environments["staging"])
	}

	// Verify resulting GitLab state
	byScopeKey := map[string]glVar{}
	for _, v := range vars {
		byScopeKey[v.EnvironmentScope+"::"+v.Key] = v
	}
	if byScopeKey["production::SHARED_KEY"].Value != "prod-val" {
		t.Fatalf("production variable was unexpectedly modified: %+v", byScopeKey["production::SHARED_KEY"])
	}
	if byScopeKey["*::GLOBAL_KEY"].Value != "wildcard-val" {
		t.Fatalf("wildcard variable was unexpectedly modified: %+v", byScopeKey["*::GLOBAL_KEY"])
	}
	if _, stillThere := byScopeKey["staging::STALE_KEY"]; stillThere {
		t.Fatal("expected STALE_KEY in staging to be deleted")
	}
	if got := byScopeKey["staging::UPDATE_ME"]; got.Value != "v2-new-secret-999" || !got.Masked || !got.Protected || !got.Raw {
		t.Fatalf("unexpected updated variable: %+v", got)
	}
	if got := byScopeKey["staging::NEW_KEY"]; got.Value != "brand_new_secret_1234" || !got.Masked || !got.Raw {
		t.Fatalf("unexpected newly created masked variable: %+v", got)
	}
	if got := byScopeKey["staging::SHORT_KEY"]; got.Value != "abc" || got.Masked {
		t.Fatalf("expected short value not to be auto-masked: %+v", got)
	}

	// 3. Second Push when staging already exists must NOT call POST /environments again.
	remote2, known2, err := p.FetchRemote(context.Background(), connCfg, targetCfg)
	if err != nil || !known2 {
		t.Fatalf("second FetchRemote failed: %v", err)
	}
	diff2 := ComputeDiff(source, remote2, true, known2)
	if len(diff2.Added) != 0 || len(diff2.Updated) != 0 || len(diff2.Deleted) != 0 {
		t.Fatalf("expected clean zero-diff on second run, got %+v", diff2)
	}
	if err := p.Push(context.Background(), connCfg, targetCfg, source, diff2, true); err != nil {
		t.Fatalf("second Push failed: %v", err)
	}
	if envCreateCalls != 1 {
		t.Fatalf("expected no duplicate environment creation, got %d calls", envCreateCalls)
	}
}
