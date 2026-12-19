package sync

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/vault"
	"golang.org/x/crypto/nacl/box"
	"gopkg.in/yaml.v3"
)

func DefaultRegistry() map[string]Provider {
	providers := []Provider{
		&WebhookProvider{},
		&DotenvFileProvider{},
		&GitHubActionsProvider{},
		&CloudflareWorkersProvider{},
		&VercelProvider{},
		&KubernetesProvider{},
	}
	reg := make(map[string]Provider, len(providers))
	for _, p := range providers {
		reg[p.Meta().ID] = p
	}
	return reg
}

// 1. WebhookProvider — Signed HMAC-SHA256 HTTP webhook delivery (universal fallback + easy local testing).
type WebhookProvider struct{}

func (p *WebhookProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "webhook",
		Name:        "HTTP Webhook (HMAC-SHA256)",
		Description: "Push secrets to any custom HTTP endpoint signed with X-Baoan-Signature.",
		ConnectionFields: []FieldSpec{
			{Name: "url", Label: "Webhook URL", Type: "url", Required: true, Placeholder: "https://deploy.example.com/hooks/secrets"},
			{Name: "signing_secret", Label: "HMAC Signing Secret", Type: "password", Required: false, Secret: true, Placeholder: "optional-shared-secret"},
			{Name: "auth_header", Label: "Authorization Header", Type: "password", Required: false, Secret: true, Placeholder: "Bearer ..."},
		},
		TargetFields: []FieldSpec{
			{Name: "path_suffix", Label: "Optional Path Suffix", Type: "text", Required: false, Placeholder: "/prod"},
		},
		SupportsFetch: false,
	}
}

func (p *WebhookProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	u := strings.TrimSpace(strVal(cfg, "url"))
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return errors.New("webhook url must start with http:// or https://")
	}
	return nil
}

func (p *WebhookProvider) FetchRemote(_ context.Context, _, _ map[string]any) (map[string]string, bool, error) {
	return nil, false, nil
}

func (p *WebhookProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	targetURL := strings.TrimRight(strings.TrimSpace(strVal(connCfg, "url")), "/")
	if suffix := strings.TrimSpace(strVal(targetCfg, "path_suffix")); suffix != "" {
		if !strings.HasPrefix(suffix, "/") {
			suffix = "/" + suffix
		}
		targetURL += suffix
	}
	payload := map[string]any{
		"event":          "baoan.secrets.sync",
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
		"delete_removed": deleteRemoved,
		"diff":           diff,
		"secrets":        source,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Baoan-Sync/1.0")
	if authH := strings.TrimSpace(strVal(connCfg, "auth_header")); authH != "" {
		req.Header.Set("Authorization", authH)
	}
	if secret := strVal(connCfg, "signing_secret"); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		req.Header.Set("X-Baoan-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// 2. DotenvFileProvider — Atomic file sync (.env / json / yaml) for local/Docker/self-hosted servers.
type DotenvFileProvider struct{}

func (p *DotenvFileProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "dotenv_file",
		Name:        "Local / Volume File (.env / JSON / YAML)",
		Description: "Atomically sync secrets to a mounted volume or host file with 0600 permissions.",
		ConnectionFields: []FieldSpec{
			{Name: "base_dir", Label: "Base Directory", Type: "text", Required: true, Placeholder: "/data/synced"},
		},
		TargetFields: []FieldSpec{
			{Name: "filename", Label: "File Name", Type: "text", Required: true, Placeholder: "app-prod.env"},
			{Name: "format", Label: "Format (dotenv | json | yaml)", Type: "text", Required: false, Placeholder: "dotenv"},
		},
		SupportsFetch: true,
	}
}

func (p *DotenvFileProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strings.TrimSpace(strVal(cfg, "base_dir")) == "" {
		return errors.New("base_dir is required")
	}
	return nil
}

func (p *DotenvFileProvider) resolvePath(connCfg, targetCfg map[string]any) (string, error) {
	base := filepath.Clean(strings.TrimSpace(strVal(connCfg, "base_dir")))
	name := strings.TrimSpace(strVal(targetCfg, "filename"))
	if base == "" || name == "" {
		return "", errors.New("base_dir and filename are required")
	}
	full := filepath.Clean(filepath.Join(base, filepath.Base(name)))
	return full, nil
}

func (p *DotenvFileProvider) FetchRemote(_ context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	path, err := p.resolvePath(connCfg, targetCfg)
	if err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	format := strings.ToLower(strings.TrimSpace(strVal(targetCfg, "format")))
	if format == "yaml" || format == "yml" {
		m := map[string]string{}
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, false, err
		}
		return m, true, nil
	}
	m, err := vault.ParseImport(string(b), format)
	if err != nil {
		return nil, false, err
	}
	return m, true, nil
}

func (p *DotenvFileProvider) Push(_ context.Context, connCfg, targetCfg map[string]any, source map[string]string, _ SecretDiff, _ bool) error {
	path, err := p.resolvePath(connCfg, targetCfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	format := strings.ToLower(strings.TrimSpace(strVal(targetCfg, "format")))
	if format == "" {
		format = "dotenv"
	}

	keys := make([]string, 0, len(source))
	for k := range source {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var content []byte
	switch format {
	case "json":
		content, err = json.MarshalIndent(source, "", "  ")
	case "yaml", "yml":
		content, err = yaml.Marshal(source)
	default:
		var b strings.Builder
		b.WriteString("# Managed by Baoan (baoan.io) — do not edit manually\n")
		for _, k := range keys {
			v := source[k]
			if strings.ContainsAny(v, " \t\n\"'#") {
				esc := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`), "\n", `\n`)
				fmt.Fprintf(&b, "%s=\"%s\"\n", k, esc)
			} else {
				fmt.Fprintf(&b, "%s=%s\n", k, v)
			}
		}
		content = []byte(b.String())
	}
	if err != nil {
		return err
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// 3. GitHubActionsProvider — Real GitHub Actions Secrets API with libsodium SealedBox encryption.
type GitHubActionsProvider struct{}

func (p *GitHubActionsProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "github_actions",
		Name:        "GitHub Actions Secrets",
		Description: "Encrypts secrets using NaCl SealedBox and syncs directly to GitHub repository Actions secrets.",
		ConnectionFields: []FieldSpec{
			{Name: "token", Label: "GitHub PAT (repo/secrets:write)", Type: "password", Required: true, Secret: true, Placeholder: "ghp_... or github_pat_..."},
			{Name: "api_base", Label: "API Base URL (optional for GHES)", Type: "url", Required: false, Placeholder: "https://api.github.com"},
		},
		TargetFields: []FieldSpec{
			{Name: "owner", Label: "Repository Owner / Org", Type: "text", Required: true, Placeholder: "dev-creations"},
			{Name: "repo", Label: "Repository Name", Type: "text", Required: true, Placeholder: "baoan.io"},
		},
		SupportsFetch: true,
	}
}

func (p *GitHubActionsProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strings.TrimSpace(strVal(cfg, "token")) == "" {
		return errors.New("GitHub token is required")
	}
	return nil
}

func (p *GitHubActionsProvider) apiBase(cfg map[string]any) string {
	if b := strings.TrimRight(strings.TrimSpace(strVal(cfg, "api_base")), "/"); b != "" {
		return b
	}
	return "https://api.github.com"
}

func (p *GitHubActionsProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	owner := strings.TrimSpace(strVal(targetCfg, "owner"))
	repo := strings.TrimSpace(strVal(targetCfg, "repo"))
	if owner == "" || repo == "" {
		return nil, false, errors.New("owner and repo are required")
	}
	url := fmt.Sprintf("%s/repos/%s/%s/actions/secrets?per_page=100", p.apiBase(connCfg), owner, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "token"))
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, false, fmt.Errorf("github list secrets HTTP %d: %s", resp.StatusCode, string(msg))
	}
	var payload struct {
		Secrets []struct {
			Name string `json:"name"`
		} `json:"secrets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, false, err
	}
	m := make(map[string]string, len(payload.Secrets))
	for _, s := range payload.Secrets {
		m[s.Name] = "" // GitHub never returns plaintext secret values
	}
	return m, true, nil
}

func (p *GitHubActionsProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	owner := strings.TrimSpace(strVal(targetCfg, "owner"))
	repo := strings.TrimSpace(strVal(targetCfg, "repo"))
	token := strVal(connCfg, "token")
	base := p.apiBase(connCfg)
	client := &http.Client{Timeout: 15 * time.Second}

	// Fetch repo public key for NaCl SealedBox encryption
	pkURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/public-key", base, owner, repo)
	pkReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pkURL, nil)
	if err != nil {
		return err
	}
	pkReq.Header.Set("Authorization", "Bearer "+token)
	pkReq.Header.Set("Accept", "application/vnd.github+json")
	pkResp, err := client.Do(pkReq)
	if err != nil {
		return err
	}
	defer pkResp.Body.Close()
	if pkResp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(pkResp.Body, 512))
		return fmt.Errorf("github public-key HTTP %d: %s", pkResp.StatusCode, string(msg))
	}
	var pk struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if err := json.NewDecoder(pkResp.Body).Decode(&pk); err != nil {
		return err
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pk.Key)
	if err != nil || len(pubBytes) != 32 {
		return errors.New("invalid GitHub repository public key")
	}
	var recipientKey [32]byte
	copy(recipientKey[:], pubBytes)

	for k, v := range source {
		encrypted, err := box.SealAnonymous(nil, []byte(v), &recipientKey, rand.Reader)
		if err != nil {
			return fmt.Errorf("seal secret %s: %w", k, err)
		}
		body, _ := json.Marshal(map[string]string{
			"encrypted_value": base64.StdEncoding.EncodeToString(encrypted),
			"key_id":          pk.KeyID,
		})
		putURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", base, owner, repo, k)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("github put secret %s failed with HTTP %d", k, resp.StatusCode)
		}
	}

	if deleteRemoved {
		for _, k := range diff.Deleted {
			delURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", base, owner, repo, k)
			req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Accept", "application/vnd.github+json")
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
	}
	return nil
}

// 4. CloudflareWorkersProvider — Cloudflare Workers Secrets API.
type CloudflareWorkersProvider struct{}

func (p *CloudflareWorkersProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "cloudflare_workers",
		Name:        "Cloudflare Workers",
		Description: "Sync secrets to Cloudflare Workers script bindings via Cloudflare REST API.",
		ConnectionFields: []FieldSpec{
			{Name: "api_token", Label: "Cloudflare API Token", Type: "password", Required: true, Secret: true},
			{Name: "account_id", Label: "Cloudflare Account ID", Type: "text", Required: true},
		},
		TargetFields: []FieldSpec{
			{Name: "script_name", Label: "Worker Script Name", Type: "text", Required: true, Placeholder: "my-api-worker"},
		},
		SupportsFetch: true,
	}
}

func (p *CloudflareWorkersProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strVal(cfg, "api_token") == "" || strVal(cfg, "account_id") == "" {
		return errors.New("api_token and account_id are required")
	}
	return nil
}

func (p *CloudflareWorkersProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets",
		strVal(connCfg, "account_id"), strVal(targetCfg, "script_name"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "api_token"))
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("cloudflare list secrets HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Result []struct {
			Name string `json:"name"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	m := make(map[string]string, len(payload.Result))
	for _, r := range payload.Result {
		m[r.Name] = ""
	}
	return m, true, nil
}

func (p *CloudflareWorkersProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	client := &http.Client{Timeout: 15 * time.Second}
	base := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets",
		strVal(connCfg, "account_id"), strVal(targetCfg, "script_name"))
	token := strVal(connCfg, "api_token")

	for k, v := range source {
		body, _ := json.Marshal(map[string]string{"name": k, "text": v, "type": "secret_text"})
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, base, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("cloudflare put secret %s failed with HTTP %d", k, resp.StatusCode)
		}
	}
	if deleteRemoved {
		for _, k := range diff.Deleted {
			req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/"+k, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
	}
	return nil
}

// 5. VercelProvider — Vercel Project Env Vars API.
type VercelProvider struct{}

func (p *VercelProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "vercel",
		Name:        "Vercel Environment Variables",
		Description: "Upsert encrypted environment variables into any Vercel project.",
		ConnectionFields: []FieldSpec{
			{Name: "token", Label: "Vercel API Token", Type: "password", Required: true, Secret: true},
			{Name: "team_id", Label: "Team ID (optional)", Type: "text", Required: false},
		},
		TargetFields: []FieldSpec{
			{Name: "project_id", Label: "Vercel Project ID or Name", Type: "text", Required: true},
			{Name: "target_env", Label: "Target (production | preview | development)", Type: "text", Required: true, Placeholder: "production"},
		},
		SupportsFetch: false,
	}
}

func (p *VercelProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strVal(cfg, "token") == "" {
		return errors.New("Vercel token is required")
	}
	return nil
}

func (p *VercelProvider) FetchRemote(_ context.Context, _, _ map[string]any) (map[string]string, bool, error) {
	return nil, false, nil
}

func (p *VercelProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, _ SecretDiff, _ bool) error {
	projectID := strVal(targetCfg, "project_id")
	targetEnv := strVal(targetCfg, "target_env")
	if targetEnv == "" {
		targetEnv = "production"
	}
	url := fmt.Sprintf("https://api.vercel.com/v10/projects/%s/env?upsert=true", projectID)
	if team := strVal(connCfg, "team_id"); team != "" {
		url += "&teamId=" + team
	}
	items := make([]map[string]any, 0, len(source))
	for k, v := range source {
		items = append(items, map[string]any{
			"key":    k,
			"value":  v,
			"type":   "encrypted",
			"target": []string{targetEnv},
		})
	}
	body, _ := json.Marshal(items)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "token"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("vercel upsert HTTP %d: %s", resp.StatusCode, string(msg))
	}
	return nil
}

// 6. KubernetesProvider — Syncs directly to Kubernetes Secret objects via K8s REST API.
type KubernetesProvider struct{}

func (p *KubernetesProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "kubernetes",
		Name:        "Kubernetes Secret",
		Description: "Creates or updates a native Kubernetes Secret in any namespace via the K8s API.",
		ConnectionFields: []FieldSpec{
			{Name: "api_server", Label: "Kubernetes API Server URL", Type: "url", Required: true, Placeholder: "https://kubernetes.default.svc"},
			{Name: "bearer_token", Label: "ServiceAccount Token", Type: "password", Required: true, Secret: true},
			{Name: "insecure_skip_verify", Label: "Skip TLS Verify (true/false)", Type: "text", Required: false, Placeholder: "false"},
		},
		TargetFields: []FieldSpec{
			{Name: "namespace", Label: "Namespace", Type: "text", Required: true, Placeholder: "default"},
			{Name: "secret_name", Label: "K8s Secret Name", Type: "text", Required: true, Placeholder: "app-secrets"},
		},
		SupportsFetch: true,
	}
}

func (p *KubernetesProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strVal(cfg, "api_server") == "" || strVal(cfg, "bearer_token") == "" {
		return errors.New("api_server and bearer_token are required")
	}
	return nil
}

func (p *KubernetesProvider) client(cfg map[string]any) *http.Client {
	skip := strings.EqualFold(strVal(cfg, "insecure_skip_verify"), "true")
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: skip}, //nolint:gosec
		},
	}
}

func (p *KubernetesProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s",
		strings.TrimRight(strVal(connCfg, "api_server"), "/"),
		strVal(targetCfg, "namespace"),
		strVal(targetCfg, "secret_name"),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "bearer_token"))
	resp, err := p.client(connCfg).Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return map[string]string{}, true, nil
	}
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("k8s get secret HTTP %d", resp.StatusCode)
	}
	var obj struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil {
		return nil, false, err
	}
	out := make(map[string]string, len(obj.Data))
	for k, b64 := range obj.Data {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err == nil {
			out[k] = string(raw)
		}
	}
	return out, true, nil
}

func (p *KubernetesProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, _ SecretDiff, _ bool) error {
	ns := strVal(targetCfg, "namespace")
	name := strVal(targetCfg, "secret_name")
	base := strings.TrimRight(strVal(connCfg, "api_server"), "/")
	token := strVal(connCfg, "bearer_token")

	b64Data := make(map[string]string, len(source))
	for k, v := range source {
		b64Data[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	manifest := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"type":       "Opaque",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    map[string]string{"app.kubernetes.io/managed-by": "baoan"},
		},
		"data": b64Data,
	}
	body, _ := json.Marshal(manifest)
	client := p.client(connCfg)

	// Try PUT first; if 404, POST to create
	putURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", base, ns, name)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		postURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", base, ns)
		creq, _ := http.NewRequestWithContext(ctx, http.MethodPost, postURL, bytes.NewReader(body))
		creq.Header.Set("Authorization", "Bearer "+token)
		creq.Header.Set("Content-Type", "application/json")
		cresp, err := client.Do(creq)
		if err != nil {
			return err
		}
		defer cresp.Body.Close()
		if cresp.StatusCode >= 300 {
			return fmt.Errorf("k8s create secret HTTP %d", cresp.StatusCode)
		}
		return nil
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("k8s update secret HTTP %d", resp.StatusCode)
	}
	return nil
}
