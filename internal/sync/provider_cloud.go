package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// GitHubActionsProvider syncs encrypted repository secrets to GitHub Actions using NaCl SealedBox.
type GitHubActionsProvider struct {
	AllowPrivate bool
}

func (p *GitHubActionsProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "github_actions",
		Name:        "GitHub Actions",
		Description: "Sync encrypted repository secrets directly to GitHub Actions.",
		ConnectionFields: []FieldSpec{
			{Name: "token", Label: "GitHub PAT (repo/secrets:write)", Type: "password", Required: true, Secret: true, Placeholder: "ghp_... or github_pat_..."},
			{Name: "api_base", Label: "API Base URL", Type: "url", Required: false, Placeholder: "https://api.github.com (or GHES URL)"},
		},
		TargetFields: []FieldSpec{
			{Name: "owner", Label: "Repository Owner / Org", Type: "text", Required: true, Placeholder: "acme-org"},
			{Name: "repo", Label: "Repository Name", Type: "text", Required: true, Placeholder: "backend-api"},
		},
		SupportsFetch: true,
	}
}

func (p *GitHubActionsProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strings.TrimSpace(strVal(cfg, "token")) == "" {
		return errors.New("GitHub token is required")
	}
	if b := strings.TrimSpace(strVal(cfg, "api_base")); b != "" {
		if err := validateHTTPURL(b, "api_base"); err != nil {
			return err
		}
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
	endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/secrets?per_page=100",
		p.apiBase(connCfg), url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "token"))
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false).Do(req)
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
		return nil, false, err
	}
	m := make(map[string]string, len(payload.Secrets))
	for _, s := range payload.Secrets {
		m[s.Name] = ""
	}
	return m, true, nil
}

func (p *GitHubActionsProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	owner := strings.TrimSpace(strVal(targetCfg, "owner"))
	repo := strings.TrimSpace(strVal(targetCfg, "repo"))
	if owner == "" || repo == "" {
		return errors.New("owner and repo are required")
	}
	token := strVal(connCfg, "token")
	base := p.apiBase(connCfg)
	client := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false)

	pkURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/public-key", base, url.PathEscape(owner), url.PathEscape(repo))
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
	if err := json.NewDecoder(io.LimitReader(pkResp.Body, 1<<20)).Decode(&pk); err != nil {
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
		putURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", base, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(k))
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
			delURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", base, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(k))
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
			if err != nil {
				return err
			}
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

// CloudflareWorkersProvider syncs secret bindings to a Cloudflare Worker script.
type CloudflareWorkersProvider struct {
	AllowPrivate bool
}

func (p *CloudflareWorkersProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "cloudflare_workers",
		Name:        "Cloudflare Workers",
		Description: "Sync secret bindings to a Cloudflare Worker script.",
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
	endpoint := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets",
		url.PathEscape(strVal(connCfg, "account_id")), url.PathEscape(strVal(targetCfg, "script_name")))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "api_token"))
	resp, err := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false).Do(req)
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
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload)
	m := make(map[string]string, len(payload.Result))
	for _, r := range payload.Result {
		m[r.Name] = ""
	}
	return m, true, nil
}

func (p *CloudflareWorkersProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	client := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false)
	base := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets",
		url.PathEscape(strVal(connCfg, "account_id")), url.PathEscape(strVal(targetCfg, "script_name")))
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
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/"+url.PathEscape(k), nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
	}
	return nil
}

// VercelProvider syncs encrypted environment variables to a Vercel project.
type VercelProvider struct {
	AllowPrivate bool
}

func (p *VercelProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "vercel",
		Name:        "Vercel",
		Description: "Sync encrypted environment variables to a Vercel project.",
		ConnectionFields: []FieldSpec{
			{Name: "token", Label: "Vercel API Token", Type: "password", Required: true, Secret: true},
			{Name: "team_id", Label: "Team ID", Type: "text", Required: false},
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
	projectID := strings.TrimSpace(strVal(targetCfg, "project_id"))
	if projectID == "" {
		return errors.New("project_id is required")
	}
	targetEnv := strVal(targetCfg, "target_env")
	if targetEnv == "" {
		targetEnv = "production"
	}
	endpoint := fmt.Sprintf("https://api.vercel.com/v10/projects/%s/env?upsert=true", url.PathEscape(projectID))
	if team := strings.TrimSpace(strVal(connCfg, "team_id")); team != "" {
		endpoint += "&teamId=" + url.QueryEscape(team)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strVal(connCfg, "token"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false).Do(req)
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

// KubernetesProvider syncs directly to Kubernetes Secret objects via K8s REST API.
type KubernetesProvider struct {
	AllowPrivate bool
}

func (p *KubernetesProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "kubernetes",
		Name:        "Kubernetes",
		Description: "Create or update a native Kubernetes Secret in any namespace.",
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
	if err := validateHTTPURL(strVal(cfg, "api_server"), "api_server"); err != nil {
		return err
	}
	if strings.TrimSpace(strVal(cfg, "bearer_token")) == "" {
		return errors.New("bearer_token is required")
	}
	return nil
}

func (p *KubernetesProvider) client(cfg map[string]any) *http.Client {
	skip := strings.EqualFold(strVal(cfg, "insecure_skip_verify"), "true")
	return newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, skip)
}

func (p *KubernetesProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	ns := strings.TrimSpace(strVal(targetCfg, "namespace"))
	name := strings.TrimSpace(strVal(targetCfg, "secret_name"))
	if ns == "" || name == "" {
		return nil, false, errors.New("namespace and secret_name are required")
	}
	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s",
		strings.TrimRight(strVal(connCfg, "api_server"), "/"),
		url.PathEscape(ns),
		url.PathEscape(name),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&obj); err != nil {
		return nil, false, err
	}
	out := make(map[string]string, len(obj.Data))
	for k, b64 := range obj.Data {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			out[k] = string(raw)
		}
	}
	return out, true, nil
}

func (p *KubernetesProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, _ SecretDiff, _ bool) error {
	ns := strings.TrimSpace(strVal(targetCfg, "namespace"))
	name := strings.TrimSpace(strVal(targetCfg, "secret_name"))
	if ns == "" || name == "" {
		return errors.New("namespace and secret_name are required")
	}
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

	putURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", base, url.PathEscape(ns), url.PathEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(body))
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
	if resp.StatusCode == http.StatusNotFound {
		postURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", base, url.PathEscape(ns))
		creq, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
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
