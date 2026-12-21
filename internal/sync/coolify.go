package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// CoolifyProvider syncs secrets to Coolify v4 Applications and Docker Compose Services via REST API v1.
type CoolifyProvider struct {
	AllowPrivate bool
}

func (p *CoolifyProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "coolify",
		Name:        "Coolify",
		Description: "Sync environment variables to Coolify applications or Docker Compose services using a shared team API token and per-environment resource UUIDs.",
		ConnectionFields: []FieldSpec{
			{Name: "base_url", Label: "Coolify Instance URL", Type: "url", Required: true, Placeholder: "https://coolify.example.com"},
			{Name: "api_token", Label: "Team API Token", Type: "password", Required: true, Secret: true, Placeholder: "Coolify API Bearer token"},
			{
				Name:     "insecure_skip_verify",
				Label:    "Skip TLS Verification",
				Type:     "select",
				Required: false,
				Default:  "false",
				Options: []SelectOption{
					{Value: "false", Label: "No (verify TLS certificate)"},
					{Value: "true", Label: "Yes (allow self-signed certificates)"},
				},
			},
		},
		TargetFields: []FieldSpec{
			{
				Name:     "restart_after_sync",
				Label:    "Restart After Sync",
				Type:     "select",
				Required: false,
				Default:  "false",
				Options: []SelectOption{
					{Value: "false", Label: "No (update variables only)"},
					{Value: "true", Label: "Yes (trigger Coolify restart)"},
				},
			},
			{
				Name:        "resource_uuid",
				Label:       "Resource UUID Override",
				Type:        "text",
				Required:    false,
				Placeholder: "Leave blank to use Project Environment targets",
			},
			{
				Name:     "resource_type",
				Label:    "Override Resource Type",
				Type:     "select",
				Required: false,
				Default:  "application",
				Options: []SelectOption{
					{Value: "application", Label: "Application"},
					{Value: "service", Label: "Service (Docker Compose)"},
				},
			},
			{
				Name:     "is_preview",
				Label:    "Override Deployment Scope",
				Type:     "select",
				Required: false,
				Default:  "false",
				Options: []SelectOption{
					{Value: "false", Label: "Production / Standard"},
					{Value: "true", Label: "Preview Deployments"},
				},
			},
		},
		SupportsFetch: true,
	}
}

func (p *CoolifyProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if err := validateHTTPURL(strVal(cfg, "base_url"), "Coolify base_url"); err != nil {
		return err
	}
	if strings.TrimSpace(strVal(cfg, "api_token")) == "" {
		return errors.New("Coolify api_token is required")
	}
	return nil
}

func (p *CoolifyProvider) apiRoot(connCfg map[string]any) string {
	base := strings.TrimRight(strings.TrimSpace(strVal(connCfg, "base_url")), "/")
	if strings.HasSuffix(base, "/api/v1") {
		return base
	}
	return base + "/api/v1"
}

func (p *CoolifyProvider) resourcePath(targetCfg map[string]any) (string, error) {
	uuid := strings.TrimSpace(strVal(targetCfg, "resource_uuid"))
	if uuid == "" || strings.ContainsAny(uuid, `/\?#`) || strings.Contains(uuid, "..") {
		return "", errors.New("valid Coolify resource_uuid is required")
	}
	escapedUUID := url.PathEscape(uuid)
	rt := strings.ToLower(strings.TrimSpace(strVal(targetCfg, "resource_type")))
	switch rt {
	case "", "application", "applications":
		return "/applications/" + escapedUUID, nil
	case "service", "services":
		return "/services/" + escapedUUID, nil
	default:
		return "", fmt.Errorf("unsupported Coolify resource_type %q (expected application or service)", rt)
	}
}

func (p *CoolifyProvider) httpClient(connCfg map[string]any) *http.Client {
	skip := strings.EqualFold(strVal(connCfg, "insecure_skip_verify"), "true")
	return newSafeSyncHTTPClient(20*time.Second, p.AllowPrivate, skip)
}

type coolifyEnvRecord struct {
	UUID        string `json:"uuid"`
	Key         string `json:"key"`
	Value       string `json:"value"`
	IsPreview   bool   `json:"is_preview"`
	IsLiteral   bool   `json:"is_literal"`
	IsMultiline bool   `json:"is_multiline"`
}

func (p *CoolifyProvider) listRemoteEnvs(ctx context.Context, connCfg, targetCfg map[string]any) ([]coolifyEnvRecord, error) {
	rPath, err := p.resourcePath(targetCfg)
	if err != nil {
		return nil, err
	}
	endpoint := p.apiRoot(connCfg) + rPath + "/envs"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(strVal(connCfg, "api_token")))
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient(connCfg).Do(req)
	if err != nil {
		return nil, fmt.Errorf("coolify list envs failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("coolify list envs HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var records []coolifyEnvRecord
	if err := json.Unmarshal(body, &records); err != nil {
		// Some Coolify versions wrap arrays in {"data": [...]}
		var wrapped struct {
			Data []coolifyEnvRecord `json:"data"`
		}
		if err2 := json.Unmarshal(body, &wrapped); err2 != nil {
			return nil, fmt.Errorf("decode coolify envs response: %w", err)
		}
		records = wrapped.Data
	}

	wantPreview := strings.EqualFold(strVal(targetCfg, "is_preview"), "true")
	filtered := make([]coolifyEnvRecord, 0, len(records))
	for _, r := range records {
		if r.IsPreview == wantPreview {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}

func (p *CoolifyProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	records, err := p.listRemoteEnvs(ctx, connCfg, targetCfg)
	if err != nil {
		return nil, false, err
	}
	out := make(map[string]string, len(records))
	for _, r := range records {
		if r.Key != "" {
			out[r.Key] = r.Value
		}
	}
	return out, true, nil
}

func (p *CoolifyProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	rPath, err := p.resourcePath(targetCfg)
	if err != nil {
		return err
	}
	root := p.apiRoot(connCfg)
	token := strings.TrimSpace(strVal(connCfg, "api_token"))
	client := p.httpClient(connCfg)
	isPreview := strings.EqualFold(strVal(targetCfg, "is_preview"), "true")

	// Build deterministic bulk update payload
	keys := make([]string, 0, len(source))
	for k := range source {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		v := source[k]
		items = append(items, map[string]any{
			"key":          k,
			"value":        v,
			"is_preview":   isPreview,
			"is_literal":   true,
			"is_multiline": strings.Contains(v, "\n"),
		})
	}

	if len(items) > 0 {
		bulkBody, _ := json.Marshal(map[string]any{"data": items})
		bulkURL := root + rPath + "/envs/bulk"
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, bulkURL, bytes.NewReader(bulkBody))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("coolify bulk env update failed: %w", err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()

		// Fallback for Coolify instances where service bulk endpoint returns 404/405: upsert individually
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			if err := p.upsertIndividually(ctx, client, root+rPath+"/envs", token, items); err != nil {
				return err
			}
		} else if resp.StatusCode >= 300 {
			return fmt.Errorf("coolify bulk env update HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
	}

	if deleteRemoved && len(diff.Deleted) > 0 {
		existing, err := p.listRemoteEnvs(ctx, connCfg, targetCfg)
		if err != nil {
			return err
		}
		byKey := make(map[string]string, len(existing))
		for _, rec := range existing {
			if rec.Key != "" && rec.UUID != "" {
				byKey[rec.Key] = rec.UUID
			}
		}
		for _, k := range diff.Deleted {
			envUUID, ok := byKey[k]
			if !ok {
				continue
			}
			delURL := fmt.Sprintf("%s%s/envs/%s", root, rPath, url.PathEscape(envUUID))
			dreq, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
			if err != nil {
				return err
			}
			dreq.Header.Set("Authorization", "Bearer "+token)
			dreq.Header.Set("Accept", "application/json")
			dresp, err := client.Do(dreq)
			if err != nil {
				return fmt.Errorf("coolify delete env %s failed: %w", k, err)
			}
			dresp.Body.Close()
			if dresp.StatusCode >= 300 && dresp.StatusCode != http.StatusNotFound {
				return fmt.Errorf("coolify delete env %s HTTP %d", k, dresp.StatusCode)
			}
		}
	}

	if strings.EqualFold(strVal(targetCfg, "restart_after_sync"), "true") {
		restartURL := root + rPath + "/restart"
		rreq, err := http.NewRequestWithContext(ctx, http.MethodPost, restartURL, nil)
		if err != nil {
			return err
		}
		rreq.Header.Set("Authorization", "Bearer "+token)
		rreq.Header.Set("Accept", "application/json")
		rresp, err := client.Do(rreq)
		if err != nil {
			return fmt.Errorf("coolify restart request failed: %w", err)
		}
		rBody, _ := io.ReadAll(io.LimitReader(rresp.Body, 1024))
		rresp.Body.Close()
		if rresp.StatusCode >= 300 {
			return fmt.Errorf("coolify restart HTTP %d: %s", rresp.StatusCode, strings.TrimSpace(string(rBody)))
		}
	}

	return nil
}

func (p *CoolifyProvider) upsertIndividually(ctx context.Context, client *http.Client, envsURL, token string, items []map[string]any) error {
	for _, item := range items {
		b, _ := json.Marshal(item)
		// Try PATCH (update), fall back to POST (create) on 404
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, envsURL, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			creq, err := http.NewRequestWithContext(ctx, http.MethodPost, envsURL, bytes.NewReader(b))
			if err != nil {
				return err
			}
			creq.Header.Set("Authorization", "Bearer "+token)
			creq.Header.Set("Content-Type", "application/json")
			creq.Header.Set("Accept", "application/json")
			cresp, err := client.Do(creq)
			if err != nil {
				return err
			}
			cBody, _ := io.ReadAll(io.LimitReader(cresp.Body, 512))
			cresp.Body.Close()
			if cresp.StatusCode >= 300 {
				return fmt.Errorf("coolify create env %v HTTP %d: %s", item["key"], cresp.StatusCode, strings.TrimSpace(string(cBody)))
			}
			continue
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("coolify update env %v HTTP %d", item["key"], resp.StatusCode)
		}
	}
	return nil
}
