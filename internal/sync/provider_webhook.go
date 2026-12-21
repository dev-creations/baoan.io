package sync

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// WebhookProvider delivers HMAC-SHA256 signed secret updates to any HTTP endpoint.
type WebhookProvider struct {
	AllowPrivate bool
}

func (p *WebhookProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "webhook",
		Name:        "HTTP Webhook",
		Description: "Deliver HMAC-SHA256 signed secret updates to any HTTP endpoint.",
		ConnectionFields: []FieldSpec{
			{Name: "url", Label: "Webhook URL", Type: "url", Required: true, Placeholder: "https://deploy.example.com/hooks/secrets"},
			{Name: "signing_secret", Label: "HMAC Signing Secret", Type: "password", Required: false, Secret: true, Placeholder: "optional-shared-secret"},
			{Name: "auth_header", Label: "Authorization Header", Type: "password", Required: false, Secret: true, Placeholder: "Bearer ..."},
		},
		TargetFields: []FieldSpec{
			{Name: "path_suffix", Label: "Path Suffix", Type: "text", Required: false, Placeholder: "/prod"},
		},
		SupportsFetch: false,
	}
}

func (p *WebhookProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	return validateHTTPURL(strVal(cfg, "url"), "webhook url")
}

func (p *WebhookProvider) FetchRemote(_ context.Context, _, _ map[string]any) (map[string]string, bool, error) {
	return nil, false, nil
}

func (p *WebhookProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	baseURL := strings.TrimRight(strings.TrimSpace(strVal(connCfg, "url")), "/")
	if err := validateHTTPURL(baseURL, "webhook url"); err != nil {
		return err
	}
	targetURL := baseURL
	if suffix := strings.TrimSpace(strVal(targetCfg, "path_suffix")); suffix != "" {
		if strings.ContainsAny(suffix, "?#@\\") || strings.Contains(suffix, "..") || strings.Contains(suffix, "://") {
			return errors.New("invalid webhook path_suffix")
		}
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
	client := newSafeSyncHTTPClient(15*time.Second, p.AllowPrivate, false)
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
