package sandbox

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
)

// SidecarRunner dispatches repo scans to a dedicated isolated `baoan-scanner` container
// (no DB credentials, no master key, no /data volume, read-only rootfs).
type SidecarRunner struct {
	BaseURL      string
	Token        string
	AllowPrivate bool
	Client       *http.Client
}

func NewSidecarRunner(baseURL, token string, allowPrivate bool) (*SidecarRunner, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	token = strings.TrimSpace(token)
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("BAOAN_SANDBOX_SIDECAR_URL must be a valid http:// or https:// URL when BAOAN_SANDBOX_DRIVER=sidecar")
	}
	if token == "" {
		return nil, errors.New("BAOAN_SANDBOX_SIDECAR_TOKEN is required when BAOAN_SANDBOX_DRIVER=sidecar")
	}
	return &SidecarRunner{
		BaseURL:      baseURL,
		Token:        token,
		AllowPrivate: allowPrivate,
		Client: &http.Client{
			Timeout: 3 * time.Minute,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (r *SidecarRunner) ScanRemoteRepo(ctx context.Context, repoURL, branch string, customRules []store.RadarRule) ([]radar.Match, error) {
	return r.ScanRemoteRepoWithAuth(ctx, repoURL, branch, "", "", customRules)
}

func (r *SidecarRunner) ScanRemoteRepoWithAuth(ctx context.Context, repoURL, branch, provider, accessToken string, customRules []store.RadarRule) ([]radar.Match, error) {
	// Validate target before even dispatching to the sidecar
	if err := radar.ValidateBranch(branch); err != nil {
		return nil, err
	}
	if err := radar.ValidateRepoURL(ctx, repoURL, r.AllowPrivate); err != nil {
		return nil, err
	}

	payload := ScanRequest{
		RepoURL:      repoURL,
		Branch:       branch,
		Provider:     provider,
		AccessToken:  accessToken,
		CustomRules:  customRules,
		AllowPrivate: r.AllowPrivate,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.BaseURL+"/scan", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.Token)

	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sandbox sidecar request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read sandbox sidecar response: %w", err)
	}
	var out ScanResult
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, fmt.Errorf("sandbox sidecar HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode >= 300 || out.Error != "" {
		msg := out.Error
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("sandbox sidecar scan failed: %s", msg)
	}
	return out.Matches, nil
}

// NewSidecarHandler returns the HTTP handler used by `cmd/scanner` in sidecar mode.
// Enforces constant-time Bearer token auth, request body caps, and bounded scan concurrency.
func NewSidecarHandler(sharedToken string, maxConcurrent int, allowPrivateOverride *bool) http.Handler {
	if maxConcurrent <= 0 {
		maxConcurrent = 4
	}
	sem := make(chan struct{}, maxConcurrent)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"baoan-scanner"}`))
	})

	mux.HandleFunc("POST /scan", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		gotTok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if !strings.HasPrefix(authz, "Bearer ") || sharedToken == "" || subtle.ConstantTimeCompare([]byte(gotTok), []byte(sharedToken)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(ScanResult{Error: "unauthorized"})
			return
		}

		// Acquire scan concurrency slot
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-r.Context().Done():
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(ScanResult{Error: "request cancelled while waiting for scan slot"})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		var req ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(ScanResult{Error: "invalid scan request body"})
			return
		}

		allowPrivate := req.AllowPrivate
		if allowPrivateOverride != nil {
			allowPrivate = *allowPrivateOverride
		}

		matches, err := radar.NewEngine(req.CustomRules).ScanRemoteRepoWithAuth(r.Context(), req.RepoURL, req.Branch, req.Provider, req.AccessToken, allowPrivate)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(ScanResult{Error: err.Error()})
			return
		}
		if matches == nil {
			matches = []radar.Match{}
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(ScanResult{Matches: matches})
	})

	return mux
}
