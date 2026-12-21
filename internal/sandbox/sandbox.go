package sandbox

import (
	"context"
	"fmt"
	"strings"

	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
)

// ResultPrefix is emitted by `baoan-scanner --oneshot` on stdout so ephemeral
// Kubernetes Job logs can be parsed reliably without DB or callback access.
const ResultPrefix = "BAOAN_SCAN_RESULT_JSON:"

// ScanRequest is the wire contract sent to isolated Radar scanner sandboxes.
// It contains ONLY scan target metadata and regex rules — never Vault secrets,
// database URLs, or master keys.
// @state RadarSandboxIsolation
// @always driver == "sidecar" => docker_socket == false
// @always driver == "kubernetes" => docker_socket == false
// @always driver == "kubernetes" => automount_service_account == false
type ScanRequest struct {
	RepoURL      string            `json:"repo_url"`
	Branch       string            `json:"branch"`
	Provider     string            `json:"provider,omitempty"`
	AccessToken  string            `json:"access_token,omitempty"`
	CustomRules  []store.RadarRule `json:"custom_rules,omitempty"`
	AllowPrivate bool              `json:"allow_private,omitempty"`
}

// ScanResult is returned by isolated Radar scanner sandboxes (redacted previews only).
type ScanResult struct {
	Matches []radar.Match `json:"matches"`
	Error   string        `json:"error,omitempty"`
}

// SubprocessRunner runs repo scans via the hardened in-container git subprocess
// (stripped env, disabled hooks/symlinks/LFS, SSRF-checked). Zero external infra required.
type SubprocessRunner struct {
	AllowPrivate bool
}

func (r *SubprocessRunner) ScanRemoteRepo(ctx context.Context, repoURL, branch string, customRules []store.RadarRule) ([]radar.Match, error) {
	return r.ScanRemoteRepoWithAuth(ctx, repoURL, branch, "", "", customRules)
}

func (r *SubprocessRunner) ScanRemoteRepoWithAuth(ctx context.Context, repoURL, branch, provider, accessToken string, customRules []store.RadarRule) ([]radar.Match, error) {
	return radar.NewEngine(customRules).ScanRemoteRepoWithAuth(ctx, repoURL, branch, provider, accessToken, r.AllowPrivate)
}

// NewRepoScanner selects the Radar sandbox driver configured via BAOAN_SANDBOX_DRIVER:
//   - "subprocess" (default): hardened local git subprocess
//   - "sidecar": isolated VPS / Docker Compose / Coolify scanner container over HTTP
//   - "kubernetes" / "k8s": ephemeral hardened Kubernetes batch/v1 Job (supports gVisor/Kata)
func NewRepoScanner(cfg *config.Config) (radar.RemoteRepoScanner, string, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.SandboxDriver))
	if driver == "" {
		driver = "subprocess"
	}
	switch driver {
	case "subprocess", "local":
		return &SubprocessRunner{AllowPrivate: cfg.SyncAllowPrivateUpstream}, "subprocess", nil
	case "sidecar", "docker":
		runner, err := NewSidecarRunner(cfg.SandboxSidecarURL, cfg.SandboxSidecarToken, cfg.SyncAllowPrivateUpstream)
		if err != nil {
			return nil, "", err
		}
		return runner, "sidecar", nil
	case "kubernetes", "k8s":
		runner, err := NewKubernetesRunner(KubernetesConfig{
			APIServer:    cfg.SandboxK8sAPIServer,
			Namespace:    cfg.SandboxK8sNamespace,
			Image:        cfg.SandboxK8sImage,
			RuntimeClass: cfg.SandboxK8sRuntimeClass,
			TokenFile:    cfg.SandboxK8sTokenFile,
			CAFile:       cfg.SandboxK8sCAFile,
			AllowPrivate: cfg.SyncAllowPrivateUpstream,
		})
		if err != nil {
			return nil, "", err
		}
		return runner, "kubernetes", nil
	default:
		return nil, "", fmt.Errorf("unsupported BAOAN_SANDBOX_DRIVER %q (expected subprocess, sidecar, or kubernetes)", cfg.SandboxDriver)
	}
}
