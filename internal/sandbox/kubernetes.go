package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
)

type KubernetesConfig struct {
	APIServer    string
	Namespace    string
	Image        string
	RuntimeClass string // optional, e.g. "gvisor" or "kata"
	Token        string // optional explicit bearer token (overrides TokenFile; useful in tests)
	TokenFile    string
	CAFile       string
	AllowPrivate bool
	PollInterval time.Duration
	Client       *http.Client // optional override for tests
}

// KubernetesRunner executes each Radar repository scan inside a dedicated, ephemeral,
// PodSecurity-restricted Kubernetes batch/v1 Job (with optional gVisor/Kata RuntimeClass).
// The sandbox Pod receives NO ServiceAccount token, NO DB credentials, NO master key, and NO /data mount.
type KubernetesRunner struct {
	cfg    KubernetesConfig
	client *http.Client
}

func NewKubernetesRunner(cfg KubernetesConfig) (*KubernetesRunner, error) {
	if strings.TrimSpace(cfg.Namespace) == "" {
		cfg.Namespace = "baoan-sandboxes"
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, errors.New("BAOAN_SANDBOX_K8S_IMAGE is required when BAOAN_SANDBOX_DRIVER=kubernetes")
	}
	if strings.TrimSpace(cfg.APIServer) == "" {
		host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
		port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
		if host != "" && port != "" {
			cfg.APIServer = "https://" + net.JoinHostPort(host, port)
		} else {
			cfg.APIServer = "https://kubernetes.default.svc"
		}
	}
	cfg.APIServer = strings.TrimRight(cfg.APIServer, "/")
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 1 * time.Second
	}

	client := cfg.Client
	if client == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			if caPEM, err := os.ReadFile(cfg.CAFile); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(caPEM) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	return &KubernetesRunner{cfg: cfg, client: client}, nil
}

func (r *KubernetesRunner) bearerToken() (string, error) {
	if strings.TrimSpace(r.cfg.Token) != "" {
		return strings.TrimSpace(r.cfg.Token), nil
	}
	b, err := os.ReadFile(r.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("read kubernetes serviceaccount token %q: %w", r.cfg.TokenFile, err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("kubernetes serviceaccount token file is empty")
	}
	return tok, nil
}

// BuildScanJobManifest constructs a hardened Kubernetes batch/v1 Job manifest for one repo scan.
func (r *KubernetesRunner) BuildScanJobManifest(jobName string, req ScanRequest) (map[string]any, error) {
	rulesJSON, err := json.Marshal(req.CustomRules)
	if err != nil {
		return nil, err
	}
	allowPrivStr := "false"
	if req.AllowPrivate {
		allowPrivStr = "true"
	}

	envVars := []map[string]any{
		{"name": "BAOAN_SCAN_REPO_URL", "value": req.RepoURL},
		{"name": "BAOAN_SCAN_BRANCH", "value": req.Branch},
		{"name": "BAOAN_SCAN_RULES_JSON", "value": string(rulesJSON)},
		{"name": "BAOAN_SCAN_ALLOW_PRIVATE", "value": allowPrivStr},
	}
	if strings.TrimSpace(req.Provider) != "" {
		envVars = append(envVars, map[string]any{"name": "BAOAN_SCAN_PROVIDER", "value": strings.TrimSpace(req.Provider)})
	}
	if strings.TrimSpace(req.AccessToken) != "" {
		envVars = append(envVars, map[string]any{"name": "BAOAN_SCAN_ACCESS_TOKEN", "value": strings.TrimSpace(req.AccessToken)})
	}

	podSpec := map[string]any{
		"restartPolicy":                "Never",
		"automountServiceAccountToken": false,
		"securityContext": map[string]any{
			"runAsNonRoot": true,
			"seccompProfile": map[string]any{
				"type": "RuntimeDefault",
			},
		},
		"containers": []map[string]any{
			{
				"name":            "scanner",
				"image":           r.cfg.Image,
				"imagePullPolicy": "IfNotPresent",
				"command":         []string{"/usr/local/bin/baoan-scanner", "--oneshot"},
				"env":             envVars,
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"readOnlyRootFilesystem":   true,
					"runAsNonRoot":             true,
					"capabilities": map[string]any{
						"drop": []string{"ALL"},
					},
				},
				"resources": map[string]any{
					"requests": map[string]any{
						"cpu":    "100m",
						"memory": "128Mi",
					},
					"limits": map[string]any{
						"cpu":               "1",
						"memory":            "512Mi",
						"ephemeral-storage": "512Mi",
					},
				},
				"volumeMounts": []map[string]any{
					{"name": "tmp", "mountPath": "/tmp"},
				},
			},
		},
		"volumes": []map[string]any{
			{
				"name": "tmp",
				"emptyDir": map[string]any{
					"sizeLimit": "512Mi",
				},
			},
		},
	}
	if rc := strings.TrimSpace(r.cfg.RuntimeClass); rc != "" {
		podSpec["runtimeClassName"] = rc
	}

	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata": map[string]any{
			"name":      jobName,
			"namespace": r.cfg.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "baoan",
				"baoan.io/sandbox":             "radar-scanner",
			},
		},
		"spec": map[string]any{
			"backoffLimit":            0,
			"activeDeadlineSeconds":   180,
			"ttlSecondsAfterFinished": 60,
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{
						"app.kubernetes.io/managed-by": "baoan",
						"baoan.io/sandbox":             "radar-scanner",
					},
				},
				"spec": podSpec,
			},
		},
	}, nil
}

func (r *KubernetesRunner) ScanRemoteRepo(ctx context.Context, repoURL, branch string, customRules []store.RadarRule) ([]radar.Match, error) {
	return r.ScanRemoteRepoWithAuth(ctx, repoURL, branch, "", "", customRules)
}

func (r *KubernetesRunner) ScanRemoteRepoWithAuth(ctx context.Context, repoURL, branch, provider, accessToken string, customRules []store.RadarRule) ([]radar.Match, error) {
	if err := radar.ValidateBranch(branch); err != nil {
		return nil, err
	}
	if err := radar.ValidateRepoURL(ctx, repoURL, r.cfg.AllowPrivate); err != nil {
		return nil, err
	}

	token, err := r.bearerToken()
	if err != nil {
		return nil, err
	}

	jobCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	jobName := "baoan-scan-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	manifest, err := r.BuildScanJobManifest(jobName, ScanRequest{
		RepoURL:      repoURL,
		Branch:       branch,
		Provider:     provider,
		AccessToken:  accessToken,
		CustomRules:  customRules,
		AllowPrivate: r.cfg.AllowPrivate,
	})
	if err != nil {
		return nil, err
	}

	ns := url.PathEscape(r.cfg.Namespace)
	createURL := fmt.Sprintf("%s/apis/batch/v1/namespaces/%s/jobs", r.cfg.APIServer, ns)
	if _, err := r.doK8sJSON(jobCtx, http.MethodPost, createURL, token, manifest); err != nil {
		return nil, fmt.Errorf("create kubernetes sandbox job: %w", err)
	}

	// Best-effort cleanup once we finish reading logs
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		delURL := fmt.Sprintf("%s/apis/batch/v1/namespaces/%s/jobs/%s?propagationPolicy=Background", r.cfg.APIServer, ns, url.PathEscape(jobName))
		_, _ = r.doK8sJSON(cleanCtx, http.MethodDelete, delURL, token, nil)
	}()

	// Poll Job status until succeeded or failed
	jobURL := fmt.Sprintf("%s/apis/batch/v1/namespaces/%s/jobs/%s", r.cfg.APIServer, ns, url.PathEscape(jobName))
	var succeeded, failed int
	for {
		raw, err := r.doK8sJSON(jobCtx, http.MethodGet, jobURL, token, nil)
		if err != nil {
			return nil, fmt.Errorf("poll kubernetes sandbox job: %w", err)
		}
		var statusObj struct {
			Status struct {
				Succeeded int `json:"succeeded"`
				Failed    int `json:"failed"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &statusObj); err != nil {
			return nil, fmt.Errorf("decode kubernetes job status: %w", err)
		}
		succeeded = statusObj.Status.Succeeded
		failed = statusObj.Status.Failed
		if succeeded > 0 || failed > 0 {
			break
		}
		select {
		case <-jobCtx.Done():
			return nil, fmt.Errorf("kubernetes sandbox job timed out: %w", jobCtx.Err())
		case <-time.After(r.cfg.PollInterval):
		}
	}

	// Fetch Pod logs to extract structured ScanResult
	podsURL := fmt.Sprintf("%s/api/v1/namespaces/%s/pods?labelSelector=%s", r.cfg.APIServer, ns, url.QueryEscape("job-name="+jobName))
	podsRaw, err := r.doK8sJSON(jobCtx, http.MethodGet, podsURL, token, nil)
	if err != nil {
		return nil, fmt.Errorf("list kubernetes sandbox pods: %w", err)
	}
	var podList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(podsRaw, &podList); err != nil || len(podList.Items) == 0 {
		return nil, errors.New("no pod found for kubernetes sandbox job")
	}
	podName := podList.Items[0].Metadata.Name

	logURL := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/log?container=scanner", r.cfg.APIServer, ns, url.PathEscape(podName))
	logBytes, err := r.doK8sRaw(jobCtx, http.MethodGet, logURL, token, nil)
	if err != nil {
		return nil, fmt.Errorf("read kubernetes sandbox pod logs: %w", err)
	}

	result, err := ParseOneshotResult(logBytes)
	if err != nil {
		if failed > 0 {
			return nil, fmt.Errorf("kubernetes sandbox job failed: %s", strings.TrimSpace(string(logBytes)))
		}
		return nil, err
	}
	if result.Error != "" {
		return nil, fmt.Errorf("kubernetes sandbox scan failed: %s", result.Error)
	}
	if failed > 0 {
		return nil, errors.New("kubernetes sandbox job exited with failure")
	}
	return result.Matches, nil
}

// ParseOneshotResult extracts the structured ScanResult line emitted by `baoan-scanner --oneshot`.
func ParseOneshotResult(logs []byte) (*ScanResult, error) {
	sc := bufio.NewScanner(bytes.NewReader(logs))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, ResultPrefix) {
			rawJSON := strings.TrimPrefix(line, ResultPrefix)
			var res ScanResult
			if err := json.Unmarshal([]byte(rawJSON), &res); err != nil {
				return nil, fmt.Errorf("decode sandbox scan result: %w", err)
			}
			return &res, nil
		}
	}
	return nil, errors.New("sandbox scanner produced no structured result")
}

func (r *KubernetesRunner) doK8sJSON(ctx context.Context, method, endpoint, token string, body any) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	return r.doK8sRaw(ctx, method, endpoint, token, bodyReader)
}

func (r *KubernetesRunner) doK8sRaw(ctx context.Context, method, endpoint, token string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("kubernetes API %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}
