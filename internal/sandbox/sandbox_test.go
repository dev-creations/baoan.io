package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
)

func TestNewRepoScannerDriverSelection(t *testing.T) {
	// Default -> subprocess
	r, name, err := NewRepoScanner(&config.Config{})
	if err != nil || name != "subprocess" || r == nil {
		t.Fatalf("expected subprocess default, got (%v, %q, %v)", r, name, err)
	}

	// Sidecar missing token/URL must fail fast
	if _, _, err := NewRepoScanner(&config.Config{SandboxDriver: "sidecar"}); err == nil {
		t.Fatal("expected sidecar without URL/token to fail")
	}
	r2, name2, err := NewRepoScanner(&config.Config{
		SandboxDriver:       "sidecar",
		SandboxSidecarURL:   "http://scanner:8090",
		SandboxSidecarToken: "secret-sidecar-token",
	})
	if err != nil || name2 != "sidecar" || r2 == nil {
		t.Fatalf("expected sidecar driver, got (%v, %q, %v)", r2, name2, err)
	}

	// Kubernetes driver
	r3, name3, err := NewRepoScanner(&config.Config{
		SandboxDriver:          "kubernetes",
		SandboxK8sNamespace:    "baoan-sandboxes",
		SandboxK8sImage:        "baoan:latest",
		SandboxK8sRuntimeClass: "gvisor",
	})
	if err != nil || name3 != "kubernetes" || r3 == nil {
		t.Fatalf("expected kubernetes driver, got (%v, %q, %v)", r3, name3, err)
	}

	// Unknown driver rejected
	if _, _, err := NewRepoScanner(&config.Config{SandboxDriver: "unknown"}); err == nil {
		t.Fatal("expected unknown driver to fail")
	}
}

func TestSidecarAuthAndDispatch(t *testing.T) {
	allowPriv := false
	h := NewSidecarHandler("shared-sidecar-secret", 2, &allowPriv)

	// 1. Health check works without auth
	hRec := httptest.NewRecorder()
	h.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if hRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", hRec.Code)
	}

	// 2. Unauthorized request must be rejected with 401
	unauthReq := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{"repo_url":"https://example.com/repo.git"}`))
	unauthReq.Header.Set("Authorization", "Bearer wrong-token")
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", unauthRec.Code)
	}

	// 3. SidecarRunner roundtrip against mock scanner server
	var gotAuth string
	mockSidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ScanResult{
			Matches: []radar.Match{{
				RuleID:               "github-pat",
				RuleName:             "GitHub Personal Access Token",
				Severity:             "critical",
				FilePath:             ".env",
				LineNumber:           3,
				Fingerprint:          "fp-1",
				MatchPreviewRedacted: "ghp_****1234",
			}},
		})
	}))
	defer mockSidecar.Close()

	runner, err := NewSidecarRunner(mockSidecar.URL, "shared-sidecar-secret", true)
	if err != nil {
		t.Fatal(err)
	}
	// SSRF / flag injection must still be rejected before dispatch
	if _, err := runner.ScanRemoteRepo(context.Background(), "--upload-pack=id", "main", nil); err == nil {
		t.Fatal("expected git flag injection to be rejected by sidecar runner")
	}
	if _, err := runner.ScanRemoteRepo(context.Background(), "http://169.254.169.254/repo.git", "main", nil); err == nil {
		t.Fatal("expected metadata SSRF to be rejected by sidecar runner")
	}

	// Valid scan succeeds (using 127.0.0.1 with AllowPrivate=true so test requires no external DNS)
	matches, err := runner.ScanRemoteRepo(context.Background(), "https://127.0.0.1/org/repo.git", "main", []store.RadarRule{{RuleID: "r1", Pattern: "foo"}})
	if err != nil {
		t.Fatalf("expected sidecar scan to succeed, got %v", err)
	}
	if gotAuth != "Bearer shared-sidecar-secret" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if len(matches) != 1 || matches[0].RuleID != "github-pat" {
		t.Fatalf("unexpected matches: %#v", matches)
	}
}

func TestKubernetesRunnerJobLifecycleAndSecurityContext(t *testing.T) {
	var (
		createdJobName string
		pollCount      atomic.Int32
		deletedJob     atomic.Bool
		capturedJob    map[string]any
	)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /apis/batch/v1/namespaces/baoan-sandboxes/jobs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k8s-sa-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&capturedJob)
		meta := capturedJob["metadata"].(map[string]any)
		createdJobName = meta["name"].(string)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":{}}`))
	})
	mux.HandleFunc("GET /apis/batch/v1/namespaces/baoan-sandboxes/jobs/{name}", func(w http.ResponseWriter, r *http.Request) {
		n := pollCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"status":{"active":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":{"succeeded":1}}`))
	})
	mux.HandleFunc("GET /api/v1/namespaces/baoan-sandboxes/pods", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"baoan-scan-pod-abc"}}]}`))
	})
	mux.HandleFunc("GET /api/v1/namespaces/baoan-sandboxes/pods/baoan-scan-pod-abc/log", func(w http.ResponseWriter, r *http.Request) {
		resJSON, _ := json.Marshal(ScanResult{
			Matches: []radar.Match{{
				RuleID:               "aws-access-key",
				Severity:             "critical",
				FilePath:             "deploy.env",
				LineNumber:           12,
				Fingerprint:          "fp-aws",
				MatchPreviewRedacted: "AKIA****YKEY",
			}},
		})
		_, _ = w.Write([]byte("starting scan...\n" + ResultPrefix + string(resJSON) + "\n"))
	})
	mux.HandleFunc("DELETE /apis/batch/v1/namespaces/baoan-sandboxes/jobs/{name}", func(w http.ResponseWriter, r *http.Request) {
		deletedJob.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Success"}`))
	})

	k8sSrv := httptest.NewServer(mux)
	defer k8sSrv.Close()

	runner, err := NewKubernetesRunner(KubernetesConfig{
		APIServer:    k8sSrv.URL,
		Namespace:    "baoan-sandboxes",
		Image:        "ghcr.io/dev-creations/baoan:latest",
		RuntimeClass: "gvisor",
		Token:        "k8s-sa-token",
		AllowPrivate: true,
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	matches, err := runner.ScanRemoteRepo(context.Background(), "https://127.0.0.1/org/repo.git", "main", nil)
	if err != nil {
		t.Fatalf("expected kubernetes sandbox scan to succeed, got %v", err)
	}
	if len(matches) != 1 || matches[0].RuleID != "aws-access-key" {
		t.Fatalf("unexpected matches: %#v", matches)
	}
	if createdJobName == "" || !deletedJob.Load() {
		t.Fatalf("expected job creation and cleanup: created=%q deleted=%v", createdJobName, deletedJob.Load())
	}

	// Verify strict PodSecurity restricted hardening in the generated Job manifest
	jobSpec := capturedJob["spec"].(map[string]any)
	tplSpec := jobSpec["template"].(map[string]any)["spec"].(map[string]any)
	if tplSpec["automountServiceAccountToken"] != false {
		t.Fatal("expected automountServiceAccountToken=false on sandbox pod")
	}
	if tplSpec["runtimeClassName"] != "gvisor" {
		t.Fatalf("expected runtimeClassName=gvisor, got %v", tplSpec["runtimeClassName"])
	}
	containers := tplSpec["containers"].([]any)
	sc := containers[0].(map[string]any)["securityContext"].(map[string]any)
	if sc["readOnlyRootFilesystem"] != true || sc["allowPrivilegeEscalation"] != false || sc["runAsNonRoot"] != true {
		t.Fatalf("unexpected container securityContext: %#v", sc)
	}
	// Ensure no server secrets exist in sandbox env
	envJSON, _ := json.Marshal(containers[0].(map[string]any)["env"])
	if strings.Contains(string(envJSON), "BAOAN_MASTER_KEY") || strings.Contains(string(envJSON), "BAOAN_DATABASE_URL") {
		t.Fatalf("server secrets leaked into Kubernetes sandbox env: %s", string(envJSON))
	}
}

func TestAgentSandboxBuilders(t *testing.T) {
	// 1. Docker + gVisor agent sandbox
	args, err := BuildDockerAgentArgs(AgentSandboxConfig{
		Driver:       "docker",
		Image:        "node:26-alpine",
		SessionToken: "bn_ag_test_token_123",
		ProxyHost:    "baoan:8443",
		CAPath:       "/tmp/ca.crt",
		Network:      "baoan-agent-isolated",
		Runtime:      "runsc",
		Command:      []string{"node", "agent.mjs"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mustHave := range []string{
		"--rm",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--network=baoan-agent-isolated",
		"--runtime=runsc",
		"node:26-alpine",
	} {
		if !slices.Contains(args, mustHave) {
			t.Fatalf("expected docker arg %q in %v", mustHave, args)
		}
	}

	// 2. Kubernetes + gVisor agent sandbox
	podObj, err := BuildKubernetesAgentPodSpec(AgentSandboxConfig{
		Driver:       "kubernetes",
		Image:        "python:3.13-alpine",
		SessionToken: "bn_ag_test_token_123",
		ProxyHost:    "baoan-agent-proxy.baoan.svc:8443",
		Runtime:      "gvisor",
		K8sNamespace: "baoan-sandboxes",
		Command:      []string{"python", "agent.py"},
	})
	if err != nil {
		t.Fatal(err)
	}
	meta := podObj["metadata"].(map[string]any)
	labels := meta["labels"].(map[string]string)
	if labels["baoan.io/sandbox"] != "agent-vault" {
		t.Fatalf("expected baoan.io/sandbox=agent-vault label for NetworkPolicy matching, got %v", labels)
	}
	spec := podObj["spec"].(map[string]any)
	if spec["automountServiceAccountToken"] != false || spec["runtimeClassName"] != "gvisor" {
		t.Fatalf("unexpected k8s agent sandbox spec: %#v", spec)
	}
}
