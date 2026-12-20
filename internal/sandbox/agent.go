package sandbox

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// AgentSandboxConfig describes an isolated execution environment for an AI agent
// whose outbound network traffic is routed exclusively through Baoan's Agent Vault Proxy (:8443).
type AgentSandboxConfig struct {
	Driver       string // "docker" | "kubernetes"
	Image        string
	SessionToken string
	ProxyHost    string // e.g. "baoan:8443" or "baoan-agent-proxy.baoan.svc:8443"
	CAPath       string // host path to downloaded baoan-agent-ca.crt (for docker bind mount)
	WorkspaceDir string // optional host directory mounted at /workspace (docker)
	Network      string // docker network (should be created with --internal for zero direct internet)
	Runtime      string // docker runtime (optional, e.g. "runsc" for gVisor)
	MemoryLimit  string // e.g. "1g" / "1Gi"
	CPULimit     string // e.g. "1"
	PIDsLimit    int    // e.g. 128
	K8sNamespace string // kubernetes namespace, e.g. "baoan-sandboxes"
	K8sCAConfig  string // kubernetes ConfigMap name holding baoan-agent-ca.crt
	Command      []string
}

func (c AgentSandboxConfig) proxyURL() string {
	return fmt.Sprintf("http://baoan:%s@%s", url.QueryEscape(c.SessionToken), c.ProxyHost)
}

// BuildDockerAgentArgs builds hardened `docker run` arguments for an ephemeral AI agent sandbox.
// Pair with an `--internal` Docker network attached only to the Baoan proxy container so the agent
// cannot bypass HTTP_PROXY/HTTPS_PROXY or exfiltrate data via direct internet/DNS.
func BuildDockerAgentArgs(c AgentSandboxConfig) ([]string, error) {
	if strings.TrimSpace(c.Image) == "" {
		return nil, errors.New("--image is required when using --sandbox docker")
	}
	if strings.TrimSpace(c.SessionToken) == "" {
		return nil, errors.New("session token is required")
	}
	if strings.TrimSpace(c.ProxyHost) == "" {
		return nil, errors.New("proxy host:port is required")
	}
	if len(c.Command) == 0 {
		return nil, errors.New("command is required")
	}
	mem := strings.TrimSpace(c.MemoryLimit)
	if mem == "" {
		mem = "1g"
	}
	cpus := strings.TrimSpace(c.CPULimit)
	if cpus == "" {
		cpus = "1"
	}
	pids := c.PIDsLimit
	if pids <= 0 {
		pids = 128
	}

	args := []string{
		"run", "--rm", "-i",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		fmt.Sprintf("--pids-limit=%d", pids),
		"--memory=" + mem,
		"--cpus=" + cpus,
	}
	if netName := strings.TrimSpace(c.Network); netName != "" {
		args = append(args, "--network="+netName)
	}
	if rt := strings.TrimSpace(c.Runtime); rt != "" {
		args = append(args, "--runtime="+rt)
	}
	if ca := strings.TrimSpace(c.CAPath); ca != "" {
		absCA, err := filepath.Abs(ca)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", absCA+":/etc/baoan/ca.crt:ro")
	}
	if ws := strings.TrimSpace(c.WorkspaceDir); ws != "" {
		absWS, err := filepath.Abs(ws)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", absWS+":/workspace", "-w", "/workspace")
	}

	proxyURL := c.proxyURL()
	const caMount = "/etc/baoan/ca.crt"
	envVars := []string{
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"SSL_CERT_FILE=" + caMount,
		"NODE_EXTRA_CA_CERTS=" + caMount,
		"REQUESTS_CA_BUNDLE=" + caMount,
		"CURL_CA_BUNDLE=" + caMount,
	}
	for _, kv := range envVars {
		args = append(args, "-e", kv)
	}

	args = append(args, c.Image)
	args = append(args, c.Command...)
	return args, nil
}

// BuildKubernetesAgentPodSpec builds a PodSecurity-restricted Kubernetes Pod override JSON
// for `kubectl run --rm -i --restart=Never --overrides=...` (supports optional gVisor/Kata RuntimeClass).
// Pair with deploy/kubernetes/baoan-sandbox-networkpolicies.yaml to restrict egress exclusively to port 8443.
func BuildKubernetesAgentPodSpec(c AgentSandboxConfig) (map[string]any, error) {
	if strings.TrimSpace(c.Image) == "" {
		return nil, errors.New("--image is required when using --sandbox kubernetes")
	}
	if strings.TrimSpace(c.SessionToken) == "" {
		return nil, errors.New("session token is required")
	}
	if strings.TrimSpace(c.ProxyHost) == "" {
		return nil, errors.New("proxy host:port is required")
	}
	if len(c.Command) == 0 {
		return nil, errors.New("command is required")
	}
	mem := strings.TrimSpace(c.MemoryLimit)
	if mem == "" {
		mem = "1Gi"
	}
	cpus := strings.TrimSpace(c.CPULimit)
	if cpus == "" {
		cpus = "1"
	}
	caCM := strings.TrimSpace(c.K8sCAConfig)
	if caCM == "" {
		caCM = "baoan-agent-ca"
	}

	proxyURL := c.proxyURL()
	const caMount = "/etc/baoan/ca.crt"

	spec := map[string]any{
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
				"name":    "agent",
				"image":   c.Image,
				"command": c.Command,
				"env": []map[string]any{
					{"name": "HTTP_PROXY", "value": proxyURL},
					{"name": "HTTPS_PROXY", "value": proxyURL},
					{"name": "http_proxy", "value": proxyURL},
					{"name": "https_proxy", "value": proxyURL},
					{"name": "SSL_CERT_FILE", "value": caMount},
					{"name": "NODE_EXTRA_CA_CERTS", "value": caMount},
					{"name": "REQUESTS_CA_BUNDLE", "value": caMount},
					{"name": "CURL_CA_BUNDLE", "value": caMount},
				},
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"readOnlyRootFilesystem":   true,
					"runAsNonRoot":             true,
					"capabilities": map[string]any{
						"drop": []string{"ALL"},
					},
				},
				"resources": map[string]any{
					"requests": map[string]any{"cpu": "100m", "memory": "128Mi"},
					"limits":   map[string]any{"cpu": cpus, "memory": mem, "ephemeral-storage": "512Mi"},
				},
				"volumeMounts": []map[string]any{
					{"name": "tmp", "mountPath": "/tmp"},
					{"name": "baoan-ca", "mountPath": "/etc/baoan", "readOnly": true},
				},
			},
		},
		"volumes": []map[string]any{
			{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "256Mi"}},
			{"name": "baoan-ca", "configMap": map[string]any{"name": caCM}},
		},
	}
	if rc := strings.TrimSpace(c.Runtime); rc != "" {
		spec["runtimeClassName"] = rc
	}

	return map[string]any{
		"apiVersion": "v1",
		"metadata": map[string]any{
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "baoan",
				"baoan.io/sandbox":             "agent-vault",
			},
		},
		"spec": spec,
	}, nil
}
