package agentvault

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/dev-creations/baoan.io/internal/store"
)

type fakeResolver struct {
	ca     *CAManager
	rs     *ResolvedSession
	mu     sync.Mutex
	events []store.AgentAuditEvent
}

func (f *fakeResolver) ResolveAgentToken(_ context.Context, tok string) (*ResolvedSession, error) {
	if tok != "bn_ag_valid_session" {
		return nil, http.ErrNoCookie
	}
	return f.rs, nil
}

func (f *fakeResolver) RecordAuditEvent(_ context.Context, ev store.AgentAuditEvent) {
	f.mu.Lock()
	f.events = append(f.events, ev)
	f.mu.Unlock()
}

func (f *fakeResolver) CA() *CAManager { return f.ca }

func TestAgentVaultProxyInjectionMCPAndRedaction(t *testing.T) {
	ca, err := NewCAManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Echo upstream that reflects received Authorization header in BOTH body and response header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"received_auth": r.Header.Get("Authorization"),
			"path":          r.URL.Path,
		})
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	res := &fakeResolver{
		ca: ca,
		rs: &ResolvedSession{
			Session: store.AgentSession{ID: "sess-1", BundleID: "bundle-1"},
			Bundle: store.AgentBundle{
				ID:            "bundle-1",
				DefaultAction: "deny",
				Rules: []store.AgentInjectionRule{
					{
						SecretKey:           "OPENAI_API_KEY",
						AllowedHosts:        []string{upURL.Hostname()},
						AllowedPathPrefixes: []string{"/v1/"},
						InjectAs:            "bearer",
					},
				},
				MCPPolicy: store.MCPPolicy{
					Enabled:    true,
					AllowTools: []string{"read_*"},
					DenyTools:  []string{"delete_*"},
				},
			},
			Secrets: map[string]string{
				"OPENAI_API_KEY": "sk-proj-supersecretvalue9999",
			},
		},
	}

	// Allow private upstream ONLY because httptest runs on 127.0.0.1
	proxy := NewProxy(res, true)
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	pURL, _ := url.Parse(proxySrv.URL)
	pURL.User = url.UserPassword("baoan", "bn_ag_valid_session")

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.RootCertPEM())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. Allowed host & path: secret injected AND echoed secret redacted in response!
	resp, err := client.Get(upstream.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "sk-proj-supersecretvalue9999") {
		t.Fatalf("secret leaked in response body! %s", string(body))
	}
	if !strings.Contains(string(body), "[REDACTED_BY_BAOAN]") {
		t.Fatalf("expected [REDACTED_BY_BAOAN] marker, got: %s", string(body))
	}
	if strings.Contains(resp.Header.Get("X-Echo-Auth"), "sk-proj-supersecretvalue9999") {
		t.Fatalf("secret leaked in response header! %s", resp.Header.Get("X-Echo-Auth"))
	}

	// 2. Disallowed path -> blocked with 403
	resp2, err := client.Get(upstream.URL + "/admin/steal")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed path, got %d", resp2.StatusCode)
	}

	// 2b. Path traversal bypass attempts (/v1/../admin, /v1/%2e%2e/admin) MUST NOT match rule
	rule := res.rs.Bundle.Rules[0]
	for _, badPath := range []string{"/v1/../admin", "/v1/./models", "/v1/%2e%2e/admin", "/v1/%2fadmin"} {
		if RuleMatchesWithRawPath(rule, "GET", upURL.Hostname(), "/v1/models", badPath) {
			t.Fatalf("expected path traversal %q to be rejected", badPath)
		}
	}
	if RuleMatches(rule, "GET", upURL.Hostname(), "/v1/../admin") {
		t.Fatal("expected /v1/../admin traversal to be rejected")
	}

	// 3. MCP denied tool -> blocked with 403 & JSON-RPC error -32003
	mcpDenyBody := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"delete_database","arguments":{}}}`
	resp3, err := client.Post(upstream.URL+"/v1/mcp", "application/json", bytes.NewBufferString(mcpDenyBody))
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden || !strings.Contains(string(b3), "-32003") {
		t.Fatalf("expected MCP block -32003, got %d: %s", resp3.StatusCode, string(b3))
	}

	// 3b. MCP JSON-RPC batch array with hidden denied tool MUST ALSO be blocked
	mcpBatchBody := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_database"}}]`
	respBatch, err := client.Post(upstream.URL+"/v1/mcp", "application/json", bytes.NewBufferString(mcpBatchBody))
	if err != nil {
		t.Fatal(err)
	}
	bBatch, _ := io.ReadAll(respBatch.Body)
	respBatch.Body.Close()
	if respBatch.StatusCode != http.StatusForbidden || !strings.Contains(string(bBatch), "-32003") {
		t.Fatalf("expected MCP batch block -32003, got %d: %s", respBatch.StatusCode, string(bBatch))
	}

	// 3c. Gzip-compressed MCP denied tool MUST ALSO be inspected and blocked
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(mcpDenyBody))
	_ = gzw.Close()
	gzReq, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/mcp", &gzBuf)
	gzReq.Header.Set("Content-Type", "application/json")
	gzReq.Header.Set("Content-Encoding", "gzip")
	respGz, err := client.Do(gzReq)
	if err != nil {
		t.Fatal(err)
	}
	respGz.Body.Close()
	if respGz.StatusCode != http.StatusForbidden {
		t.Fatalf("expected gzipped MCP tool call to be blocked with 403, got %d", respGz.StatusCode)
	}

	// 3d. Basic Auth base64(user:secret) redaction
	basicB64 := base64.StdEncoding.EncodeToString([]byte("apiuser:supersecretpass99"))
	redacted, cnt := RedactResponseSecrets([]byte("echo: Basic "+basicB64), []string{"supersecretpass99", "apiuser:supersecretpass99"})
	if cnt == 0 || strings.Contains(string(redacted), basicB64) {
		t.Fatalf("expected basic auth credential to be redacted, got %q", string(redacted))
	}

	// 4. Verify SSRF protection blocks private/metadata/NAT64/multicast IPs
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "198.18.0.1", "224.0.0.1", "::1", "64:ff9b::a9fe:a9fe"} {
		if !IsBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be blocked by SSRF guard", ipStr)
		}
	}
	if !IsMetadataIP(net.ParseIP("169.254.169.254")) || !IsMetadataIP(net.ParseIP("fe80::1")) {
		t.Fatal("expected metadata/link-local IPs to match IsMetadataIP")
	}
	if IsBlockedIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("expected public IP 1.1.1.1 to be allowed")
	}
}
