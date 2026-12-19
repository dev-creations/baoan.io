package agentvault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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

	// Echo upstream that reflects received Authorization header (to test Response Redaction!)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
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

	// 2. Disallowed path -> blocked with 403
	resp2, err := client.Get(upstream.URL + "/admin/steal")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed path, got %d", resp2.StatusCode)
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

	// 4. Verify SSRF protection blocks private/metadata IPs
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "::1"} {
		if !IsBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be blocked by SSRF guard", ipStr)
		}
	}
	if IsBlockedIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("expected public IP 1.1.1.1 to be allowed")
	}
}
