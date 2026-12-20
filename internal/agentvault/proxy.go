package agentvault

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/store"
)

// SessionResolver decouples the proxy from Postgres for fast unit tests.
type SessionResolver interface {
	ResolveAgentToken(ctx context.Context, rawToken string) (*ResolvedSession, error)
	RecordAuditEvent(ctx context.Context, ev store.AgentAuditEvent)
	CA() *CAManager
}

// Proxy implements a Zero-Credential MITM Forward Proxy (HTTP + HTTPS CONNECT) with MCP tool filtering & response redaction.
type Proxy struct {
	resolver             SessionResolver
	allowPrivateUpstream bool
	transport            *http.Transport
}

func NewProxy(resolver SessionResolver, allowPrivateUpstream bool) *Proxy {
	tr := &http.Transport{
		DialContext:           NewSafeDialContext(allowPrivateUpstream),
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// Disable transparent gzip so we can inspect & redact upstream responses reliably
		DisableCompression: true,
	}
	return &Proxy{
		resolver:             resolver,
		allowPrivateUpstream: allowPrivateUpstream,
		transport:            tr,
	}
}

func (s *Service) NewProxy() *Proxy {
	return NewProxy(s, s.allowPrivateUpstream)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	// Plain HTTP forward proxy request (or direct reverse-proxy test call)
	rawToken := extractAgentToken(r)
	rs, err := p.resolver.ResolveAgentToken(r.Context(), rawToken)
	if err != nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Baoan Agent Vault"`)
		http.Error(w, "Baoan Agent Vault: "+err.Error(), http.StatusProxyAuthRequired)
		return
	}
	p.processAndForward(w, r, rs, "http")
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	rawToken := extractAgentToken(r)
	rs, err := p.resolver.ResolveAgentToken(r.Context(), rawToken)
	if err != nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Baoan Agent Vault"`)
		http.Error(w, "Baoan Agent Vault: "+err.Error(), http.StatusProxyAuthRequired)
		return
	}

	targetHost := r.Host
	// If bundle defaults to deny, reject CONNECT immediately when no rule permits targetHost
	if rs.Bundle.DefaultAction == "deny" {
		allowed := false
		for _, rule := range rs.Bundle.Rules {
			for _, h := range rule.AllowedHosts {
				if MatchHost(h, targetHost) {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			http.Error(w, "Baoan Agent Vault: target host not permitted by access bundle", http.StatusForbidden)
			return
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	// Tell client the tunnel is open
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	leafCert, err := p.resolver.CA().CertForHost(targetHost)
	if err != nil {
		slog.Error("agent vault cert generation failed", "host", targetHost, "err", err)
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		innerReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		// Re-verify session hasn't been revoked mid-connection
		freshRS, err := p.resolver.ResolveAgentToken(context.Background(), rawToken)
		if err != nil {
			writeRawHTTPResponse(tlsConn, http.StatusProxyAuthRequired, "text/plain", []byte("session revoked or expired"))
			return
		}
		innerReq.URL.Scheme = "https"
		if innerReq.Host == "" {
			innerReq.Host = targetHost
		} else if !sameHostTarget(innerReq.Host, targetHost) {
			writeRawHTTPResponse(tlsConn, http.StatusBadRequest, "text/plain", []byte("Baoan Agent Vault: inner Host header does not match CONNECT target"))
			return
		}
		innerReq.URL.Host = targetHost

		rec := &bufferedResponseWriter{header: make(http.Header)}
		p.processAndForward(rec, innerReq, freshRS, "https")
		if err := rec.writeTo(tlsConn); err != nil {
			return
		}
		if innerReq.Close {
			return
		}
	}
}

func sameHostTarget(a, b string) bool {
	norm := func(h string) string {
		h = strings.ToLower(strings.TrimSpace(h))
		if host, port, err := net.SplitHostPort(h); err == nil {
			if port == "443" || port == "80" {
				return strings.Trim(host, "[]")
			}
			return strings.Trim(host, "[]") + ":" + port
		}
		return strings.Trim(h, "[]")
	}
	return norm(a) == norm(b)
}

func (p *Proxy) processAndForward(w http.ResponseWriter, r *http.Request, rs *ResolvedSession, protocol string) {
	start := time.Now()
	sessID := rs.Session.ID

	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = protocol
	}
	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}

	// Read request body (capped at 10 MiB) so we can inspect MCP JSON-RPC calls cleanly
	var bodyBytes []byte
	if r.Body != nil {
		bodyBytes, _ = io.ReadAll(io.LimitReader(r.Body, 10<<20))
		r.Body.Close()
	}

	// 1. Inspect MCP JSON-RPC tool invocations (supports single objects, batch arrays, and gzip bodies)
	inspectBytes := bodyBytes
	if rs.Bundle.MCPPolicy.Enabled {
		if ce := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); ce != "" && ce != "identity" {
			if ce == "gzip" {
				gz, gzErr := gzip.NewReader(bytes.NewReader(bodyBytes))
				if gzErr != nil {
					http.Error(w, "Baoan Agent Vault: invalid gzip request body", http.StatusBadRequest)
					return
				}
				decoded, readErr := io.ReadAll(io.LimitReader(gz, 10<<20))
				_ = gz.Close()
				if readErr != nil {
					http.Error(w, "Baoan Agent Vault: failed to read gzip request body", http.StatusBadRequest)
					return
				}
				inspectBytes = decoded
			} else {
				http.Error(w, "Baoan Agent Vault: unsupported Content-Encoding when MCP policy is enabled", http.StatusUnsupportedMediaType)
				return
			}
		}
	}

	mcpTool := ""
	mcpCalls := ExtractMCPToolCalls(inspectBytes)
	if len(mcpCalls) > 0 {
		protocol = "mcp"
		mcpTool = mcpCalls[0].ToolName
		for _, call := range mcpCalls {
			if !EvaluateMCPPolicy(rs.Bundle.MCPPolicy, call.ToolName) {
				errResp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      call.RPCID,
					"error": map[string]any{
						"code":    -32003,
						"message": fmt.Sprintf("MCP tool %q blocked by Baoan Agent Vault policy", call.ToolName),
					},
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(errResp)
				p.resolver.RecordAuditEvent(context.Background(), store.AgentAuditEvent{
					SessionID:  &sessID,
					BundleID:   rs.Bundle.ID,
					Protocol:   "mcp",
					Method:     r.Method,
					TargetHost: targetHost,
					TargetPath: reqPath,
					MCPTool:    call.ToolName,
					Decision:   "blocked_mcp",
					StatusCode: http.StatusForbidden,
					LatencyMs:  int(time.Since(start).Milliseconds()),
				})
				return
			}
		}
	}

	// 2. Build outgoing request and strip proxy auth headers before upstream forwarding
	outURL := *r.URL
	outURL.Host = targetHost
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, "invalid target URL", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("X-Baoan-Agent-Session")
	outReq.Header.Del("Accept-Encoding") // ensure plain body for response redaction

	// 3. Evaluate Access Bundle rules and inject matching secrets strictly on pinned host+path+method
	injectedKeys := []string{}
	extraRedactionValues := []string{}
	for _, rule := range rs.Bundle.Rules {
		if !RuleMatchesWithRawPath(rule, r.Method, targetHost, reqPath, r.URL.RawPath) {
			continue
		}
		secVal, ok := rs.Secrets[rule.SecretKey]
		if !ok || secVal == "" {
			continue
		}
		applyInjection(outReq, rule, secVal)
		injectedKeys = append(injectedKeys, rule.SecretKey)
		if strings.EqualFold(strings.TrimSpace(rule.InjectAs), "basic") {
			extraRedactionValues = append(extraRedactionValues, rule.BasicUsername+":"+secVal)
		}
	}

	if len(injectedKeys) == 0 && rs.Bundle.DefaultAction == "deny" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Baoan Agent Vault: target host/path not permitted by access bundle",
			"host":  targetHost,
			"path":  reqPath,
		})
		p.resolver.RecordAuditEvent(context.Background(), store.AgentAuditEvent{
			SessionID:  &sessID,
			BundleID:   rs.Bundle.ID,
			Protocol:   protocol,
			Method:     r.Method,
			TargetHost: targetHost,
			TargetPath: reqPath,
			MCPTool:    mcpTool,
			Decision:   "blocked_host",
			StatusCode: http.StatusForbidden,
			LatencyMs:  int(time.Since(start).Milliseconds()),
		})
		return
	}

	// 4. Forward upstream via SSRF-protected transport
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		decision := "upstream_error"
		code := http.StatusBadGateway
		if errors.Is(err, ErrSSRFBlocked) {
			decision = "blocked_ssrf"
			code = http.StatusForbidden
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		p.resolver.RecordAuditEvent(context.Background(), store.AgentAuditEvent{
			SessionID:       &sessID,
			BundleID:        rs.Bundle.ID,
			Protocol:        protocol,
			Method:          r.Method,
			TargetHost:      targetHost,
			TargetPath:      reqPath,
			MCPTool:         mcpTool,
			Decision:        decision,
			StatusCode:      code,
			InjectedSecrets: injectedKeys,
			LatencyMs:       int(time.Since(start).Milliseconds()),
		})
		return
	}
	defer resp.Body.Close()

	// 5. Read & redact upstream response (both body AND headers) so secrets cannot be exfiltrated via echo endpoints
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	allSessionSecrets := make([]string, 0, len(rs.Secrets)+len(extraRedactionValues))
	for _, v := range rs.Secrets {
		allSessionSecrets = append(allSessionSecrets, v)
	}
	allSessionSecrets = append(allSessionSecrets, extraRedactionValues...)
	redactedBody, redactedCount := RedactResponseSecrets(respBody, allSessionSecrets)

	copyHeaders(w.Header(), resp.Header)
	redactedCount += RedactResponseHeaders(w.Header(), allSessionSecrets)
	w.Header().Del("Content-Length")
	w.Header().Set("X-Baoan-Proxy", "agent-vault")
	if redactedCount > 0 {
		w.Header().Set("X-Baoan-Redacted", fmt.Sprintf("%d", redactedCount))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(redactedBody)

	decision := "passthrough"
	if len(injectedKeys) > 0 {
		decision = "injected"
	}
	p.resolver.RecordAuditEvent(context.Background(), store.AgentAuditEvent{
		SessionID:             &sessID,
		BundleID:              rs.Bundle.ID,
		Protocol:              protocol,
		Method:                r.Method,
		TargetHost:            targetHost,
		TargetPath:            reqPath,
		MCPTool:               mcpTool,
		Decision:              decision,
		StatusCode:            resp.StatusCode,
		InjectedSecrets:       injectedKeys,
		RedactedResponseCount: redactedCount,
		LatencyMs:             int(time.Since(start).Milliseconds()),
	})
}

func applyInjection(req *http.Request, rule store.AgentInjectionRule, val string) {
	switch strings.ToLower(strings.TrimSpace(rule.InjectAs)) {
	case "", "bearer":
		req.Header.Set("Authorization", "Bearer "+val)
	case "header":
		hName := rule.HeaderName
		if hName == "" {
			hName = "Authorization"
		}
		req.Header.Set(hName, rule.HeaderPrefix+val)
	case "basic":
		creds := base64.StdEncoding.EncodeToString([]byte(rule.BasicUsername + ":" + val))
		req.Header.Set("Authorization", "Basic "+creds)
	case "query":
		param := rule.QueryParam
		if param == "" {
			param = "api_key"
		}
		q := req.URL.Query()
		q.Set(param, val)
		req.URL.RawQuery = q.Encode()
	}
}

func extractAgentToken(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("X-Baoan-Agent-Session")); h != "" {
		return h
	}
	pa := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if strings.HasPrefix(pa, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(pa, "Bearer "))
	}
	if strings.HasPrefix(pa, "Basic ") {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(pa, "Basic ")))
		if err == nil {
			user, pass, ok := strings.Cut(string(dec), ":")
			if ok && pass != "" {
				return pass
			}
			return user
		}
	}
	return ""
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// bufferedResponseWriter captures an HTTP response for writing back over a hijacked TLS MITM connection.
type bufferedResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (b *bufferedResponseWriter) Header() http.Header         { return b.header }
func (b *bufferedResponseWriter) WriteHeader(code int)        { b.status = code }
func (b *bufferedResponseWriter) Write(p []byte) (int, error) { return b.body.Write(p) }

func (b *bufferedResponseWriter) writeTo(conn net.Conn) error {
	status := b.status
	if status == 0 {
		status = http.StatusOK
	}
	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        b.header,
		Body:          io.NopCloser(bytes.NewReader(b.body.Bytes())),
		ContentLength: int64(b.body.Len()),
	}
	return resp.Write(conn)
}

func writeRawHTTPResponse(conn net.Conn, status int, contentType string, body []byte) {
	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{contentType}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	_ = resp.Write(conn)
}
