package agentvault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/dev-creations/baoan.io/internal/store"
)

// MatchHost checks if targetHost matches a rule pattern ("api.openai.com", "*.github.com", or "*").
func MatchHost(pattern, targetHost string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	targetHost = strings.ToLower(strings.TrimSpace(targetHost))
	if h, _, err := net.SplitHostPort(targetHost); err == nil {
		targetHost = h
	}
	targetHost = strings.TrimSuffix(strings.Trim(targetHost, "[]"), ".")
	if pattern == "" || targetHost == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".github.com"
		return strings.HasSuffix(targetHost, suffix) && len(targetHost) > len(suffix)
	}
	return pattern == targetHost
}

// hasPathTraversal detects raw or percent-encoded dot-segment / backslash traversal attempts.
func hasPathTraversal(reqPath, rawPath string) bool {
	for _, candidate := range []string{reqPath, rawPath} {
		if candidate == "" {
			continue
		}
		low := strings.ToLower(candidate)
		if strings.Contains(low, "\\") || strings.Contains(low, "%5c") || strings.Contains(low, "%2f") || strings.Contains(low, "%2e") {
			return true
		}
		for _, seg := range strings.Split(candidate, "/") {
			if seg == ".." || seg == "." {
				return true
			}
		}
	}
	return false
}

// NormalizeRequestPath cleans a URL path while preserving a trailing slash when present.
func NormalizeRequestPath(reqPath string) string {
	if reqPath == "" {
		return "/"
	}
	hasTrailingSlash := strings.HasSuffix(reqPath, "/")
	cleaned := path.Clean("/" + reqPath)
	if hasTrailingSlash && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

// RuleMatches checks whether an injection rule permits injecting its secret into the given request.
func RuleMatches(rule store.AgentInjectionRule, method, host, reqPath string) bool {
	return RuleMatchesWithRawPath(rule, method, host, reqPath, "")
}

// RuleMatchesWithRawPath enforces strict path-traversal rejection and path normalization before prefix matching.
func RuleMatchesWithRawPath(rule store.AgentInjectionRule, method, host, reqPath, rawPath string) bool {
	hostMatched := false
	for _, h := range rule.AllowedHosts {
		if MatchHost(h, host) {
			hostMatched = true
			break
		}
	}
	if !hostMatched {
		return false
	}

	if len(rule.AllowedMethods) > 0 {
		mMatched := false
		for _, m := range rule.AllowedMethods {
			if strings.EqualFold(strings.TrimSpace(m), method) || strings.TrimSpace(m) == "*" {
				mMatched = true
				break
			}
		}
		if !mMatched {
			return false
		}
	}

	if len(rule.AllowedPathPrefixes) > 0 {
		if hasPathTraversal(reqPath, rawPath) {
			return false
		}
		cleanPath := NormalizeRequestPath(reqPath)
		pMatched := false
		for _, pref := range rule.AllowedPathPrefixes {
			pref = strings.TrimSpace(pref)
			if pref == "" || pref == "*" {
				pMatched = true
				break
			}
			cleanPref := NormalizeRequestPath(pref)
			if strings.HasPrefix(cleanPath, cleanPref) {
				pMatched = true
				break
			}
		}
		if !pMatched {
			return false
		}
	}
	return true
}

// MCPToolCall represents a single JSON-RPC 2.0 MCP tools/call invocation.
type MCPToolCall struct {
	ToolName string
	RPCID    any
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func extractFromEnvelope(rpc rpcEnvelope) (MCPToolCall, bool) {
	if rpc.JSONRPC != "2.0" || rpc.Method != "tools/call" {
		return MCPToolCall{}, false
	}
	var params struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rpc.Params, &params); err != nil || params.Name == "" {
		return MCPToolCall{}, false
	}
	return MCPToolCall{ToolName: params.Name, RPCID: rpc.ID}, true
}

// ExtractMCPToolCalls inspects a JSON-RPC 2.0 request body (both single object and batch arrays)
// and returns every MCP tools/call invocation found.
func ExtractMCPToolCalls(body []byte) []MCPToolCall {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var batch []rpcEnvelope
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil
		}
		var calls []MCPToolCall
		for _, item := range batch {
			if call, ok := extractFromEnvelope(item); ok {
				calls = append(calls, call)
			}
		}
		return calls
	}
	var rpc rpcEnvelope
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		return nil
	}
	if call, ok := extractFromEnvelope(rpc); ok {
		return []MCPToolCall{call}
	}
	return nil
}

// ExtractMCPToolCall inspects a JSON-RPC request body to see if it invokes an MCP tool ("tools/call").
func ExtractMCPToolCall(body []byte) (toolName string, rpcID any, isMCPToolCall bool) {
	calls := ExtractMCPToolCalls(body)
	if len(calls) == 0 {
		return "", nil, false
	}
	return calls[0].ToolName, calls[0].RPCID, true
}

// EvaluateMCPPolicy returns true if toolName is allowed under the bundle's MCPPolicy.
func EvaluateMCPPolicy(policy store.MCPPolicy, toolName string) bool {
	if !policy.Enabled {
		return true
	}
	// Explicit deny always wins
	for _, deny := range policy.DenyTools {
		if globMatch(deny, toolName) {
			return false
		}
	}
	// If allow_tools is specified, tool must match at least one allow pattern
	if len(policy.AllowTools) > 0 {
		for _, allow := range policy.AllowTools {
			if globMatch(allow, toolName) {
				return true
			}
		}
		return false
	}
	return true
}

func globMatch(pattern, value string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return ok
}

func secretRedactionVariants(secrets []string) []string {
	seen := make(map[string]struct{}, len(secrets)*6)
	out := make([]string, 0, len(secrets)*6)
	add := func(v string) {
		if len(v) < 6 {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, sec := range secrets {
		if len(sec) < 6 {
			continue
		}
		add(sec)
		add(url.QueryEscape(sec))
		add(url.PathEscape(sec))
		add(base64.StdEncoding.EncodeToString([]byte(sec)))
		add(base64.RawStdEncoding.EncodeToString([]byte(sec)))
		add(base64.URLEncoding.EncodeToString([]byte(sec)))
		add(base64.RawURLEncoding.EncodeToString([]byte(sec)))
	}
	return out
}

// RedactResponseSecrets strips any leaked session secret (raw, URL-encoded, or Base64 variants) from upstream responses.
func RedactResponseSecrets(body []byte, secrets []string) ([]byte, int) {
	if len(body) == 0 || len(secrets) == 0 {
		return body, 0
	}
	variants := secretRedactionVariants(secrets)
	if len(variants) == 0 {
		return body, 0
	}
	text := string(body)
	total := 0
	const replacement = "[REDACTED_BY_BAOAN]"

	for _, v := range variants {
		if c := strings.Count(text, v); c > 0 {
			text = strings.ReplaceAll(text, v, replacement)
			total += c
		}
	}
	if total == 0 {
		return body, 0
	}
	return []byte(text), total
}

// RedactResponseHeaders strips any leaked session secret from upstream HTTP response headers.
func RedactResponseHeaders(h http.Header, secrets []string) int {
	if len(h) == 0 || len(secrets) == 0 {
		return 0
	}
	variants := secretRedactionVariants(secrets)
	if len(variants) == 0 {
		return 0
	}
	total := 0
	const replacement = "[REDACTED_BY_BAOAN]"
	for k, vals := range h {
		for i, val := range vals {
			updated := val
			for _, v := range variants {
				if c := strings.Count(updated, v); c > 0 {
					updated = strings.ReplaceAll(updated, v, replacement)
					total += c
				}
			}
			vals[i] = updated
		}
		h[k] = vals
	}
	return total
}
