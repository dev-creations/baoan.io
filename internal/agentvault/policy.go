package agentvault

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path"
	"strings"

	"github.com/dev-creations/baoan.io/internal/store"
)

// MatchHost checks if targetHost matches a rule pattern ("api.openai.com", "*.github.com", or "*").
func MatchHost(pattern, targetHost string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	targetHost = strings.ToLower(strings.TrimSpace(targetHost))
	if h, _, ok := strings.Cut(targetHost, ":"); ok && !strings.Contains(targetHost, "]") {
		targetHost = h
	}
	if pattern == "" {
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

// RuleMatches checks whether an injection rule permits injecting its secret into the given request.
func RuleMatches(rule store.AgentInjectionRule, method, host, reqPath string) bool {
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
		pMatched := false
		for _, pref := range rule.AllowedPathPrefixes {
			pref = strings.TrimSpace(pref)
			if pref == "" || pref == "*" || strings.HasPrefix(reqPath, pref) {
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

// ExtractMCPToolCall inspects a JSON-RPC request body to see if it invokes an MCP tool ("tools/call").
func ExtractMCPToolCall(body []byte) (toolName string, rpcID any, isMCPToolCall bool) {
	if len(body) == 0 {
		return "", nil, false
	}
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil {
		return "", nil, false
	}
	if rpc.JSONRPC != "2.0" || rpc.Method != "tools/call" {
		return "", nil, false
	}
	var params struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rpc.Params, &params); err != nil || params.Name == "" {
		return "", rpc.ID, false
	}
	return params.Name, rpc.ID, true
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

// RedactResponseSecrets strips any leaked session secret (raw, URL-encoded, or Base64) from upstream responses.
func RedactResponseSecrets(body []byte, secrets []string) ([]byte, int) {
	if len(body) == 0 || len(secrets) == 0 {
		return body, 0
	}
	text := string(body)
	total := 0
	const replacement = "[REDACTED_BY_BAOAN]"

	for _, sec := range secrets {
		if len(sec) < 6 {
			continue
		}
		variants := []string{
			sec,
			url.QueryEscape(sec),
			base64.StdEncoding.EncodeToString([]byte(sec)),
		}
		for _, v := range variants {
			if v == "" {
				continue
			}
			if c := strings.Count(text, v); c > 0 {
				text = strings.ReplaceAll(text, v, replacement)
				total += c
			}
		}
	}
	if total == 0 {
		return body, 0
	}
	return []byte(text), total
}
