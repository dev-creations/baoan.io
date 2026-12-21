package vault

import (
	"bufio"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dev-creations/baoan.io/internal/store"
	"gopkg.in/yaml.v3"
)

type importSecretItem struct {
	SecretKey   string `json:"secretKey"`
	SecretValue string `json:"secretValue"`
	Key         string `json:"key"`
	Value       string `json:"value"`
}

func extractSecretItems(items []importSecretItem) map[string]string {
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v := item.SecretKey, item.SecretValue
		if k == "" {
			k, v = item.Key, item.Value
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// ParseImport parses .env, flat JSON object, or Infisical JSON export ({ "secrets": [...] } or [ { "secretKey": ..., "secretValue": ... } ]).
func ParseImport(raw, format string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]string{}, nil
	}
	if format == "" || format == "auto" {
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			format = "json"
		} else {
			format = "dotenv"
		}
	}
	switch format {
	case "json", "infisical":
		var infArr []importSecretItem
		if err := json.Unmarshal([]byte(raw), &infArr); err == nil && len(infArr) > 0 {
			return extractSecretItems(infArr), nil
		}
		var wrapped struct {
			Secrets []importSecretItem `json:"secrets"`
		}
		if err := json.Unmarshal([]byte(raw), &wrapped); err == nil && len(wrapped.Secrets) > 0 {
			return extractSecretItems(wrapped.Secrets), nil
		}
		var flat map[string]any
		if err := json.Unmarshal([]byte(raw), &flat); err != nil {
			return nil, fmt.Errorf("invalid json import: %w", err)
		}
		out := make(map[string]string, len(flat))
		for k, v := range flat {
			out[k] = fmt.Sprint(v)
		}
		return out, nil

	case "dotenv":
		out := map[string]string{}
		scanner := bufio.NewScanner(strings.NewReader(raw))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			idx := strings.IndexByte(line, '=')
			if idx <= 0 {
				continue
			}
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
				v = v[1 : len(v)-1]
			}
			v = strings.ReplaceAll(v, `\n`, "\n")
			if k != "" {
				out[k] = v
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported import format %q", format)
	}
}

// FormatDotenvMap renders a key-value secret map in deterministic sorted .env format.
func FormatDotenvMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		v := m[k]
		if strings.ContainsAny(v, " \t\n\"'#") {
			escaped := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`), "\n", `\n`)
			fmt.Fprintf(&b, "%s=\"%s\"\n", k, escaped)
		} else {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	return b.String()
}

// FormatExport renders secrets as dotenv, json, or yaml.
func FormatExport(secrets []store.Secret, format string) (string, string, error) {
	m := make(map[string]string, len(secrets))
	for _, s := range secrets {
		m[s.Key] = s.Value
	}
	switch strings.ToLower(format) {
	case "", "dotenv", "env":
		return FormatDotenvMap(m), "text/plain; charset=utf-8", nil
	case "json":
		b, err := json.MarshalIndent(m, "", "  ")
		return string(b), "application/json", err
	case "yaml", "yml":
		b, err := yaml.Marshal(m)
		return string(b), "application/x-yaml", err
	default:
		return "", "", fmt.Errorf("unsupported export format %q", format)
	}
}
