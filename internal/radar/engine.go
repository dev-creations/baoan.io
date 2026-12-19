package radar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
)

type CompiledRule struct {
	RuleID           string
	Name             string
	Severity         string
	EntropyThreshold float64
	Regex            *regexp.Regexp
	Builtin          bool
}

type Match struct {
	RuleID               string `json:"rule_id"`
	RuleName             string `json:"rule_name"`
	Severity             string `json:"severity"`
	FilePath             string `json:"file_path"`
	LineNumber           int    `json:"line_number"`
	CommitSHA            string `json:"commit_sha,omitempty"`
	Author               string `json:"author,omitempty"`
	Fingerprint          string `json:"fingerprint"`
	MatchPreviewRedacted string `json:"match_preview_redacted"`
}

func BuiltinRules() []store.RadarRule {
	return []store.RadarRule{
		{RuleID: "aws-access-key", Name: "AWS Access Key ID", Pattern: `\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "github-pat", Name: "GitHub Personal Access Token", Pattern: `\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "github-oauth", Name: "GitHub OAuth / App Token", Pattern: `\b((?:gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "gitlab-pat", Name: "GitLab Personal Access Token", Pattern: `\b(glpat-[A-Za-z0-9\-_]{20,})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "openai-api-key", Name: "OpenAI API Key", Pattern: `\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "anthropic-api-key", Name: "Anthropic API Key", Pattern: `\b(sk-ant-api03-[A-Za-z0-9\-_]{20,})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "stripe-live-key", Name: "Stripe Live Secret Key", Pattern: `\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "stripe-test-key", Name: "Stripe Test Secret Key", Pattern: `\b((?:sk|rk)_test_[0-9a-zA-Z]{16,})\b`, Severity: "medium", Enabled: true, Builtin: true},
		{RuleID: "google-api-key", Name: "Google API Key", Pattern: `\b(AIza[0-9A-Za-z\-_]{35})\b`, Severity: "high", Enabled: true, Builtin: true},
		{RuleID: "slack-token", Name: "Slack Bot / User Token", Pattern: `\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})\b`, Severity: "high", Enabled: true, Builtin: true},
		{RuleID: "slack-webhook", Name: "Slack Incoming Webhook", Pattern: `(https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24})`, Severity: "high", Enabled: true, Builtin: true},
		{RuleID: "private-key-pem", Name: "Private Key Block (PEM)", Pattern: `(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "database-url", Name: "Database Connection URI with Password", Pattern: `((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]{4,}@[^\s'"]+)`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "jwt-token", Name: "Hardcoded JSON Web Token (JWT)", Pattern: `\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b`, Severity: "medium", Enabled: true, Builtin: true},
		{RuleID: "sendgrid-api-key", Name: "SendGrid API Key", Pattern: `\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b`, Severity: "high", Enabled: true, Builtin: true},
		{RuleID: "twilio-api-key", Name: "Twilio API Key", Pattern: `\b(SK[0-9a-fA-F]{32})\b`, Severity: "high", Enabled: true, Builtin: true},
		{RuleID: "baoan-token", Name: "Baoan Service or Agent Token", Pattern: `\b(bn_(?:live|ag|sess)_[A-Za-z0-9_\-]{20,})\b`, Severity: "critical", Enabled: true, Builtin: true},
		{RuleID: "generic-high-entropy-secret", Name: "Generic High-Entropy Secret Assignment", Pattern: `(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9/+=_\-]{16,})["']?`, EntropyThreshold: 3.6, Severity: "high", Enabled: true, Builtin: true},
	}
}

type Engine struct {
	rules []CompiledRule
}

func NewEngine(customRules []store.RadarRule) *Engine {
	all := make([]store.RadarRule, 0, len(BuiltinRules())+len(customRules))
	all = append(all, BuiltinRules()...)
	all = append(all, customRules...)

	compiled := make([]CompiledRule, 0, len(all))
	for _, r := range all {
		if !r.Enabled {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, CompiledRule{
			RuleID:           r.RuleID,
			Name:             r.Name,
			Severity:         r.Severity,
			EntropyThreshold: r.EntropyThreshold,
			Regex:            re,
			Builtin:          r.Builtin,
		})
	}
	return &Engine{rules: compiled}
}

// ScanText scans a file or diff string line-by-line and returns deduplicated, redacted findings.
func (e *Engine) ScanText(content, filePath, commitSHA, author string) []Match {
	lines := strings.Split(content, "\n")
	seen := map[string]bool{}
	var out []Match

	for idx, line := range lines {
		if len(line) > 8192 || strings.Contains(line, "baoan:ignore") {
			continue
		}
		for _, rule := range e.rules {
			submatches := rule.Regex.FindAllStringSubmatch(line, -1)
			for _, sm := range submatches {
				val := sm[0]
				if len(sm) > 1 && sm[1] != "" {
					val = sm[1]
				}
				if isPlaceholder(val) {
					continue
				}
				if rule.EntropyThreshold > 0 && ShannonEntropy(val) < rule.EntropyThreshold {
					continue
				}
				fp := Fingerprint(rule.RuleID, filePath, val)
				if seen[fp] {
					continue
				}
				seen[fp] = true
				out = append(out, Match{
					RuleID:               rule.RuleID,
					RuleName:             rule.Name,
					Severity:             rule.Severity,
					FilePath:             filePath,
					LineNumber:           idx + 1,
					CommitSHA:            commitSHA,
					Author:               author,
					Fingerprint:          fp,
					MatchPreviewRedacted: crypto.RedactPreview(val),
				})
			}
		}
	}
	return out
}

func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]float64)
	total := 0.0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	for _, c := range counts {
		p := c / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func Fingerprint(ruleID, filePath, secretValue string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", ruleID, filePath, secretValue)))
	return hex.EncodeToString(h[:])
}

var placeholderHints = []string{
	"example", "placeholder", "changeme", "your_api_key", "your-api-key",
	"dummy", "fake_secret", "test_secret_placeholder", "xxxxxxxx", "00000000", "1234567890abcdef",
	"redacted", "not-a-secret",
}

func isPlaceholder(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" {
		return true
	}
	for _, h := range placeholderHints {
		if strings.Contains(low, h) {
			return true
		}
	}
	return false
}
