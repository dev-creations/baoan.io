package radar

import (
	"strings"
	"testing"
)

func TestRadarEngineDetectsLeaksAndFiltersPlaceholders(t *testing.T) {
	eng := NewEngine(nil)

	sample := `
# Safe placeholders should be ignored
OPENAI_API_KEY=sk-proj-example_placeholder_do_not_alert
PASSWORD=changeme1234567890

# Real-looking leaked secrets
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY
GITHUB_TOKEN=ghp_A9kL2mN8pQ4rS7tU1vW5xY3zB6cD0eF9gH2j
STRIPE_KEY=sk_live_51Nx98abCdEfGhIjKlMnOpQr
DB_URL=postgres://admin:S3cr3tP4ssw0rd!@db.internal:5432/prod
`
	matches := eng.ScanText(sample, "config.env", "abc1234", "alice")
	if len(matches) < 4 {
		t.Fatalf("expected at least 4 findings, got %d: %#v", len(matches), matches)
	}

	foundRules := map[string]bool{}
	for _, m := range matches {
		foundRules[m.RuleID] = true
		if strings.Contains(m.MatchPreviewRedacted, "S3cr3tP4ssw0rd!") || strings.Contains(m.MatchPreviewRedacted, "AKIAIOSFODNN7REALKEY") {
			t.Fatalf("raw secret leaked into redacted preview: %s", m.MatchPreviewRedacted)
		}
	}
	for _, want := range []string{"aws-access-key", "github-pat", "stripe-live-key", "database-url"} {
		if !foundRules[want] {
			t.Fatalf("expected rule %q to trigger, found: %v", want, foundRules)
		}
	}
}
