package vault

import (
	"testing"

	"github.com/dev-creations/baoan.io/internal/store"
)

func TestParseImportFormats(t *testing.T) {
	dotenv := `
# Comment
DATABASE_URL="postgres://user:pass@localhost:5432/app"
export API_KEY=sk_live_12345
MULTILINE="line1\nline2"
`
	m, err := ParseImport(dotenv, "dotenv")
	if err != nil {
		t.Fatal(err)
	}
	if m["DATABASE_URL"] != "postgres://user:pass@localhost:5432/app" || m["API_KEY"] != "sk_live_12345" || m["MULTILINE"] != "line1\nline2" {
		t.Fatalf("unexpected dotenv parse: %#v", m)
	}

	infJSON := `{"secrets":[{"secretKey":"STRIPE_KEY","secretValue":"sk_test_abc"},{"secretKey":"OPENAI_KEY","secretValue":"sk-proj-xyz"}]}`
	m2, err := ParseImport(infJSON, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if m2["STRIPE_KEY"] != "sk_test_abc" || m2["OPENAI_KEY"] != "sk-proj-xyz" {
		t.Fatalf("unexpected infisical parse: %#v", m2)
	}
}

func TestValidateCoolifyTargets(t *testing.T) {
	clean, err := ValidateCoolifyTargets([]store.CoolifyEnvTarget{
		{Label: " API ", ResourceType: "", ResourceUUID: " app-123 ", IsPreview: false},
		{Label: "Worker", ResourceType: "SERVICES", ResourceUUID: "svc-456", IsPreview: true},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(clean) != 2 || clean[0].Label != "API" || clean[0].ResourceType != "application" || clean[0].ResourceUUID != "app-123" {
		t.Fatalf("unexpected normalized first target: %+v", clean)
	}
	if clean[1].ResourceType != "service" || !clean[1].IsPreview {
		t.Fatalf("unexpected normalized second target: %+v", clean[1])
	}

	// Same UUID with different preview scope is valid
	if _, err := ValidateCoolifyTargets([]store.CoolifyEnvTarget{
		{ResourceType: "application", ResourceUUID: "app-123", IsPreview: false},
		{ResourceType: "application", ResourceUUID: "app-123", IsPreview: true},
	}); err != nil {
		t.Fatalf("expected different preview scopes to be allowed: %v", err)
	}

	// Reject duplicate, traversal, empty UUID, and invalid resource type
	for name, bad := range map[string][]store.CoolifyEnvTarget{
		"empty_uuid": {{ResourceUUID: "  "}},
		"traversal":  {{ResourceUUID: "../servers"}},
		"slash":      {{ResourceUUID: "a/b"}},
		"bad_type":   {{ResourceType: "database", ResourceUUID: "db-1"}},
		"duplicate": {
			{ResourceType: "application", ResourceUUID: "app-1", IsPreview: false},
			{ResourceType: "application", ResourceUUID: "app-1", IsPreview: false},
		},
	} {
		if _, err := ValidateCoolifyTargets(bad); err == nil {
			t.Fatalf("case %s: expected validation error, got nil", name)
		}
	}
}
