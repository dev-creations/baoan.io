package vault

import "testing"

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
