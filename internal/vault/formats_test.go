package vault

import (
	"strings"
	"testing"

	"github.com/dev-creations/baoan.io/internal/store"
)

func TestSlugifyAndNormalizeFolder(t *testing.T) {
	if got := Slugify("Core API_v2!"); got != "core-api-v2" {
		t.Fatalf("Slugify unexpected: %q", got)
	}
	if got := Slugify("   !!!"); !strings.HasPrefix(got, "project-") {
		t.Fatalf("Slugify empty fallback unexpected: %q", got)
	}
	cases := map[string]string{
		"":         "/",
		"/":        "/",
		"api":      "/api",
		"/api/":    "/api",
		"api/v1/":  "/api/v1",
	}
	for in, want := range cases {
		if got := NormalizeFolder(in); got != want {
			t.Fatalf("NormalizeFolder(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatExportAllFormats(t *testing.T) {
	secs := []store.Secret{
		{Key: "SIMPLE", Value: "plain123"},
		{Key: "COMPLEX", Value: "line1\nwith \"quotes\" #hash"},
	}

	out, ct, err := FormatExport(secs, "dotenv")
	if err != nil || !strings.Contains(ct, "text/plain") {
		t.Fatalf("dotenv export failed: (%q, %v)", ct, err)
	}
	if !strings.Contains(out, "SIMPLE=plain123\n") || !strings.Contains(out, `COMPLEX="line1\nwith \"quotes\" #hash"`) {
		t.Fatalf("unexpected dotenv output:\n%s", out)
	}
	// Round-trip dotenv export back through ParseImport
	rt, err := ParseImport(out, "dotenv")
	if err != nil || rt["SIMPLE"] != "plain123" || !strings.Contains(rt["COMPLEX"], "line1\nwith") {
		t.Fatalf("round-trip failed: (%+v, %v)", rt, err)
	}

	jOut, jCT, err := FormatExport(secs, "json")
	if err != nil || jCT != "application/json" || !strings.Contains(jOut, `"SIMPLE": "plain123"`) {
		t.Fatalf("json export failed: (%q, %q, %v)", jCT, jOut, err)
	}

	yOut, yCT, err := FormatExport(secs, "yaml")
	if err != nil || yCT != "application/x-yaml" || !strings.Contains(yOut, "SIMPLE: plain123") {
		t.Fatalf("yaml export failed: (%q, %q, %v)", yCT, yOut, err)
	}

	if _, _, err := FormatExport(secs, "xml"); err == nil {
		t.Fatalf("expected error for unsupported export format")
	}
}

func TestParseImportFormatsAndEdgeCases(t *testing.T) {
	// Wrapped Infisical format
	wrapped := `{"secrets":[{"secretKey":"A","secretValue":"1"},{"key":"B","value":"2"}]}`
	m, err := ParseImport(wrapped, "infisical")
	if err != nil || m["A"] != "1" || m["B"] != "2" {
		t.Fatalf("wrapped infisical failed: (%+v, %v)", m, err)
	}

	// Empty input returns empty map
	if m, err := ParseImport("   ", "auto"); err != nil || len(m) != 0 {
		t.Fatalf("empty import failed: (%+v, %v)", m, err)
	}

	// Invalid JSON returns error
	if _, err := ParseImport("{bad json", "json"); err == nil {
		t.Fatalf("expected error on invalid json")
	}

	// Unsupported format returns error
	if _, err := ParseImport("A=1", "toml"); err == nil {
		t.Fatalf("expected error on unsupported format")
	}
}
