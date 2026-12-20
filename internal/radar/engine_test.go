package radar

import (
	"context"
	"os"
	"path/filepath"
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

func TestRadarScannerHardening(t *testing.T) {
	ctx := context.Background()

	// 1. Git flag injection, file://, ext::, and SSRF URLs must be rejected
	badURLs := []string{
		"--upload-pack=sh -c id",
		"-oProxyCommand=id",
		"file:///etc/passwd",
		"ext::sh -c touch /tmp/pwn",
		"ssh://git@github.com/org/repo.git",
		"http://127.0.0.1:8080/repo.git",
		"http://169.254.169.254/latest/meta-data/",
	}
	for _, u := range badURLs {
		if err := ValidateRepoURL(ctx, u, false); err == nil {
			t.Fatalf("expected repo URL %q to be rejected", u)
		}
	}
	// Cloud metadata remains blocked even when allowPrivate=true
	if err := ValidateRepoURL(ctx, "http://169.254.169.254/latest/meta-data/", true); err == nil {
		t.Fatal("expected metadata IP to stay blocked even with allowPrivate=true")
	}

	// 2. Git branch argument injection must be rejected
	for _, b := range []string{"--upload-pack=evil", "-q", "main..other", "a b", "bad~1"} {
		if err := ValidateBranch(b); err == nil {
			t.Fatalf("expected invalid branch %q to be rejected", b)
		}
	}
	if err := ValidateBranch("release/v1.0.0"); err != nil {
		t.Fatalf("expected valid branch to pass, got %v", err)
	}

	// 3. ScanDirectory must NOT follow symlinks to files outside the repo
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "ca.key")
	if err := os.WriteFile(secretFile, []byte("-----BEGIN EC PRIVATE KEY-----\nsecret\n-----END EC PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoDir := t.TempDir()
	if err := os.Symlink(secretFile, filepath.Join(repoDir, "linked.pem")); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(nil)
	matches, filesScanned, err := eng.ScanDirectory(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if filesScanned != 0 || len(matches) != 0 {
		t.Fatalf("symlink should have been skipped: filesScanned=%d matches=%v", filesScanned, matches)
	}

	// 4. sanitizedGitEnv must never inherit server secrets
	t.Setenv("BAOAN_MASTER_KEY", "super-secret-master-key")
	t.Setenv("BAOAN_DATABASE_URL", "postgres://secret")
	for _, kv := range sanitizedGitEnv(t.TempDir()) {
		if strings.HasPrefix(kv, "BAOAN_") {
			t.Fatalf("server env leaked into git subprocess env: %s", kv)
		}
	}

	// 5. RedactURLCredentials masks PATs in repo URLs
	redacted := RedactURLCredentials("https://oauth2:ghp_secretpat123456@github.com/org/repo.git")
	if strings.Contains(redacted, "ghp_secretpat123456") {
		t.Fatalf("URL credentials were not redacted: %s", redacted)
	}
}
