package auth

import (
	"strings"
	"testing"
)

func TestObfuscateTokenPrefixAndActorLabel(t *testing.T) {
	if got := ObfuscateTokenPrefix(""); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
	if got := ObfuscateTokenPrefix("bn_live_abcd1234efgh"); got != "bn_live_abcd…" {
		t.Fatalf("expected truncated prefix bn_live_abcd…, got %q", got)
	}
	if got := ObfuscateTokenPrefix("bn_live_12"); got != "bn_live_12…" {
		t.Fatalf("expected short prefix with ellipsis, got %q", got)
	}

	user := &Principal{Type: "user", Email: "alice@example.com"}
	if got := user.ActorLabel(); got != "alice@example.com" {
		t.Fatalf("expected user email, got %q", got)
	}

	tok := &Principal{
		Type:        "service_token",
		Name:        "CI Deploy",
		TokenPrefix: "bn_live_9z8y7x6w",
	}
	got := tok.ActorLabel()
	if got != "token:CI Deploy (bn_live_9z8y…)" {
		t.Fatalf("unexpected service token actor label: %q", got)
	}
	if strings.Contains(got, "7x6w") {
		t.Fatalf("actor label leaked tail of token prefix: %q", got)
	}
}
