package crypto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEnvelopeEncryptionAndAADBinding(t *testing.T) {
	master, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCipher(master)
	if err != nil {
		t.Fatal(err)
	}

	dek, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dekAAD := ProjectDEKAAD("proj-1", 1)
	encDEK, dekNonce, err := c.EncryptWithMaster(dek, dekAAD)
	if err != nil {
		t.Fatal(err)
	}

	// Decrypt DEK with correct AAD
	decDEK, err := c.DecryptWithMaster(encDEK, dekNonce, dekAAD)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dek, decDEK) {
		t.Fatal("DEK mismatch")
	}

	// Tampered AAD must fail
	if _, err := c.DecryptWithMaster(encDEK, dekNonce, ProjectDEKAAD("proj-2", 1)); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}

	// Secret encryption
	secAAD := SecretAAD("proj-1", "env-prod", "STRIPE_KEY", 1)
	ct1, n1, err := EncryptAESGCM(decDEK, []byte("sk_live_supersecret"), secAAD)
	if err != nil {
		t.Fatal(err)
	}
	ct2, n2, err := EncryptAESGCM(decDEK, []byte("sk_live_supersecret"), secAAD)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(n1, n2) || bytes.Equal(ct1, ct2) {
		t.Fatal("nonces and ciphertexts must be unique per encryption")
	}

	pt, err := DecryptAESGCM(decDEK, ct1, n1, secAAD)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "sk_live_supersecret" {
		t.Fatalf("unexpected plaintext: %s", string(pt))
	}

	// Cross-env AAD replay must fail
	if _, err := DecryptAESGCM(decDEK, ct1, n1, SecretAAD("proj-1", "env-dev", "STRIPE_KEY", 1)); err == nil {
		t.Fatal("expected cross-environment AAD replay to fail")
	}
}

func TestPasswordHashingAndRedactedType(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("correct-horse-battery-staple", hash) {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("expected wrong password to fail")
	}

	r := Redacted("super-secret-value")
	if r.String() != "[REDACTED]" {
		t.Fatalf("expected [REDACTED], got %q", r.String())
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "super-secret") {
		t.Fatalf("redacted secret leaked into JSON: %s", string(b))
	}

	// Malformed or DoS-sized Argon2id parameters must be rejected cleanly
	if VerifyPassword("anything", "$argon2id$v=19$m=99999999,t=3,p=1$c2FsdA$aGFzaA") {
		t.Fatal("expected excessive memory parameter to be rejected")
	}
	if VerifyPassword("anything", "$argon2id$v=19$m=65536,t=99,p=1$c2FsdA$aGFzaA") {
		t.Fatal("expected excessive iterations parameter to be rejected")
	}
	VerifyDummyPassword("non-existent-user-password")
}

func TestSyncConfigAADScopeBinding(t *testing.T) {
	if got := string(SyncConfigAAD("proj-1", "conn-9")); got != "baoan:sync-conn:proj-1:conn-9" {
		t.Fatalf("unexpected project SyncConfigAAD: %q", got)
	}
	if got := string(SyncConfigAAD("", "conn-9")); got != "baoan:sync-conn:org:conn-9" {
		t.Fatalf("unexpected org SyncConfigAAD: %q", got)
	}
}
