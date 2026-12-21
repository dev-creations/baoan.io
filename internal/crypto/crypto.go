package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize   = 32
	NonceSize = 12
)

// Redacted wraps sensitive strings so they are never accidentally serialized into logs or JSON.
type Redacted string

func (r Redacted) String() string                { return "[REDACTED]" }
func (r Redacted) GoString() string              { return "[REDACTED]" }
func (r Redacted) LogValue() slog.Value          { return slog.StringValue("[REDACTED]") }
func (r Redacted) MarshalJSON() ([]byte, error)  { return json.Marshal("[REDACTED]") }
func (r Redacted) UnsafeValue() string           { return string(r) }

// Cipher holds the root master key and implements AES-256-GCM envelope encryption.
type Cipher struct {
	masterKey []byte
}

func NewCipher(masterKey []byte) (*Cipher, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", KeySize, len(masterKey))
	}
	cp := make([]byte, KeySize)
	copy(cp, masterKey)
	return &Cipher{masterKey: cp}, nil
}

// GenerateKey returns a cryptographically secure 32-byte key (DEK).
func GenerateKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, fmt.Errorf("generate random key: %w", err)
	}
	return k, nil
}

// EncryptWithMaster encrypts arbitrary plaintext (such as a project DEK or sync config)
// using the root master key and authenticated associated data (AAD).
func (c *Cipher) EncryptWithMaster(plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	return EncryptAESGCM(c.masterKey, plaintext, aad)
}

// DecryptWithMaster decrypts data previously encrypted with EncryptWithMaster.
func (c *Cipher) DecryptWithMaster(ciphertext, nonce, aad []byte) ([]byte, error) {
	return DecryptAESGCM(c.masterKey, ciphertext, nonce, aad)
}

// EncryptAESGCM encrypts plaintext using AES-256-GCM with a freshly generated 12-byte nonce.
func EncryptAESGCM(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	if len(key) != KeySize {
		return nil, nil, fmt.Errorf("invalid AES-256 key length: %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// DecryptAESGCM decrypts AES-256-GCM ciphertext and verifies the AAD tag.
func DecryptAESGCM(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid AES-256 key length: %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size: %d", len(nonce))
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed (invalid key, ciphertext, or AAD): %w", err)
	}
	return pt, nil
}

// ProjectDEKAAD builds a deterministic AAD binding a DEK to its project and key version.
func ProjectDEKAAD(projectID string, keyVersion int) []byte {
	return []byte(fmt.Sprintf("baoan:project-dek:%s:v%d", projectID, keyVersion))
}

// SecretAAD binds a secret's ciphertext strictly to its project, environment, key name, and version.
func SecretAAD(projectID, envID, keyName string, version int) []byte {
	return []byte(fmt.Sprintf("baoan:secret:%s:%s:%s:v%d", projectID, envID, keyName, version))
}

// SyncConfigAAD binds encrypted sync connection credentials to their scope (project ID or "org") and connection ID.
func SyncConfigAAD(projectID, connectionID string) []byte {
	scope := projectID
	if scope == "" {
		scope = "org"
	}
	return []byte(fmt.Sprintf("baoan:sync-conn:%s:%s", scope, connectionID))
}

// RadarWebhookAAD binds an encrypted Radar webhook secret to its project and source ID.
func RadarWebhookAAD(projectID, sourceID string) []byte {
	return []byte(fmt.Sprintf("baoan:radar-webhook:%s:%s", projectID, sourceID))
}

// RadarAccessTokenAAD binds an encrypted Radar private-repo access token to its project and source ID.
func RadarAccessTokenAAD(projectID, sourceID string) []byte {
	return []byte(fmt.Sprintf("baoan:radar-token:%s:%s", projectID, sourceID))
}

// SSOProviderAAD binds an encrypted SSO OAuth/OIDC client secret to its provider identifier.
func SSOProviderAAD(provider string) []byte {
	return []byte(fmt.Sprintf("baoan:sso-provider:%s", provider))
}

// UserTOTPAAD binds an encrypted user TOTP secret to its user ID.
func UserTOTPAAD(userID string) []byte {
	return []byte(fmt.Sprintf("baoan:user-totp:%s", userID))
}

// SMTPSettingsAAD binds the encrypted SMTP password to the singleton SMTP settings row.
func SMTPSettingsAAD() []byte {
	return []byte("baoan:smtp-settings:default")
}

// HashPassword hashes a user password with Argon2id (64 MiB, 3 iterations, 1 thread).
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 3, 64*1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against an Argon2id encoded hash,
// parsing m/t/p parameters from the PHC string.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var (
		memory      uint32
		iterations  uint32
		parallelism uint8
	)
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			memory = uint32(n)
		case "t":
			iterations = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return false
			}
			parallelism = uint8(n)
		default:
			return false
		}
	}
	// Reject malformed or DoS-sized parameter sets (cap memory at 256 MiB, iterations at 16)
	if memory < 8*1024 || memory > 256*1024 || iterations < 1 || iterations > 16 || parallelism < 1 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 || len(expectedHash) > 128 {
		return false
	}
	actualHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}

// VerifyDummyPassword performs a constant-cost Argon2id derivation to mitigate
// user-enumeration timing side channels when an email does not exist.
func VerifyDummyPassword(password string) {
	_ = argon2.IDKey([]byte(password), []byte("baoan-dummy-salt"), 3, 64*1024, 1, 32)
}

// GeneratePrefixedToken creates a high-entropy token with a recognizable prefix (e.g. "bn_live_", "bn_ag_").
func GeneratePrefixedToken(prefix string) (plaintext, displayPrefix, sha256Hex string, err error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", "", err
	}
	token := prefix + base64.RawURLEncoding.EncodeToString(raw)
	dispLen := len(prefix) + 8
	if dispLen > len(token) {
		dispLen = len(token)
	}
	return token, token[:dispLen], HashToken(token), nil
}

// HashToken returns the hex-encoded SHA-256 digest of a bearer/session token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// RedactPreview returns a safe partial preview of a secret (e.g., "sk-li****89ab").
func RedactPreview(s string) string {
	n := len(s)
	if n <= 8 {
		return "********"
	}
	if n <= 14 {
		return s[:2] + "****" + s[n-2:]
	}
	return s[:4] + "****" + s[n-4:]
}
