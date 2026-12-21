package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rsc.io/qr"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	recoveryCodeCount = 8
)

var recoveryAlphabet = []byte("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") // unambiguous 32-char Crockford-like set

// TOTPSetupResponse holds the newly generated TOTP secret, otpauth URI, and inline QR SVG.
type TOTPSetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	QRSVG      string `json:"qr_svg"`
}

// GenerateTOTPCode computes the 6-digit RFC 6238 SHA-1 TOTP code for secretBase32 at time t.
func GenerateTOTPCode(secretBase32 string, t time.Time) (string, error) {
	step := t.UTC().Unix() / totpPeriodSeconds
	return totpAtStep(secretBase32, step)
}

func totpAtStep(secretBase32 string, step int64) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid TOTP secret")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyTOTPCode validates a 6-digit TOTP code allowing ±1 30-second window for clock skew.
// Returns the matched step number for replay protection.
func VerifyTOTPCode(secretBase32, code string, t time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	nowStep := t.UTC().Unix() / totpPeriodSeconds
	for _, delta := range []int64{0, -1, 1} {
		step := nowStep + delta
		expected, err := totpAtStep(secretBase32, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// RenderQRSVG renders a compact, crisp, CSP-safe inline SVG QR code for an otpauth:// URI.
func RenderQRSVG(content string) (string, error) {
	c, err := qr.Encode(content, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 2
	dim := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="184" height="184" shape-rendering="crispEdges">`, dim, dim)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#0b0d11" d="`)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

type mfaChallengePayload struct {
	UserID    string `json:"u"`
	ExpiresAt int64  `json:"e"`
}

func (s *Service) mfaChallengeMACKey() []byte {
	h := sha256.New()
	h.Write([]byte("baoan:mfa-challenge-key:v1:"))
	if s.cfg != nil && len(s.cfg.MasterKey) > 0 {
		h.Write(s.cfg.MasterKey)
	}
	return h.Sum(nil)
}

// SignMFAChallenge issues a 5-minute HMAC-signed token bound to userID after password verification.
func (s *Service) SignMFAChallenge(userID string) (string, error) {
	raw, err := json.Marshal(mfaChallengePayload{
		UserID:    userID,
		ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.mfaChallengeMACKey())
	mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

// VerifyMFAChallenge validates the HMAC signature and expiry and returns the bound userID.
func (s *Service) VerifyMFAChallenge(token string) (string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", &StatusError{Code: http.StatusUnauthorized, Message: "invalid or expired MFA challenge — please sign in again"}
	}
	mac := hmac.New(sha256.New, s.mfaChallengeMACKey())
	mac.Write([]byte(parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) != 1 {
		return "", &StatusError{Code: http.StatusUnauthorized, Message: "invalid or expired MFA challenge — please sign in again"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", &StatusError{Code: http.StatusUnauthorized, Message: "invalid MFA challenge"}
	}
	var p mfaChallengePayload
	if err := json.Unmarshal(raw, &p); err != nil || p.UserID == "" || time.Now().Unix() > p.ExpiresAt {
		return "", &StatusError{Code: http.StatusUnauthorized, Message: "MFA challenge expired — please sign in again"}
	}
	return p.UserID, nil
}

func generateRecoveryCodes(n int) ([]string, error) {
	codes := make([]string, 0, n)
	buf := make([]byte, 8)
	for i := 0; i < n; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		var raw [8]byte
		for j := 0; j < 8; j++ {
			raw[j] = recoveryAlphabet[int(buf[j])%len(recoveryAlphabet)]
		}
		codes = append(codes, string(raw[:4])+"-"+string(raw[4:]))
	}
	return codes, nil
}

func normalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// BeginTOTPSetup generates and encrypts a pending TOTP secret for the user and returns QR + otpauth URI.
func (s *Service) BeginTOTPSetup(ctx context.Context, userID string) (*TOTPSetupResponse, error) {
	if s.cipher == nil {
		return nil, errors.New("encryption cipher not initialized")
	}
	var email string
	var enabled bool
	err := s.store.Pool.QueryRow(ctx, `SELECT email, totp_enabled FROM users WHERE id = $1`, userID).Scan(&email, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return nil, err
	}
	if enabled {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "two-factor authentication is already enabled"}
	}

	rawSecret := make([]byte, 20)
	if _, err := rand.Read(rawSecret); err != nil {
		return nil, err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)
	enc, nonce, err := s.cipher.EncryptWithMaster([]byte(secret), crypto.UserTOTPAAD(userID))
	if err != nil {
		return nil, err
	}

	if _, err := s.store.Pool.Exec(ctx, `
		UPDATE users
		SET encrypted_totp_secret = $2, totp_secret_nonce = $3, totp_enabled = FALSE, totp_last_step = 0, updated_at = NOW()
		WHERE id = $1
	`, userID, enc, nonce); err != nil {
		return nil, err
	}

	label := url.PathEscape("Baoan:" + email)
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=Baoan&algorithm=SHA1&digits=6&period=30", label, secret)
	svg, err := RenderQRSVG(uri)
	if err != nil {
		return nil, err
	}
	return &TOTPSetupResponse{
		Secret:     secret,
		OTPAuthURI: uri,
		QRSVG:      svg,
	}, nil
}

// EnableTOTP verifies the user's first authenticator code, activates 2FA, and returns one-time recovery codes.
func (s *Service) EnableTOTP(ctx context.Context, userID, code string) ([]string, error) {
	if s.cipher == nil {
		return nil, errors.New("encryption cipher not initialized")
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "user-mfa:"+userID); err != nil {
		return nil, err
	}

	var enc, nonce []byte
	var enabled bool
	err = tx.QueryRow(ctx, `SELECT encrypted_totp_secret, totp_secret_nonce, totp_enabled FROM users WHERE id = $1`, userID).Scan(&enc, &nonce, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if err != nil {
		return nil, err
	}
	if enabled {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "two-factor authentication is already enabled"}
	}
	if len(enc) == 0 || len(nonce) == 0 {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "start 2FA setup first"}
	}
	secretBytes, err := s.cipher.DecryptWithMaster(enc, nonce, crypto.UserTOTPAAD(userID))
	if err != nil {
		return nil, err
	}

	step, ok := VerifyTOTPCode(string(secretBytes), code, time.Now())
	if !ok {
		return nil, &StatusError{Code: http.StatusBadRequest, Message: "invalid 6-digit verification code"}
	}

	codes, err := generateRecoveryCodes(recoveryCodeCount)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	for _, rc := range codes {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_recovery_codes(id, user_id, code_hash)
			VALUES($1, $2, $3)
		`, uuid.NewString(), userID, crypto.HashToken(normalizeRecoveryCode(rc))); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE users SET totp_enabled = TRUE, totp_last_step = $2, updated_at = NOW() WHERE id = $1
	`, userID, step); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return codes, nil
}

// VerifyUserMFA verifies either a 6-digit TOTP code (with replay protection) or consumes a one-time recovery code.
func (s *Service) VerifyUserMFA(ctx context.Context, userID, code string) (usedRecovery bool, err error) {
	if s.cipher == nil {
		return false, errors.New("encryption cipher not initialized")
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "user-mfa:"+userID); err != nil {
		return false, err
	}

	var enc, nonce []byte
	var enabled bool
	var lastStep int64
	err = tx.QueryRow(ctx, `
		SELECT encrypted_totp_secret, totp_secret_nonce, totp_enabled, totp_last_step
		FROM users WHERE id = $1
	`, userID).Scan(&enc, &nonce, &enabled, &lastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, &StatusError{Code: http.StatusUnauthorized, Message: "invalid authentication code"}
	}
	if err != nil {
		return false, err
	}
	if !enabled || len(enc) == 0 {
		return false, &StatusError{Code: http.StatusBadRequest, Message: "two-factor authentication is not enabled"}
	}

	secretBytes, err := s.cipher.DecryptWithMaster(enc, nonce, crypto.UserTOTPAAD(userID))
	if err != nil {
		return false, err
	}

	if step, ok := VerifyTOTPCode(string(secretBytes), code, time.Now()); ok {
		if step <= lastStep {
			return false, &StatusError{Code: http.StatusUnauthorized, Message: "this code was already used — wait for the next 30-second code"}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_last_step = $2 WHERE id = $1`, userID, step); err != nil {
			return false, err
		}
		return false, tx.Commit(ctx)
	}

	// Fallback: check unused recovery codes
	norm := normalizeRecoveryCode(code)
	if len(norm) == 8 {
		var rcID string
		err := tx.QueryRow(ctx, `
			SELECT id FROM user_recovery_codes
			WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
			LIMIT 1
		`, userID, crypto.HashToken(norm)).Scan(&rcID)
		if err == nil {
			if _, err := tx.Exec(ctx, `UPDATE user_recovery_codes SET used_at = NOW() WHERE id = $1`, rcID); err != nil {
				return false, err
			}
			return true, tx.Commit(ctx)
		}
	}

	return false, &StatusError{Code: http.StatusUnauthorized, Message: "invalid authentication or recovery code"}
}

// RegenerateRecoveryCodes replaces all recovery codes after verifying a current TOTP code.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID, code string) ([]string, error) {
	if _, err := s.VerifyUserMFA(ctx, userID, code); err != nil {
		return nil, err
	}
	codes, err := generateRecoveryCodes(recoveryCodeCount)
	if err != nil {
		return nil, err
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	for _, rc := range codes {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_recovery_codes(id, user_id, code_hash)
			VALUES($1, $2, $3)
		`, uuid.NewString(), userID, crypto.HashToken(normalizeRecoveryCode(rc))); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return codes, nil
}

// DisableTOTP disables 2FA after verifying the user's current password (if set) and a valid TOTP/recovery code.
func (s *Service) DisableTOTP(ctx context.Context, userID, password, code string) error {
	var pwHash string
	if err := s.store.Pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash); err != nil {
		return &StatusError{Code: http.StatusNotFound, Message: "user not found"}
	}
	if pwHash != "" && !crypto.VerifyPassword(password, pwHash) {
		return &StatusError{Code: http.StatusUnauthorized, Message: "current password is incorrect"}
	}
	if _, err := s.VerifyUserMFA(ctx, userID, code); err != nil {
		return err
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		UPDATE users
		SET encrypted_totp_secret = NULL, totp_secret_nonce = NULL, totp_enabled = FALSE, totp_last_step = 0, updated_at = NOW()
		WHERE id = $1
	`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
