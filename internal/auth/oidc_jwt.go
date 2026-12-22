package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OIDCIDTokenClaims holds the verified standard OIDC and Microsoft Entra ID v2.0 claims.
type OIDCIDTokenClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Audience          []string `json:"-"`
	ExpiresAt         int64    `json:"exp"`
	NotBefore         int64    `json:"nbf"`
	IssuedAt          int64    `json:"iat"`
	Nonce             string   `json:"nonce"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"-"`
	XmsEdov           bool     `json:"-"` // Entra ID: email domain owner verified
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
	UPN               string   `json:"upn"`
	Nickname          string   `json:"nickname"`
	ObjectID          string   `json:"oid"`  // Entra ID immutable tenant object ID
	TenantID          string   `json:"tid"`  // Entra ID tenant GUID
	AccountType       int      `json:"acct"` // Entra ID: 0 = tenant member, 1 = external guest
	Roles             []string `json:"roles"`
	Groups            []string `json:"groups"`
}

func (c *OIDCIDTokenClaims) UnmarshalJSON(data []byte) error {
	type alias OIDCIDTokenClaims
	var raw struct {
		alias
		RawAud           any `json:"aud"`
		RawEmailVerified any `json:"email_verified"`
		RawXmsEdov       any `json:"xms_edov"`
		RawSub           any `json:"sub"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = OIDCIDTokenClaims(raw.alias)
	if raw.RawSub != nil {
		c.Subject = strings.TrimSpace(fmt.Sprint(raw.RawSub))
		if c.Subject == "<nil>" {
			c.Subject = ""
		}
	}
	switch v := raw.RawAud.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			c.Audience = []string{strings.TrimSpace(v)}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				c.Audience = append(c.Audience, strings.TrimSpace(s))
			}
		}
	}
	c.EmailVerified = parseFlexBool(raw.RawEmailVerified)
	c.XmsEdov = parseFlexBool(raw.RawXmsEdov)
	return nil
}

func parseFlexBool(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		return s == "true" || s == "1"
	case float64:
		return val == 1
	default:
		return false
	}
}

// IsEntraMultiTenantSegment reports whether an Entra ID tenant segment allows multiple tenants.
func IsEntraMultiTenantSegment(segment string) bool {
	switch strings.ToLower(strings.TrimSpace(segment)) {
	case "common", "organizations", "consumers":
		return true
	default:
		return false
	}
}

// NormalizeEntraIssuer turns either a bare Azure/Entra tenant ID/domain (e.g. a tenant GUID,
// "contoso.onmicrosoft.com", or "organizations") or a full OIDC v2.0 issuer URL into a
// canonical issuer URL plus its tenant path segment.
func NormalizeEntraIssuer(raw string) (issuerURL string, tenantSegment string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", nil
	}
	if !strings.Contains(s, "://") {
		seg := strings.Trim(s, "/")
		if seg == "" || strings.ContainsAny(seg, "/?# \t\r\n") {
			return "", "", errors.New("invalid Microsoft Entra ID tenant ID (expected tenant GUID, domain like contoso.onmicrosoft.com, or full https:// issuer URL)")
		}
		return "https://login.microsoftonline.com/" + seg + "/v2.0", seg, nil
	}

	u, parseErr := url.Parse(s)
	if parseErr != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", errors.New("Microsoft Entra ID issuer must be a valid https:// URL or tenant ID")
	}
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		return "", "", errors.New("Microsoft Entra ID issuer URL must include the tenant segment (e.g. /<tenant-id>/v2.0)")
	}
	if !strings.HasSuffix(path, "/v2.0") {
		path = path + "/v2.0"
	}
	u.Path = path
	u.RawQuery = ""
	u.Fragment = ""

	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 || strings.TrimSpace(parts[len(parts)-2]) == "" {
		return "", "", errors.New("Microsoft Entra ID issuer URL must include a tenant segment before /v2.0")
	}
	seg := parts[len(parts)-2]
	return strings.TrimRight(u.String(), "/"), seg, nil
}

// ExtractEntraTenantFromIssuer extracts the tenant segment from a discovered Entra v2.0 issuer URL.
func ExtractEntraTenantFromIssuer(issuer string) string {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) >= 2 && parts[len(parts)-1] == "v2.0" {
		return parts[len(parts)-2]
	}
	return ""
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

func (s *Service) fetchJWKS(ctx context.Context, jwksURI, issuer string) (*jwksDocument, error) {
	if err := validateOIDCEndpoint(jwksURI, issuer); err != nil {
		return nil, fmt.Errorf("invalid OIDC jwks_uri: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	var doc jwksDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("JWKS document contains no signing keys")
	}
	return &doc, nil
}

// VerifyOIDCIDToken cryptographically verifies a compact JWS OIDC id_token against the
// provider's JWKS endpoint and validates standard OIDC claims (iss, aud, exp, nbf, nonce,
// and optional Entra single-tenant tid lock).
func (s *Service) VerifyOIDCIDToken(
	ctx context.Context,
	rawJWT string,
	jwksURI string,
	discoveryIssuer string,
	expectedClientID string,
	expectedNonce string,
	expectedTenantID string,
	now time.Time,
) (*OIDCIDTokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid OIDC id_token format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid id_token header encoding")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid id_token payload encoding")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid id_token signature encoding")
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, errors.New("invalid id_token header JSON")
	}
	// Strictly allow asymmetric OIDC signing algorithms; reject "none" and HMAC algorithms.
	switch hdr.Alg {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512":
	default:
		return nil, fmt.Errorf("unsupported id_token signing algorithm %q", hdr.Alg)
	}

	jwks, err := s.fetchJWKS(ctx, jwksURI, discoveryIssuer)
	if err != nil {
		return nil, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWKSSignature(jwks.Keys, hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		return nil, err
	}

	var claims OIDCIDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("decode id_token claims: %w", err)
	}

	// Validate expiration & not-before with 2 minutes clock skew tolerance.
	const skew = 120
	nowUnix := now.Unix()
	if claims.ExpiresAt == 0 || nowUnix > claims.ExpiresAt+skew {
		return nil, errors.New("id_token has expired")
	}
	if claims.NotBefore > 0 && nowUnix+skew < claims.NotBefore {
		return nil, errors.New("id_token is not valid yet")
	}

	// Validate audience contains our exact Client ID.
	audMatch := false
	for _, a := range claims.Audience {
		if a == expectedClientID {
			audMatch = true
			break
		}
	}
	if !audMatch {
		return nil, errors.New("id_token audience (aud) does not match client_id")
	}

	// Validate nonce (replay protection) when present in state.
	if expectedNonce != "" {
		if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
			return nil, errors.New("id_token nonce mismatch")
		}
	}

	// Validate issuer (supports Entra multi-tenant "{tenantid}" template as well as exact match).
	if strings.TrimSpace(discoveryIssuer) != "" {
		expectedIss := strings.TrimRight(strings.TrimSpace(discoveryIssuer), "/")
		actualIss := strings.TrimRight(strings.TrimSpace(claims.Issuer), "/")
		if strings.Contains(expectedIss, "{tenantid}") {
			if strings.TrimSpace(claims.TenantID) == "" {
				return nil, errors.New("id_token missing tenant id (tid) for templated issuer")
			}
			expectedIss = strings.ReplaceAll(expectedIss, "{tenantid}", claims.TenantID)
		}
		if actualIss == "" || actualIss != expectedIss {
			return nil, fmt.Errorf("id_token issuer mismatch (got %q)", claims.Issuer)
		}
	}

	// Enforce single-tenant lock for Microsoft Entra ID when pinned to a specific tenant.
	if expectedTenantID != "" {
		if strings.TrimSpace(claims.TenantID) == "" {
			return nil, errors.New("Microsoft Entra ID token is missing tenant ID (tid)")
		}
		if !strings.EqualFold(strings.TrimSpace(claims.TenantID), strings.TrimSpace(expectedTenantID)) {
			return nil, errors.New("Microsoft Entra ID account does not belong to the allowed tenant")
		}
	}

	return &claims, nil
}

func verifyJWKSSignature(keys []jwkKey, alg, kid string, signingInput, sig []byte) error {
	wantKty := "RSA"
	if strings.HasPrefix(alg, "ES") {
		wantKty = "EC"
	}
	matched := make([]jwkKey, 0, len(keys))
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Kty != wantKty {
			continue
		}
		if kid != "" && k.Kid != "" && k.Kid != kid {
			continue
		}
		if kid != "" && k.Kid == "" {
			continue
		}
		matched = append(matched, k)
	}
	if len(matched) == 0 {
		return errors.New("no matching JWKS signing key found for id_token")
	}
	for _, k := range matched {
		if err := verifySingleJWK(k, alg, signingInput, sig); err == nil {
			return nil
		}
	}
	return errors.New("id_token signature verification failed")
}

func verifySingleJWK(k jwkKey, alg string, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		pub, err := jwkToRSAPublicKey(k)
		if err != nil {
			return err
		}
		hashAlg := hashForAlg(alg)
		h := hashAlg.New()
		h.Write(signingInput)
		return rsa.VerifyPKCS1v15(pub, hashAlg, h.Sum(nil), sig)
	case "ES256", "ES384", "ES512":
		pub, coordLen, err := jwkToECDSAPublicKey(k, alg)
		if err != nil {
			return err
		}
		if len(sig) != 2*coordLen {
			return errors.New("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		hashAlg := hashForAlg(alg)
		h := hashAlg.New()
		h.Write(signingInput)
		if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
			return errors.New("ECDSA signature invalid")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func hashForAlg(alg string) crypto.Hash {
	switch alg {
	case "RS256", "ES256":
		return crypto.SHA256
	case "RS384", "ES384":
		return crypto.SHA384
	case "RS512", "ES512":
		return crypto.SHA512
	default:
		return 0
	}
}

func jwkToRSAPublicKey(k jwkKey) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA JWK modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, errors.New("invalid RSA JWK exponent")
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Int64() < 3 {
		return nil, errors.New("invalid RSA JWK exponent value")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eBig.Int64()),
	}, nil
}

func jwkToECDSAPublicKey(k jwkKey, alg string) (*ecdsa.PublicKey, int, error) {
	var (
		curve    elliptic.Curve
		coordLen int
		wantCrv  string
	)
	switch alg {
	case "ES256":
		curve, coordLen, wantCrv = elliptic.P256(), 32, "P-256"
	case "ES384":
		curve, coordLen, wantCrv = elliptic.P384(), 48, "P-384"
	case "ES512":
		curve, coordLen, wantCrv = elliptic.P521(), 66, "P-521"
	default:
		return nil, 0, errors.New("unsupported ECDSA alg")
	}
	if k.Crv != "" && k.Crv != wantCrv {
		return nil, 0, fmt.Errorf("JWK curve %q does not match %s", k.Crv, alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 {
		return nil, 0, errors.New("invalid EC JWK x")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 {
		return nil, 0, errors.New("invalid EC JWK y")
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, 0, errors.New("EC JWK point is not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, coordLen, nil
}

// ResolveEntraIdentityFromClaims maps verified Microsoft Entra ID v2.0 id_token claims
// into a Baoan ExternalIdentity following Microsoft's security guidance on tenant & email trust.
func ResolveEntraIdentityFromClaims(claims *OIDCIDTokenClaims, singleTenantPinned bool, fallbackEmail, fallbackName string) (*ExternalIdentity, error) {
	if claims == nil {
		return nil, errors.New("missing Entra ID token claims")
	}

	// Prefer immutable (tid:oid) when present so re-registering an app in the same tenant
	// preserves existing user identities; fall back to oid or sub.
	var subject string
	oid := strings.TrimSpace(claims.ObjectID)
	tid := strings.TrimSpace(claims.TenantID)
	switch {
	case tid != "" && oid != "":
		subject = tid + ":" + oid
	case oid != "":
		subject = oid
	default:
		subject = strings.TrimSpace(claims.Subject)
	}
	if subject == "" {
		return nil, errors.New("Microsoft Entra ID did not return a user identifier (oid/sub)")
	}

	isCleanEmail := func(s string) bool {
		s = strings.TrimSpace(s)
		return s != "" && strings.Contains(s, "@") && !strings.Contains(strings.ToLower(s), "#ext#")
	}

	var email string
	for _, cand := range []string{claims.Email, claims.PreferredUsername, claims.UPN, fallbackEmail} {
		if isCleanEmail(cand) {
			email = strings.ToLower(strings.TrimSpace(cand))
			break
		}
	}

	isGuest := claims.AccountType == 1 ||
		strings.Contains(strings.ToLower(claims.PreferredUsername), "#ext#") ||
		strings.Contains(strings.ToLower(claims.UPN), "#ext#")

	// Trust rules:
	//  - Explicit email_verified=true or xms_edov=true is always verified.
	//  - In a single-tenant app pinned to a specific enterprise directory, Entra ID omits
	//    email_verified by design; tenant members (acct == 0, non-#EXT#) are trusted directory identities.
	//  - B2B external guests and multi-tenant apps NEVER auto-trust unverified emails.
	emailVerified := claims.EmailVerified || claims.XmsEdov || (singleTenantPinned && !isGuest && email != "")

	username := strings.TrimSpace(nonEmptyOr(claims.PreferredUsername, claims.UPN))
	name := deriveDisplayName(nonEmptyOr(claims.Name, fallbackName), username, email)

	return &ExternalIdentity{
		Provider:      SSOProviderEntra,
		Subject:       subject,
		Email:         email,
		EmailVerified: emailVerified,
		Name:          name,
		Username:      username,
		Roles:         cleanStringSlice(claims.Roles),
		Groups:        cleanStringSlice(claims.Groups),
	}, nil
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		s := strings.TrimSpace(v)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
