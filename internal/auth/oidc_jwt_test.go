package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrB, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payB, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signTestES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrB, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": kid})
	payB, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestNormalizeEntraIssuer(t *testing.T) {
	cases := []struct {
		in      string
		wantURL string
		wantSeg string
		wantErr bool
	}{
		{"11111111-2222-3333-4444-555555555555", "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0", "11111111-2222-3333-4444-555555555555", false},
		{"contoso.onmicrosoft.com", "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0", "contoso.onmicrosoft.com", false},
		{"organizations", "https://login.microsoftonline.com/organizations/v2.0", "organizations", false},
		{"https://login.microsoftonline.com/tenant-abc", "https://login.microsoftonline.com/tenant-abc/v2.0", "tenant-abc", false},
		{"https://login.microsoftonline.us/gov-tenant/v2.0/", "https://login.microsoftonline.us/gov-tenant/v2.0", "gov-tenant", false},
		{"https://login.microsoftonline.com/", "", "", true},
		{"bad tenant/with/slash", "", "", true},
	}
	for _, tc := range cases {
		gotURL, gotSeg, err := NormalizeEntraIssuer(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeEntraIssuer(%q) expected error, got %q", tc.in, gotURL)
			}
			continue
		}
		if err != nil || gotURL != tc.wantURL || gotSeg != tc.wantSeg {
			t.Errorf("NormalizeEntraIssuer(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, gotURL, gotSeg, err, tc.wantURL, tc.wantSeg)
		}
	}
}

func TestVerifyOIDCIDTokenRSAAndECDSA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		ecKey.PublicKey.X.FillBytes(xBytes)
		ecKey.PublicKey.Y.FillBytes(yBytes)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA", "use": "sig", "kid": "rsa-1", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "EC", "use": "sig", "kid": "ec-1", "alg": "ES256", "crv": "P-256",
					"x": base64.RawURLEncoding.EncodeToString(xBytes),
					"y": base64.RawURLEncoding.EncodeToString(yBytes),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	svc := &Service{httpClient: jwksSrv.Client()}
	now := time.Now().UTC()
	issuer := jwksSrv.URL + "/tenant-aaa/v2.0"

	// 1. Valid RS256 token with single-tenant tid + nonce
	tok := signTestRS256JWT(t, rsaKey, "rsa-1", map[string]any{
		"iss":                issuer,
		"sub":                "sub-1",
		"oid":                "oid-1",
		"tid":                "tenant-aaa",
		"aud":                "client-123",
		"exp":                now.Add(10 * time.Minute).Unix(),
		"nonce":              "nc_good",
		"preferred_username": "alice@contoso.com",
		"name":               "Alice Contoso",
		"roles":              []string{"baoan.admin"},
	})
	claims, err := svc.VerifyOIDCIDToken(context.Background(), tok, jwksSrv.URL+"/keys", issuer, "client-123", "nc_good", "tenant-aaa", now)
	if err != nil {
		t.Fatalf("expected valid RS256 token to verify, got: %v", err)
	}
	if claims.ObjectID != "oid-1" || claims.TenantID != "tenant-aaa" || len(claims.Roles) != 1 || claims.Roles[0] != "baoan.admin" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// 2. Wrong tenant tid MUST be rejected
	if _, err := svc.VerifyOIDCIDToken(context.Background(), tok, jwksSrv.URL+"/keys", issuer, "client-123", "nc_good", "tenant-other", now); err == nil {
		t.Fatal("expected single-tenant tid mismatch to fail")
	}

	// 3. Wrong nonce MUST be rejected
	if _, err := svc.VerifyOIDCIDToken(context.Background(), tok, jwksSrv.URL+"/keys", issuer, "client-123", "nc_wrong", "tenant-aaa", now); err == nil {
		t.Fatal("expected nonce mismatch to fail")
	}

	// 4. Wrong audience MUST be rejected
	if _, err := svc.VerifyOIDCIDToken(context.Background(), tok, jwksSrv.URL+"/keys", issuer, "other-client", "nc_good", "tenant-aaa", now); err == nil {
		t.Fatal("expected audience mismatch to fail")
	}

	// 5. Expired token MUST be rejected
	if _, err := svc.VerifyOIDCIDToken(context.Background(), tok, jwksSrv.URL+"/keys", issuer, "client-123", "nc_good", "tenant-aaa", now.Add(30*time.Minute)); err == nil {
		t.Fatal("expected expired id_token to fail")
	}

	// 6. alg=none MUST be rejected
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	nonePay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + issuer + `","aud":"client-123","exp":9999999999}`))
	if _, err := svc.VerifyOIDCIDToken(context.Background(), noneHdr+"."+nonePay+".", jwksSrv.URL+"/keys", issuer, "client-123", "", "", now); err == nil {
		t.Fatal("expected alg=none to be rejected")
	}

	// 7. Valid ES256 token MUST pass
	ecTok := signTestES256JWT(t, ecKey, "ec-1", map[string]any{
		"iss":            issuer,
		"sub":            "ec-sub",
		"aud":            []string{"client-123"},
		"exp":            now.Add(10 * time.Minute).Unix(),
		"nonce":          "nc_ec",
		"email":          "bob@contoso.com",
		"email_verified": true,
	})
	if ecClaims, err := svc.VerifyOIDCIDToken(context.Background(), ecTok, jwksSrv.URL+"/keys", issuer, "client-123", "nc_ec", "", now); err != nil || ecClaims.Email != "bob@contoso.com" {
		t.Fatalf("expected valid ES256 token to verify, got claims=%+v err=%v", ecClaims, err)
	}
}

func TestResolveEntraIdentityFromClaims(t *testing.T) {
	// 1. Single-tenant member with NO email & NO email_verified -> resolves preferred_username & trusts directory member.
	id, err := ResolveEntraIdentityFromClaims(&OIDCIDTokenClaims{
		ObjectID:          "oid-111",
		TenantID:          "tid-222",
		PreferredUsername: "Alice@Contoso.com",
		Name:              "Alice Example",
		AccountType:       0,
		Roles:             []string{"baoan.admin"},
	}, true, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.Subject != "tid-222:oid-111" || id.Email != "alice@contoso.com" || !id.EmailVerified {
		t.Fatalf("unexpected resolved Entra identity: %+v", id)
	}

	// 2. Single-tenant B2B guest WITHOUT xms_edov MUST NOT be auto-trusted.
	guestID, err := ResolveEntraIdentityFromClaims(&OIDCIDTokenClaims{
		ObjectID:          "oid-guest",
		TenantID:          "tid-222",
		Email:             "victim@othercorp.com",
		PreferredUsername: "victim_othercorp.com#EXT#@contoso.onmicrosoft.com",
		AccountType:       1,
	}, true, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if guestID.EmailVerified {
		t.Fatalf("expected unverified B2B guest email to stay EmailVerified=false, got %+v", guestID)
	}

	// 3. Single-tenant B2B guest WITH xms_edov=true is verified.
	verifiedGuest, err := ResolveEntraIdentityFromClaims(&OIDCIDTokenClaims{
		ObjectID:          "oid-guest-2",
		TenantID:          "tid-222",
		Email:             "partner@verified.com",
		PreferredUsername: "partner_verified.com#EXT#@contoso.onmicrosoft.com",
		AccountType:       1,
		XmsEdov:           true,
	}, true, "", "")
	if err != nil || !verifiedGuest.EmailVerified || verifiedGuest.Email != "partner@verified.com" {
		t.Fatalf("expected xms_edov guest to be verified, got %+v err=%v", verifiedGuest, err)
	}

	// 4. Multi-tenant app WITHOUT email_verified or xms_edov MUST NOT auto-trust email.
	mtID, err := ResolveEntraIdentityFromClaims(&OIDCIDTokenClaims{
		ObjectID:          "oid-mt",
		TenantID:          "tid-random",
		PreferredUsername: "someone@random.com",
		AccountType:       0,
	}, false, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mtID.EmailVerified {
		t.Fatalf("expected multi-tenant unverified email to remain EmailVerified=false, got %+v", mtID)
	}
}
