// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — ID Token Parsing, JWT Verification & Manager
// Stats Coverage Tests
//
// Covers the negative branches of parseIDToken (malformed JWTs,
// expired claims, issuer mismatch) and verifyJWTSignature (bad
// formats, unsupported key types/algorithms), plus Manager.Stats
// with a PostgreSQL session store.
package sso

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// covHTTPClient returns a plain client for the raw provider.
func covHTTPClient() *http.Client { return &http.Client{Timeout: 5 * time.Second} }

// rawOIDCProvider builds an OIDCProvider directly (no discovery) for
// unit-testing the parsing helpers.
func rawOIDCProvider(issuer, jwksURL string, skipIssuer bool) *OIDCProvider {
	return &OIDCProvider{
		httpClient: covHTTPClient(),
		oidcConfig: &OIDCConfig{
			IssuerURL:       issuer,
			JWKSURL:         jwksURL,
			ValidateIDToken: true,
			SkipIssuerCheck: skipIssuer,
		},
	}
}

// b64 encodes v as raw (unpadded) base64, as used by JWT segments.
func b64(v string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(v))
}

// idToken builds an unsigned JWT with the given header/claim JSON.
func idToken(headerJSON, claimsJSON, sig string) string {
	return b64(headerJSON) + "." + b64(claimsJSON) + "." + sig
}

func TestParseIDToken_NegativeBranches(t *testing.T) {
	p := rawOIDCProvider("https://issuer.example.test", "", false)

	// Wrong number of segments.
	if _, err := p.parseIDToken("not-a-jwt"); err == nil {
		t.Error("invalid token format: expected error")
	}

	// Corrupt base64 in the header.
	if _, err := p.parseIDToken("!!!." + b64(`{"exp":9999999999}`) + "." + b64("sig")); err == nil {
		t.Error("bad header base64: expected error")
	}

	// Header is not JSON.
	if _, err := p.parseIDToken(idToken("not json", `{"exp":9999999999}`, b64("s"))); err == nil {
		t.Error("bad header JSON: expected error")
	}

	// Claims segment is not valid base64.
	if _, err := p.parseIDToken(b64(`{"alg":"RS256","kid":"k"}`) + ".!!!." + b64("s")); err == nil {
		t.Error("bad claims base64: expected error")
	}

	// Claims are not JSON.
	if _, err := p.parseIDToken(idToken(`{"alg":"RS256"}`, "not json", b64("s"))); err == nil {
		t.Error("bad claims JSON: expected error")
	}

	// Expired claims.
	expired := idToken(`{"alg":"RS256"}`, `{"Expiration":100,"Issuer":"https://issuer.example.test"}`, b64("s"))
	if _, err := p.parseIDToken(expired); err == nil {
		t.Error("expired token: expected error")
	}

	// Issuer mismatch (with the Go-field-name encoding the struct
	// actually consumes — see the bug note below).
	mismatch := idToken(`{"alg":"RS256"}`, `{"Expiration":9999999999,"Issuer":"https://attacker.example.test"}`, b64("s"))
	if _, err := p.parseIDToken(mismatch); err == nil {
		t.Error("issuer mismatch: expected error")
	}

	// REAL BUG (reported): OIDCIDTokenClaims has NO json tags, so a
	// standard OIDC id_token (whose claims are "iss", "exp", "sub",
	// ...) unmarshals to an all-zero struct: the expiry check is
	// silently disabled and the issuer check always fails. This
	// assertion pins that broken behavior with a spec-compliant token.
	specTok := idToken(`{"alg":"RS256","kid":"k1"}`, `{"exp":9999999999,"iss":"https://issuer.example.test","sub":"user-1"}`, b64("s"))
	if _, err := p.parseIDToken(specTok); err == nil {
		t.Error("spec-compliant claims parsed: expected issuer-mismatch failure (bug pinned)")
	}

	// Happy path with the Go-field-name claim encoding.
	ok := idToken(`{"alg":"RS256","kid":"k1"}`, `{"Expiration":9999999999,"Issuer":"https://issuer.example.test","Subject":"user-1"}`, b64("s"))
	claims, err := p.parseIDToken(ok)
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if claims.Subject != "user-1" {
		t.Errorf("claims subject: %+v", claims)
	}
}

func TestParseIDToken_JWKSKeyLookupFailure(t *testing.T) {
	// JWKSURL is set but points nowhere: the key lookup must fail
	// before any signature verification.
	p := rawOIDCProvider("https://issuer.example.test", "http://127.0.0.1:1/jwks.json", false)
	tok := idToken(`{"alg":"RS256","kid":"nope"}`, `{"exp":9999999999}`, b64("s"))
	if _, err := p.parseIDToken(tok); err == nil {
		t.Error("JWKS key lookup against unreachable server: expected error")
	}
}

func TestVerifyJWTSignature_NegativeBranches(t *testing.T) {
	// Wrong number of parts.
	if err := verifyJWTSignature("a.b", &JWK{}); err == nil {
		t.Error("2-part JWT: expected error")
	}
	// Corrupt header base64.
	if err := verifyJWTSignature("!!!.b.c", &JWK{}); err == nil {
		t.Error("bad header base64: expected error")
	}
	// Header not JSON.
	if err := verifyJWTSignature(b64("nope")+".b.c", &JWK{}); err == nil {
		t.Error("bad header JSON: expected error")
	}
	// Corrupt signature base64.
	if err := verifyJWTSignature(idToken(`{"alg":"RS256"}`, `{}`, "!!!"), &JWK{}); err == nil {
		t.Error("bad signature base64: expected error")
	}
	// Unsupported key type.
	if err := verifyJWTSignature(idToken(`{"alg":"RS256"}`, `{}`, b64("s")), &JWK{KeyType: "oct"}); err == nil {
		t.Error("unsupported key type: expected error")
	}
	// RSA: corrupt modulus.
	if err := verifyJWTSignature(idToken(`{"alg":"RS256"}`, `{}`, b64("s")), &JWK{KeyType: "RSA", RSAModulus: "!!!"}); err == nil {
		t.Error("bad RSA modulus: expected error")
	}
	// RSA: corrupt exponent.
	if err := verifyJWTSignature(idToken(`{"alg":"RS256"}`, `{}`, b64("s")),
		&JWK{KeyType: "RSA", RSAModulus: b64("wakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeup"), RSAExponent: "!!!"}); err == nil {
		t.Error("bad RSA exponent: expected error")
	}
	// RSA: unsupported algorithm.
	if err := verifyJWTSignature(idToken(`{"alg":"HS256"}`, `{}`, b64("s")),
		&JWK{KeyType: "RSA", RSAModulus: b64("wakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeupwakeup"), RSAExponent: b64("\x01\x00\x01")}); err == nil {
		t.Error("unsupported RSA algorithm: expected error")
	}
	// EC: corrupt X coordinate.
	if err := verifyJWTSignature(idToken(`{"alg":"ES256"}`, `{}`, b64("s")), &JWK{KeyType: "EC", XCoord: "!!!", YCoord: b64("y")}); err == nil {
		t.Error("bad EC X coordinate: expected error")
	}
	// EC: corrupt Y coordinate.
	if err := verifyJWTSignature(idToken(`{"alg":"ES256"}`, `{}`, b64("s")), &JWK{KeyType: "EC", XCoord: b64("x"), YCoord: "!!!"}); err == nil {
		t.Error("bad EC Y coordinate: expected error")
	}
	// EC: unsupported algorithm.
	if err := verifyJWTSignature(idToken(`{"alg":"ES128"}`, `{}`, b64("s")),
		&JWK{KeyType: "EC", XCoord: b64("x"), YCoord: b64("y")}); err == nil {
		t.Error("unsupported EC algorithm: expected error")
	}
	// EC: bad signature length (must be 64 bytes for P-256).
	if err := verifyJWTSignature(idToken(`{"alg":"ES256"}`, `{}`, b64("short")),
		&JWK{KeyType: "EC", XCoord: b64("x"), YCoord: b64("y")}); err == nil {
		t.Error("bad EC signature length: expected error")
	}
}

func TestManager_Stats_WithPostgresSessionStore(t *testing.T) {
	sess, reqs, _ := newLiveStores(t)
	_ = reqs

	m, err := NewManager(&ManagerConfig{
		SessionStore:   sess,
		RequestStore:   NewMemoryRequestStore(),
		SessionTimeout: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// One active session in Postgres: Stats must count it.
	now := time.Now().UTC()
	s := covSession("covtest-sess-stats", "covtest-user-stats", now.Add(time.Hour), true)
	if err := sess.Create(s); err != nil {
		t.Fatalf("Create: %v", err)
	}

	stats, err := m.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Providers != 0 {
		t.Errorf("expected 0 providers, got %d", stats.Providers)
	}
	if stats.ActiveSessions < 1 {
		t.Errorf("expected at least 1 active session from Postgres, got %d", stats.ActiveSessions)
	}
	_ = fmt.Sprint("done")
}
