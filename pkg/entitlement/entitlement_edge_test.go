package entitlement

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

func mustKeyRing(t *testing.T) *ioc.KeyRing {
	t.Helper()
	kr, err := ioc.LoadKeyRing("")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	return kr
}

func TestEntitlement_NilGuards(t *testing.T) {
	var e *EntitlementAttestation
	if _, err := e.Payload(); err == nil {
		t.Error("Payload on nil receiver: want error")
	}
	if err := e.Sign(nil, "k"); err == nil {
		t.Error("Sign on nil receiver: want error")
	}
	if err := e.Verify(); err == nil {
		t.Error("Verify on nil receiver: want error")
	}
	if err := (*EntitlementAttestation)(nil).ValidAt(time.Now(), 0); err == nil {
		t.Error("ValidAt on nil receiver: want error")
	}

	// Non-nil attestation, nil key.
	att := &EntitlementAttestation{}
	if err := att.Sign(nil, "k"); err == nil {
		t.Error("Sign with nil key: want error")
	}
	// SignWithKeyRing guards.
	if err := att.SignWithKeyRing(nil); err == nil {
		t.Error("SignWithKeyRing nil ring: want error")
	}
}

func TestEntitlement_SignWithKeyRing(t *testing.T) {
	kr := mustKeyRing(t)
	att := &EntitlementAttestation{
		Serial:    "ser-1",
		TenantID:  "t-1",
		SeatID:    "fleet",
		Tier:      "business",
		Features:  []string{"mdm", "audit_export"},
		IssuedAt:  time.Now().UTC().Add(-time.Hour),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	if err := att.SignWithKeyRing(kr); err != nil {
		t.Fatalf("SignWithKeyRing: %v", err)
	}
	if att.Version != EntitlementVersion {
		t.Errorf("Version = %d, want %d", att.Version, EntitlementVersion)
	}
	if err := att.Verify(); err != nil {
		t.Fatalf("Verify after SignWithKeyRing: %v", err)
	}
	if !att.HasFeature("mdm") || att.HasFeature("nope") {
		t.Errorf("HasFeature misbehaving: mdm=%v nope=%v", att.HasFeature("mdm"), att.HasFeature("nope"))
	}

	// KeyRing with no keys: CurrentKey errors -> SignWithKeyRing errors.
	if err := (&EntitlementAttestation{}).SignWithKeyRing(&ioc.KeyRing{}); err == nil {
		t.Error("SignWithKeyRing on empty ring: want error")
	}
}

func TestEntitlement_VerifyMalformed(t *testing.T) {
	kr := mustKeyRing(t)
	good := &EntitlementAttestation{
		Serial:    "ser-2",
		TenantID:  "t",
		Tier:      "business",
		IssuedAt:  time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := good.SignWithKeyRing(kr); err != nil {
		t.Fatalf("sign: %v", err)
	}

	clone := func() *EntitlementAttestation {
		c := *good
		c.Features = append([]string(nil), good.Features...)
		return &c
	}

	cases := []struct {
		name string
		mut  func(*EntitlementAttestation)
	}{
		{"wrong version", func(a *EntitlementAttestation) { a.Version = EntitlementVersion + 99 }},
		{"wrong sig algorithm", func(a *EntitlementAttestation) { a.Signature.Algorithm = "rsa-4096" }},
		{"wrong pubkey algorithm", func(a *EntitlementAttestation) { a.PublicKey.Algorithm = "rsa-4096" }},
		{"keyID mismatch", func(a *EntitlementAttestation) { a.Signature.KeyID = "other-key" }},
		{"bad pubkey base64", func(a *EntitlementAttestation) { a.PublicKey.Value = "!!not-base64!!" }},
		{"pubkey not a point", func(a *EntitlementAttestation) { a.PublicKey.Value = "AAAA" }},
		{"bad sig base64", func(a *EntitlementAttestation) { a.Signature.Value = "!!not-base64!!" }},
		{"empty signature", func(a *EntitlementAttestation) { a.Signature.Value = "" }},
		{"tampered payload", func(a *EntitlementAttestation) { a.Tier = "enterprise" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := clone()
			tc.mut(a)
			if err := a.Verify(); err == nil {
				t.Errorf("Verify(%s): want error, got nil", tc.name)
			}
		})
	}

	// Untampered clone still verifies.
	if err := clone().Verify(); err != nil {
		t.Errorf("untampered clone Verify: %v", err)
	}
}

func TestEntitlement_ValidAtWindow(t *testing.T) {
	kr := mustKeyRing(t)
	now := time.Now().UTC()
	att := &EntitlementAttestation{
		Serial:    "ser-3",
		IssuedAt:  now.Add(-time.Hour),
		ExpiresAt: now.Add(time.Hour),
	}
	if err := att.SignWithKeyRing(kr); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := att.ValidAt(now, 0); err != nil {
		t.Errorf("ValidAt now: %v", err)
	}
	// Before IssuedAt.
	if err := att.ValidAt(now.Add(-2*time.Hour), 0); err == nil {
		t.Error("ValidAt before issued: want error")
	}
	// Expired, but within grace.
	if err := att.ValidAt(now.Add(2*time.Hour), 4*time.Hour); err != nil {
		t.Errorf("ValidAt within grace: %v", err)
	}
	// Expired past grace (strictly after the window).
	if err := att.ValidAt(now.Add(3*time.Hour), time.Hour); err == nil {
		t.Error("ValidAt past grace: want error")
	}
	// Invalid signature short-circuits ValidAt.
	bad := *att
	bad.Tier = "tampered"
	if err := (&bad).ValidAt(now, 0); err == nil {
		t.Error("ValidAt tampered: want error")
	}
}

// Sign error path: a private key on a non-P-256 curve fails SEC1 encoding.
func TestEntitlement_SignNonP256Key(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), nil)
	if err != nil {
		t.Skipf("P-384 keygen: %v", err)
	}
	att := &EntitlementAttestation{}
	if err := att.Sign(priv, "k"); err == nil {
		t.Error("Sign with non-P-256 key: want error")
	}
}
