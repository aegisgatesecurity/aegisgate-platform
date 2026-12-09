// SPDX-License-Identifier: Apache-2.0
// Generates the Phase 6 (surface 6) cross-language fixture set used
// by aegisgate-lens test/unit/entitlement-pqc.test.mjs: a
// dual-signed (ECDSA P-256 + ML-DSA-65) entitlement attestation plus
// every canonical byte string the Lens JS verifier must reproduce
// byte-identically (the cross-language canonical-bytes loop
// deferred from P0), plus the anchored keyset.
//
// Run with:
//   AEGISGATE_LENS_FIXTURE_OUT=<path> go test ./pkg/entitlement/ -run TestGenerateLensPQCFixture -v
//
// The ML-DSA-65 key is deterministic from the recorded ceremony seed
// below, so the public half matches the Lens embedded keyset entry
// (src/entitlement-keyset.js) and the fixture never depends on local
// key material.

package entitlement

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// lensFixturePQCSeedHex is the recorded two-person ceremony seed for
// the Phase 6 Lens entitlement ML-DSA-65 key (32 bytes, hex). The
// public half is embedded in the Lens anchor keyset; the seed is
// recorded here so the fixture generator (and any signing
// deployment) reconstructs the identical key.
const lensFixturePQCSeedHex = "3a1c0c79b0bee2131e1f5173078a804f5e6f0193251899457cff27df1349a0ba"

// LensPQCSeedHex is exported to the cmd tests so they mint with the
// same anchored key.
const LensPQCSeedHex = lensFixturePQCSeedHex

func TestGenerateLensPQCFixture(t *testing.T) {
	if os.Getenv("AEGISGATE_LENS_FIXTURE_OUT") == "" {
		t.Skip("fixture generation only runs with AEGISGATE_LENS_FIXTURE_OUT set")
	}
	// Phase 6 fixture signing keyring: the committed, deliberately
	// test-only ECDSA P-256 key (testdata/phase6-fixture-keyring.json)
	// whose public half is anchored in the Lens embedded keyset
	// (src/entitlement-keyset.js) alongside the ML-DSA-65 ceremony key.
	kr, err := ioc.LoadKeyRing("testdata/phase6-fixture-keyring.json")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := pqcsign.CeremonySeedFromHex(lensFixturePQCSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	att := &EntitlementAttestation{
		Serial:    "fixture-pqc-serial-0001",
		TenantID:  "acme-corp",
		SeatID:    "fleet",
		Tier:      "business",
		Features:  []string{"mdm", "audit_export", "policy_enforcement"},
		IssuedAt:  now,
		ExpiresAt: now.Add(168 * time.Hour),
	}
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsaKey}); err != nil {
		t.Fatal(err)
	}

	// Verifier keyset: same entries the served keyset endpoint and
	// the Lens embedded anchor carry.
	keyID, priv, err := kr.CurrentKey()
	if err != nil {
		t.Fatal(err)
	}
	pubSEC1, err := ioc.PublicKeyToSEC1(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ks := pqcsign.NewKeySet()
	if err := ks.AddKey(pqcsign.PublicKeyEntry{KeyID: keyID, Alg: pqcsign.AlgECDSAP256, Key: pubSEC1}); err != nil {
		t.Fatal(err)
	}
	if err := ks.AddSignKey(mldsaKey); err != nil {
		t.Fatal(err)
	}

	wire, err := json.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	envJSON, err := json.Marshal(att.PQCEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := att.Payload()
	if err != nil {
		t.Fatal(err)
	}
	pqcPayload, err := att.PQCPayload()
	if err != nil {
		t.Fatal(err)
	}
	signedBytes, err := att.PQCEnvelope.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	ksJSON, err := ks.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	fixture := map[string]interface{}{
		"attestation": json.RawMessage(wire),
		"payload":     string(payload),
		"pqcPayload":  string(pqcPayload),
		"envelope":    json.RawMessage(envJSON),
		"signedBytes": string(signedBytes),
		"keyset":      json.RawMessage(ksJSON),
		"payloadHash": att.PQCEnvelope.PayloadHash,
		"mldsaKeyId":  mldsaKey.KeyID,
		"mldsaPubB64": "", // filled below from the keyset entry
		"ecdsaKeyId":  keyID,
	}
	entry, err := ks.Lookup(mldsaKey.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	fixture["mldsaPubB64"] = base64.StdEncoding.EncodeToString(entry.Key)

	out, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("AEGISGATE_LENS_FIXTURE_OUT"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture written: %s (mldsaKeyId=%s)", os.Getenv("AEGISGATE_LENS_FIXTURE_OUT"), mldsaKey.KeyID)
}
