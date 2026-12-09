// SPDX-License-Identifier: Apache-2.0
// Phase 6 (surface 6) entitlement PQC dual-sign tests: dual-signed
// attestation verifies both legs, legacy verifies, tamper/strict
// negatives, anti-stripping bind, keyset handler, and the
// cross-language fixture self-check.

package entitlement

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

func pqcTestKeys(t *testing.T) (*ioc.KeyRing, pqcsign.SignKey, *pqcsign.KeySet) {
	t.Helper()
	// Phase 6 fixture signing keyring: the committed, deliberately
	// test-only ECDSA P-256 key (testdata/phase6-fixture-keyring.json)
	// whose public half is anchored in the Lens embedded keyset
	// (src/entitlement-keyset.js). Deterministic so the cross-language
	// fixture never depends on local key material.
	kr, err := ioc.LoadKeyRing("testdata/phase6-fixture-keyring.json")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := pqcsign.CeremonySeedFromHex(lensFixturePQCSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	mldsa, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatal(err)
	}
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
	if err := ks.AddSignKey(mldsa); err != nil {
		t.Fatal(err)
	}
	return kr, mldsa, ks
}

func pqcTestAttestation() *EntitlementAttestation {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	return &EntitlementAttestation{
		Serial:    "pqc-test-0001",
		TenantID:  "acme-corp",
		SeatID:    "fleet",
		Tier:      "business",
		Features:  []string{"mdm"},
		IssuedAt:  now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
}

func TestSignDualWithKeyRing_BothLegsVerify(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	if att.PQCEnvelope == nil {
		t.Fatal("dual-sign produced no PQC envelope")
	}
	// Envelope carries both legs, classical leg reusing the attestation keyId.
	algs := map[string]bool{}
	for _, s := range att.PQCEnvelope.Signatures {
		algs[string(s.Alg)] = true
		if s.Alg == pqcsign.AlgECDSAP256 && s.KeyID != att.Signature.KeyID {
			t.Errorf("classical envelope leg keyId %q != attestation keyId %q", s.KeyID, att.Signature.KeyID)
		}
	}
	if !algs["ECDSA-P256"] || !algs["ML-DSA-65"] {
		t.Fatalf("envelope legs = %v", algs)
	}
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	res, err := att.VerifyPQC(ks, nil, now)
	if err != nil {
		t.Fatalf("VerifyPQC: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Fatalf("expected both legs verified, got %+v", res)
	}
	// Legacy path still verifies the dual-signed artifact (field
	// compat: the envelope rides as an ignored-by-Verify field).
	if err := att.Verify(); err != nil {
		t.Errorf("legacy Verify on dual-signed artifact: %v", err)
	}
}

func TestSignDualWithKeyRing_NoPQCKeysIsLegacy(t *testing.T) {
	kr, _, _ := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, nil); err != nil {
		t.Fatal(err)
	}
	if att.PQCEnvelope != nil {
		t.Fatal("empty pqcKeys must not produce an envelope")
	}
	ks := pqcsign.NewKeySet()
	_, err := att.VerifyPQC(ks, &pqcsign.SunsetPolicy{}, time.Now().UTC())
	if err == nil {
		t.Fatal("legacy artifact with zero policy must be rejected (fail-closed)")
	}
}

func TestVerifyPQC_TamperedPayloadRejected(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	// Tamper AFTER signing: the payload hash must no longer match.
	att.Tier = "enterprise"
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("tampered attestation must fail envelope verification")
	}
}

func TestVerifyPQC_TamperedEnvelopeSignatureRejected(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	// Flip a byte of the ML-DSA leg.
	for i := range att.PQCEnvelope.Signatures {
		if att.PQCEnvelope.Signatures[i].Alg == pqcsign.AlgMLDSA65 {
			sig := att.PQCEnvelope.Signatures[i].Value
			sig[0] ^= 0xFF
		}
	}
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("tampered ML-DSA leg must fail verification")
	}
}

func TestVerifyPQC_UnknownKeyRejected(t *testing.T) {
	kr, mldsa, _ := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	// Keyset missing the ML-DSA entry: fail-closed rejection.
	keyID, priv, err := kr.CurrentKey()
	if err != nil {
		t.Fatal(err)
	}
	pubSEC1, err := ioc.PublicKeyToSEC1(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	partial := pqcsign.NewKeySet()
	if err := partial.AddKey(pqcsign.PublicKeyEntry{KeyID: keyID, Alg: pqcsign.AlgECDSAP256, Key: pubSEC1}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	if _, err := att.VerifyPQC(partial, nil, now); err == nil {
		t.Fatal("keyset missing the PQ keyId must reject (fail-closed)")
	}
	// Nil keyset: also fail-closed.
	if _, err := att.VerifyPQC(nil, nil, now); err == nil {
		t.Fatal("nil keyset must reject envelope-bearing attestation")
	}
}

func TestVerifyPQC_EnvelopeStrippingBreaksClassicalLeg(t *testing.T) {
	kr, mldsa, _ := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	// Strip the envelope: the attestation signature no longer matches
	// (it covers the envelope-bearing payload).
	stripped := *att
	stripped.PQCEnvelope = nil
	if err := stripped.Verify(); err == nil {
		t.Fatal("envelope stripping must break the classical attestation leg (anti-downgrade bind)")
	}
}

func TestVerifyPQC_LegacyArtifactWindow(t *testing.T) {
	kr, _, _ := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignWithKeyRing(kr); err != nil {
		t.Fatal(err)
	}
	// Default policy: issued 2027-01-01, cutoff 2027-06-30 → accepted.
	_, mldsa, ks := pqcTestKeys(t)
	_ = mldsa
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	if _, err := att.VerifyPQC(ks, nil, now); err != nil {
		t.Fatalf("legacy artifact inside window: %v", err)
	}
	// Issued AFTER the cutoff: rejected.
	att.IssuedAt = time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("classical-only artifact issued after cutoff must be rejected")
	}
}

func TestVerifyPQC_NegativeInputs(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	// nil attestation
	var nilAtt *EntitlementAttestation
	if _, err := nilAtt.VerifyPQC(ks, nil, time.Now()); err == nil {
		t.Fatal("nil attestation must be rejected")
	}
	// nil envelope leg input: PQCPayload on nil
	if _, err := nilAtt.PQCPayload(); err == nil {
		t.Fatal("PQCPayload on nil attestation must error")
	}
	// malformed envelope: bad version
	att.PQCEnvelope.Version = 99
	if _, err := att.VerifyPQC(ks, nil, time.Now()); err == nil {
		t.Fatal("bad envelope version must be rejected")
	}
}

func TestPQCKeySetHandler(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	_ = kr
	h := PQCKeySetHandler(ks)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/entitlement/keyset", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status = %d", rr.Code)
	}
	parsed, err := pqcsign.UnmarshalKeySet(rr.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Lookup(mldsa.KeyID); err != nil {
		t.Fatalf("served keyset missing ML-DSA key: %v", err)
	}
	// Method guard.
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest(http.MethodPost, "/api/v1/entitlement/keyset", nil))
	if rr2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d", rr2.Code)
	}
	// HEAD.
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, httptest.NewRequest(http.MethodHead, "/api/v1/entitlement/keyset", nil))
	if rr3.Code != 200 || rr3.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d body=%d", rr3.Code, rr3.Body.Len())
	}
	// Nil keyset → 503 (fail-closed, not an empty set).
	rr4 := httptest.NewRecorder()
	PQCKeySetHandler(nil).ServeHTTP(rr4, req)
	if rr4.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil keyset status = %d", rr4.Code)
	}
}

// TestPQCFixtureCrossLanguageSelfCheck asserts the fixture shape the
// Lens JS tests rely on: the canonical byte strings in
// fixture_gen_pqc_test.go's output are reproducible from the wire
// JSON alone (round-trip through Unmarshal), i.e. the JS verifier's
// inputs are exactly the wire strings.
func TestPQCFixtureCrossLanguageSelfCheck(t *testing.T) {
	kr, mldsa, _ := pqcTestKeys(t)
	att := pqcTestAttestation()
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	var rt EntitlementAttestation
	if err := json.Unmarshal(wire, &rt); err != nil {
		t.Fatal(err)
	}
	// Payload and envelope bytes recomputed from the round-tripped
	// wire form must be byte-identical (this is the property the JS
	// canonical-bytes loop exercises on the same wire JSON).
	p1, err := att.Payload()
	if err != nil {
		t.Fatal(err)
	}
	p2, err := rt.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if string(p1) != string(p2) {
		t.Fatalf("payload bytes diverge after wire round-trip:\n%s\n%s", p1, p2)
	}
	pp1, err := att.PQCPayload()
	if err != nil {
		t.Fatal(err)
	}
	pp2, err := rt.PQCPayload()
	if err != nil {
		t.Fatal(err)
	}
	if string(pp1) != string(pp2) {
		t.Fatalf("PQC payload bytes diverge after wire round-trip:\n%s\n%s", pp1, pp2)
	}
	sb1, err := att.PQCEnvelope.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	sb2, err := rt.PQCEnvelope.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(sb1) != string(sb2) {
		t.Fatalf("envelope signed bytes diverge after wire round-trip:\n%s\n%s", sb1, sb2)
	}
	// payloadHash is the sha256 of the PQC payload (hex).
	sum := sha256.Sum256(pp1)
	if got := hex.EncodeToString(sum[:]); got != att.PQCEnvelope.PayloadHash {
		t.Fatalf("payloadHash mismatch: %s vs %s", got, att.PQCEnvelope.PayloadHash)
	}
	// The ML-DSA signature in the fixture is the raw FIPS-204 sig
	// (base64 in JSON): decode round-trip sanity.
	for _, s := range att.PQCEnvelope.Signatures {
		if s.Alg == pqcsign.AlgMLDSA65 {
			if _, err := base64.StdEncoding.DecodeString(base64.StdEncoding.EncodeToString(s.Value)); err != nil {
				t.Fatal(err)
			}
			if len(s.Value) == 0 {
				t.Fatal("empty ML-DSA signature")
			}
		}
	}
}
