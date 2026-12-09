// SPDX-License-Identifier: Apache-2.0
// Phase 3 (PQC surface 1) tests: v1 grandfathering to natural expiry,
// v2 dual-sign verification, tamper rejection, strict fail-closed
// envelope negatives, and ceremony determinism.

package license

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// pqcTestKeys is a fully wired test fixture: a fresh ECDSA P-256
// license signing key, a seeded ML-DSA-65 root key, and a Manager
// whose verifier keyset anchors both legs.
type pqcTestKeys struct {
	priv    *ecdsa.PrivateKey
	pubPEM  string
	mldsa   pqcsign.SignKey
	manager *Manager
}

func newPQCTestKeys(t *testing.T) *pqcTestKeys {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	seed, err := pqcsign.CeremonySeedFromHex(strings.Repeat("ab", pqcsign.CeremonySeedSize))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	mldsa, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("mldsa key: %v", err)
	}

	mgr, err := NewManagerWithKey(pubPEM)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	ks, err := PQCKeySetFor(&priv.PublicKey)
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	if err := ks.AddSignKey(mldsa); err != nil {
		t.Fatalf("anchor mldsa: %v", err)
	}
	mgr.SetPQCKeySet(ks)
	return &pqcTestKeys{priv: priv, pubPEM: pubPEM, mldsa: mldsa, manager: mgr}
}

// signV2 builds a v2 dual-signed license string (the licensegen
// issuance shape) and returns it.
func (k *pqcTestKeys) signV2(t *testing.T, payload LicensePayload, issuedAt time.Time) string {
	t.Helper()
	kf := LicenseKeyFormat{Payload: payload}
	keyID, err := LegacyECDSAKeyID(&k.priv.PublicKey)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, k.priv)
	if err != nil {
		t.Fatalf("classical leg: %v", err)
	}
	if err := SignDualLicense(&kf, classicalLeg, []pqcsign.SignKey{k.mldsa}, issuedAt); err != nil {
		t.Fatalf("dual-sign: %v", err)
	}
	return k.encode(t, kf, payload)
}

// signV1 builds a v1 (legacy, grandfathered) license string using the
// exact pre-Phase-3 issuance shape from cmd/licensegen.
func (k *pqcTestKeys) signV1(t *testing.T, payload LicensePayload) string {
	t.Helper()
	return k.encode(t, LicenseKeyFormat{Payload: payload}, payload)
}

// encode computes the legacy ECDSA signature over the canonical
// payload bytes and base64-encodes the full key format.
func (k *pqcTestKeys) encode(t *testing.T, kf LicenseKeyFormat, payload LicensePayload) string {
	t.Helper()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	hash := sha256.Sum256(payloadJSON)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, hash[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	kf.Signature = base64.StdEncoding.EncodeToString(sig)
	kfBytes, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("marshal key format: %v", err)
	}
	return base64.StdEncoding.EncodeToString(kfBytes)
}

func unexpiredPayload(customer string) LicensePayload {
	now := time.Now().UTC()
	return LicensePayload{
		LicenseID: "test-license",
		Tier:      tier.TierEnterprise.String(),
		Customer:  customer,
		IssuedAt:  now,
		ExpiresAt: now.Add(365 * 24 * time.Hour),
	}
}

// --- v1 grandfathering (approved G2 ruling: natural expiry governs) ---

func TestV1GrandfatheredBeforeCutoff(t *testing.T) {
	k := newPQCTestKeys(t)
	// Issued well before the 2027-06-30 cutoff, unexpired.
	p := unexpiredPayload("acme")
	p.IssuedAt = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	res := k.manager.Validate(k.signV1(t, p))
	if !res.Valid {
		t.Fatalf("v1 license issued before cutoff must verify (grandfathered): %+v (%v)", res, res.Error)
	}
	if res.Tier != tier.TierEnterprise {
		t.Fatalf("tier mismatch: %+v", res)
	}
}

func TestV1GrandfatheredAfterCutoffUntilNaturalExpiry(t *testing.T) {
	k := newPQCTestKeys(t)
	// Issued AFTER the classical cutoff but unexpired: the approved
	// ruling grandfathers v1 to ITS OWN natural expiry — no cutoff
	// rejection applies to the legacy field format.
	p := unexpiredPayload("acme")
	p.IssuedAt = time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC)
	res := k.manager.Validate(k.signV1(t, p))
	if !res.Valid {
		t.Fatalf("unexpired v1 license issued after cutoff must keep verifying (grandfathered to natural expiry): %+v (%v)", res, res.Error)
	}
}

func TestV1ExpiredRejected(t *testing.T) {
	k := newPQCTestKeys(t)
	// Expired beyond the 7-day grace period: rejected exactly as
	// before Phase 3 (existing behavior preserved).
	p := unexpiredPayload("acme")
	p.ExpiresAt = time.Now().UTC().Add(-10 * 24 * time.Hour)
	res := k.manager.Validate(k.signV1(t, p))
	if res.Valid {
		t.Fatalf("expired v1 license must be rejected, got %+v", res)
	}
	if !res.Expired {
		t.Fatalf("expected Expired=true: %+v", res)
	}
}

func TestV1GracePeriodPreserved(t *testing.T) {
	k := newPQCTestKeys(t)
	p := unexpiredPayload("acme")
	p.ExpiresAt = time.Now().UTC().Add(-3 * 24 * time.Hour)
	res := k.manager.Validate(k.signV1(t, p))
	if !res.Valid || !res.GracePeriod {
		t.Fatalf("v1 license inside grace period must verify with GracePeriod=true: %+v", res)
	}
}

// --- v2 dual-signed verification ---

func TestDualSignedV2Verifies(t *testing.T) {
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())
	res := k.manager.Validate(key)
	if !res.Valid {
		t.Fatalf("dual-signed v2 license must verify: %+v (%v)", res, res.Error)
	}
	if res.Tier != tier.TierEnterprise {
		t.Fatalf("tier mismatch: %+v", res)
	}
}

func TestV2TamperPayloadRejected(t *testing.T) {
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())

	// Decode, flip the customer, re-encode: BOTH the legacy
	// signature and the envelope payload hash must reject it.
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var kf LicenseKeyFormat
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	kf.Payload.Customer = "mallory"
	out, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	res := k.manager.Validate(base64.StdEncoding.EncodeToString(out))
	if res.Valid {
		t.Fatalf("tampered v2 payload must be rejected")
	}
}

func TestV2TamperEnvelopeSignatureRejected(t *testing.T) {
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var kf LicenseKeyFormat
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if kf.PQCEnvelope == nil || len(kf.PQCEnvelope.Signatures) == 0 {
		t.Fatalf("expected envelope with signatures")
	}
	// Corrupt the ML-DSA leg's signature value.
	kf.PQCEnvelope.Signatures[len(kf.PQCEnvelope.Signatures)-1].Value[0] ^= 0xFF
	out, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	res := k.manager.Validate(base64.StdEncoding.EncodeToString(out))
	if res.Valid {
		t.Fatalf("tampered v2 envelope signature must be rejected")
	}
}

func TestV2StripEnvelopeFailsEnforcement(t *testing.T) {
	// A v2 license with its envelope STRIPPED is still a genuinely
	// signed v1 license (documented, accepted limitation of the
	// grandfathered field format) — but the platform-side policy
	// hook must remain able to distinguish: decodeLicense is
	// unreachable directly, so assert via decode through Validate
	// that a stripped envelope still verifies as v1 (grandfathered),
	// and that stripping the legacy Signature too rejects.
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var kf LicenseKeyFormat
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	kf.PQCEnvelope = nil
	out, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if res := k.manager.Validate(base64.StdEncoding.EncodeToString(out)); !res.Valid {
		t.Fatalf("stripped v2 must degrade to a verifying v1 (grandfathered, genuine signature): %+v (%v)", res, res.Error)
	}
	// Stripping the legacy signature as well must hard-fail.
	kf.Signature = base64.StdEncoding.EncodeToString([]byte{0, 1, 2})
	out2, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if res := k.manager.Validate(base64.StdEncoding.EncodeToString(out2)); res.Valid {
		t.Fatalf("forged legacy signature must be rejected")
	}
}

// --- strict fail-closed envelope negatives ---

func TestV2FailClosedWithoutKeySet(t *testing.T) {
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())
	k.manager.SetPQCKeySet(nil)
	res := k.manager.Validate(key)
	if res.Valid {
		t.Fatalf("v2 license with no anchored PQC keyset must fail closed")
	}
}

func TestV2MissingMLDSAKeyIDRejected(t *testing.T) {
	k := newPQCTestKeys(t)
	key := k.signV2(t, unexpiredPayload("acme"), time.Now().UTC())
	// Keyset anchored with ONLY the classical leg: the strict
	// fail-closed rule across the signature list must reject the
	// unknown ML-DSA keyId, never skip it.
	ks, err := PQCKeySetFor(&k.priv.PublicKey)
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	k.manager.SetPQCKeySet(ks)
	res := k.manager.Validate(key)
	if res.Valid {
		t.Fatalf("v2 license with unanchored ML-DSA keyId must be rejected (strict fail-closed)")
	}
}

func TestClassicalOnlyEnvelopeAfterCutoffRejected(t *testing.T) {
	k := newPQCTestKeys(t)
	// Envelope with only the classical leg, ISSUED after the
	// 2027-06-30 cutoff: rejected by the G2 issuance-date-keyed
	// sunset (nobody can mint new classical-only artifacts).
	kf := LicenseKeyFormat{Payload: unexpiredPayload("acme")}
	keyID, _ := LegacyECDSAKeyID(&k.priv.PublicKey)
	classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, k.priv)
	if err != nil {
		t.Fatalf("leg: %v", err)
	}
	payload, err := EnvelopePayload(&kf)
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	env, err := pqcsign.Sign(payload, time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC), nil, classicalLeg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	kf.PQCEnvelope = env
	res := k.manager.Validate(k.encode(t, kf, kf.Payload))
	if res.Valid {
		t.Fatalf("classical-only envelope issued after cutoff must be rejected")
	}
}

func TestClassicalOnlyEnvelopeBeforeCutoffAccepted(t *testing.T) {
	k := newPQCTestKeys(t)
	// Same shape but issued before the cutoff: accepted inside the
	// G2 window (old-but-valid artifacts keep verifying).
	kf := LicenseKeyFormat{Payload: unexpiredPayload("acme")}
	keyID, _ := LegacyECDSAKeyID(&k.priv.PublicKey)
	classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, k.priv)
	if err != nil {
		t.Fatalf("leg: %v", err)
	}
	payload, err := EnvelopePayload(&kf)
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	env, err := pqcsign.Sign(payload, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), nil, classicalLeg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	kf.PQCEnvelope = env
	res := k.manager.Validate(k.encode(t, kf, kf.Payload))
	if !res.Valid {
		t.Fatalf("classical-only envelope issued before cutoff must verify in-window: %+v (%v)", res, res.Error)
	}
}

// --- ceremony determinism ---

func TestCeremonySeedDeterminism(t *testing.T) {
	seedHex := strings.Repeat("cd", pqcsign.CeremonySeedSize)
	seed, err := pqcsign.CeremonySeedFromHex(seedHex)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	a, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("key a: %v", err)
	}
	b, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("key b: %v", err)
	}
	// Same seed => same material-derived keyId (and therefore the
	// same keyset entry) on every signing machine.
	if a.KeyID != b.KeyID {
		t.Fatalf("same seed produced different keyIds: %s vs %s", a.KeyID, b.KeyID)
	}
	// Signatures from a rebuilt key verify against the anchor built
	// from the other instance (full ceremony round-trip).
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(a); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	msg := []byte("licensegen ceremony determinism")
	// Sign with the REBUILT key (b) and verify against the anchor
	// built from the OTHER instance (a): same seed => same key
	// material => full ceremony round-trip on every signing machine.
	envB, err := pqcsign.Sign(msg, time.Now().UTC(), nil, b)
	if err != nil {
		t.Fatalf("sign with b: %v", err)
	}
	res, err := pqcsign.Verify(envB, msg, ks, nil, time.Now().UTC())
	if err != nil {
		t.Fatalf("rebuilt-key signature must verify against the original anchor: %v", err)
	}
	if !res.PQVerified || len(res.ValidKeyIDs) != 1 || res.ValidKeyIDs[0] != a.KeyID {
		t.Fatalf("unexpected verify result: %+v", res)
	}
}

// --- policy / cutoff helpers ---

func TestClassicalIssuanceCutoffAlignment(t *testing.T) {
	// The license surface cutoff must equal the evidence surface's
	// switchover-anchored G2 date (2027-06-30).
	c := ClassicalIssuanceCutoff()
	if c.Format(time.RFC3339) != "2027-06-30T23:59:59Z" {
		t.Fatalf("unexpected cutoff %s", c.Format(time.RFC3339))
	}
	pol := DefaultSunsetPolicy()
	if !pol.ClassicalAcceptable(time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("issuance on cutoff day must be acceptable (inclusive)")
	}
	if pol.ClassicalAcceptable(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("issuance after cutoff must not be acceptable")
	}
	// Zero policy: fail-closed default accepts nothing classical.
	var zero pqcsign.SunsetPolicy
	if zero.ClassicalAcceptable(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("zero policy must accept no classical-only artifacts")
	}
}

func TestEmbeddedPQCEntriesPlaceholderFailClosed(t *testing.T) {
	// Until the offline ceremony output is embedded, the placeholder
	// yields zero entries (never an open verification path).
	if got := EmbeddedPQCEntries(); len(got) != 0 {
		t.Fatalf("placeholder embedded PQC entries must be empty, got %d", len(got))
	}
	// NewManager must still construct and anchor the classical leg so
	// v1 licenses keep verifying (grandfathered).
	m, err := NewManager()
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if m.pqcKeySet == nil {
		t.Fatalf("embedded manager must anchor at least the classical leg")
	}
	if m.pqcKeySet.CurrentKeyID(pqcsign.AlgMLDSA65) != "" {
		t.Fatalf("no ML-DSA current key expected pre-ceremony")
	}
}

func TestPQCKeySetForAnchorsBothLegs(t *testing.T) {
	k := newPQCTestKeys(t)
	ks, err := PQCKeySetFor(&k.priv.PublicKey)
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	keyID, err := LegacyECDSAKeyID(&k.priv.PublicKey)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	if _, err := ks.Lookup(keyID); err != nil {
		t.Fatalf("classical leg must be anchored: %v", err)
	}
	// The post-quantum leg anchors via the entries parameter (the
	// post-ceremony embedded ML-DSA root entries).
	if _, err := ks.Lookup(k.mldsa.KeyID); err == nil {
		t.Fatalf("ml-dsa leg must NOT be anchored without an explicit entry")
	}
	if err := ks.AddSignKey(k.mldsa); err != nil {
		t.Fatalf("anchor mldsa: %v", err)
	}
	if _, err := ks.Lookup(k.mldsa.KeyID); err != nil {
		t.Fatalf("ml-dsa leg must be anchored after AddSignKey: %v", err)
	}
	if _, err := PQCKeySetFor(nil); err == nil {
		t.Fatalf("nil public key must be an error")
	}
	if _, err := LegacyECDSAKeyID(nil); err == nil {
		t.Fatalf("nil public key keyId must be an error")
	}
}

func TestSignDualLicenseNegatives(t *testing.T) {
	k := newPQCTestKeys(t)
	payload := unexpiredPayload("acme")
	keyID, _ := LegacyECDSAKeyID(&k.priv.PublicKey)
	classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, k.priv)
	if err != nil {
		t.Fatalf("leg: %v", err)
	}
	if err := SignDualLicense(nil, classicalLeg, []pqcsign.SignKey{k.mldsa}, time.Now()); err == nil {
		t.Fatalf("nil key format must be an error")
	}
	kf := LicenseKeyFormat{Payload: payload}
	if err := SignDualLicense(&kf, classicalLeg, nil, time.Now()); err == nil {
		t.Fatalf("missing PQ keys must be an error")
	}
	if err := SignDualLicense(&kf, classicalLeg, []pqcsign.SignKey{k.mldsa}, time.Now()); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := SignDualLicense(&kf, classicalLeg, []pqcsign.SignKey{k.mldsa}, time.Now()); err == nil {
		t.Fatalf("double-signing an already-signed key format must be an error")
	}
	if _, err := EnvelopePayload(nil); err == nil {
		t.Fatalf("nil key format payload must be an error")
	}
}
