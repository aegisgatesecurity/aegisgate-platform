// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Evidence PQC dual-sign tests (Phase 2, surface 2)
//
// Covers the approved Phase 2 test matrix:
//   - field-compat: legacy-only (ECDSA) artifact verifies during the
//     window; the same artifact with an issuance date after the
//     classical cutoff is rejected (issuance-date-keyed G2 sunset);
//   - dual-signed artifact verifies (PQ + classical legs);
//   - tamper rejection (manifest content mutation);
//   - keyset with both keyIds anchored;
//   - strict-list negatives: a verifier keyset missing a leg
//     rejects the dual envelope; classical-only envelopes issued
//     after the cutoff / under the zero policy are rejected.

package evidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// newPQCTestBuilder returns a Builder configured with a classical
// ECDSA leg and an ML-DSA-65 leg, plus the verifier keyset anchoring
// both keyIds, and the signing keys.
func newPQCTestBuilder(t *testing.T) (*Builder, *ecdsa.PrivateKey, pqcsign.SignKey, *pqcsign.KeySet) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "test-evidence-mldsa")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     mgr,
		SigningKey:     key,
		KeyID:          "test-pqc-key",
		BuilderVersion: "v3.5.0-pqctest",
		EventSource:    logging.NewRingBuffer(10),
		PQCSignKeys:    []pqcsign.SignKey{mldsaKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	ks := pqcsign.NewKeySet()
	ecdsaLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, "test-pqc-key", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.AddSignKey(ecdsaLeg); err != nil {
		t.Fatal(err)
	}
	if err := ks.AddSignKey(mldsaKey); err != nil {
		t.Fatal(err)
	}
	return b, key, mldsaKey, ks
}

func buildTestManifest(t *testing.T, b *Builder) *Manifest {
	t.Helper()
	ctx := context.Background()
	m, err := b.Build(ctx, "atlas", time.Now().Add(-24*time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return m
}

// TestVerifyWithPolicy_FieldCompatLegacy verifies the field-compat
// leg: a legacy (ECDSA-only, no PQCEnvelope) artifact issued today
// — the shape of every evidence manifest in the field — keeps
// verifying under the window policy, and keeps verifying after the
// window too as long as it was issued at or before the cutoff.
func TestVerifyWithPolicy_FieldCompatLegacy(t *testing.T) {
	_, key, _, _ := newPQCTestBuilder(t)
	// Legacy issuance: builder with NO PQ keys.
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	lb, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     mgr,
		SigningKey:     key,
		KeyID:          "test-pqc-key",
		BuilderVersion: "v3.5.0-pqctest",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := buildTestManifest(t, lb)
	if m.PQCEnvelope != nil {
		t.Fatal("legacy builder emitted a PQC envelope")
	}
	now := time.Now().UTC()
	res, err := VerifyWithPolicy(m, nil, DefaultSunsetPolicy(), now)
	if err != nil {
		t.Fatalf("field-compat legacy artifact rejected during window: %v", err)
	}
	if !res.ClassicalVerified || res.PQVerified {
		t.Errorf("legacy verification result = %+v, want ClassicalVerified only", res)
	}

	// The same artifact still verifies after the window closes
	// (issuance-date-keyed: old-but-valid keeps verifying).
	afterWindow := ClassicalIssuanceCutoff().AddDate(1, 0, 0)
	if _, err := VerifyWithPolicy(m, nil, DefaultSunsetPolicy(), afterWindow); err != nil {
		t.Errorf("legacy artifact issued before cutoff must keep verifying after the window: %v", err)
	}
}

// TestVerifyWithPolicy_LegacyIssuedAfterCutoffRejected: a
// classical-only artifact whose issuance date is after the cutoff
// is rejected — nobody can mint new classical-only evidence past
// the switchover tail.
func TestVerifyWithPolicy_LegacyIssuedAfterCutoffRejected(t *testing.T) {
	_, key, _, _ := newPQCTestBuilder(t)
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	lb, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     mgr,
		SigningKey:     key,
		KeyID:          "test-pqc-key",
		BuilderVersion: "v3.5.0-pqctest",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := buildTestManifest(t, lb)
	// Forge the issuance date forward (a downlevel signer that
	// keeps minting classical-only artifacts).
	m.Signature.SignedAt = ClassicalIssuanceCutoff().Add(time.Hour)
	if _, err := VerifyWithPolicy(m, nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("classical-only artifact issued after cutoff must be rejected")
	}

	// Zero SignedAt under a non-zero policy is fail-closed.
	m.Signature.SignedAt = time.Time{}
	if _, err := VerifyWithPolicy(m, nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("zero SignedAt must be rejected under a non-zero policy")
	}
}

// TestVerifyWithPolicy_DualSignedVerifies: new issuance emits the
// envelope with both legs; the verifier keyset anchors both keyIds;
// verification succeeds with PQVerified and ClassicalVerified.
func TestVerifyWithPolicy_DualSignedVerifies(t *testing.T) {
	b, _, mldsaKey, ks := newPQCTestBuilder(t)
	m := buildTestManifest(t, b)
	if m.PQCEnvelope == nil {
		t.Fatal("builder with PQCSignKeys emitted no PQC envelope")
	}
	if len(m.PQCEnvelope.Signatures) != 2 {
		t.Fatalf("envelope has %d signatures, want 2 (classical + PQ)", len(m.PQCEnvelope.Signatures))
	}
	gotAlgs := map[string]bool{}
	for _, s := range m.PQCEnvelope.Signatures {
		gotAlgs[string(s.Alg)] = true
	}
	if !gotAlgs["ECDSA-P256"] || !gotAlgs["ML-DSA-65"] {
		t.Errorf("envelope legs = %v, want ECDSA-P256 + ML-DSA-65", gotAlgs)
	}
	// Both keyIds anchored in the keyset.
	for _, id := range []string{"test-pqc-key", mldsaKey.KeyID} {
		if _, err := ks.Lookup(id); err != nil {
			t.Errorf("keyset missing keyId %q: %v", id, err)
		}
	}
	res, err := VerifyWithPolicy(m, ks, DefaultSunsetPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatalf("dual-signed manifest rejected: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Errorf("result = %+v, want both legs verified", res)
	}
	if len(res.ValidKeyIDs) != 2 {
		t.Errorf("ValidKeyIDs = %v, want both keyIds", res.ValidKeyIDs)
	}

	// Downlevel verifiers keep verifying via the legacy field (the
	// legacy signature covers the envelope, so it verifies too).
	if err := Verify(m); err != nil {
		t.Errorf("downlevel legacy Verify on dual-signed manifest: %v", err)
	}

	// Dual-signed artifact verifies even after the cutoff closes
	// (the PQ leg exempts it from the classical sunset).
	afterWindow := ClassicalIssuanceCutoff().AddDate(1, 0, 0)
	if _, err := VerifyWithPolicy(m, ks, DefaultSunsetPolicy(), afterWindow); err != nil {
		t.Errorf("dual-signed manifest after window: %v", err)
	}
}

// TestVerifyWithPolicy_TamperRejected: mutating manifest content
// after signing invalidates both the envelope and the legacy
// signature.
func TestVerifyWithPolicy_TamperRejected(t *testing.T) {
	b, _, _, ks := newPQCTestBuilder(t)
	m := buildTestManifest(t, b)
	m.FrameworkEvidence.Score = 100 // tamper
	if _, err := VerifyWithPolicy(m, ks, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("tampered manifest must be rejected")
	}
	if err := Verify(m); err == nil {
		t.Fatal("tampered manifest must also fail legacy Verify")
	}

	// Tampering the envelope alone (e.g. swapping the payload hash)
	// is rejected too.
	m2 := buildTestManifest(t, b)
	m2.PQCEnvelope.PayloadHash = strings.Repeat("0", 64)
	if _, err := VerifyWithPolicy(m2, ks, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("tampered envelope must be rejected")
	}
}

// TestVerifyWithPolicy_StrictListNegatives: the whole signature
// list must verify against the keyset — a verifier whose keyset is
// missing a leg's keyId rejects the envelope (fail-closed, never
// skip).
func TestVerifyWithPolicy_StrictListNegatives(t *testing.T) {
	b, _, mldsaKey, ks := newPQCTestBuilder(t)
	m := buildTestManifest(t, b)

	// Verifier missing the ML-DSA leg.
	missingPQ := pqcsign.NewKeySet()
	ecdsaLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, "test-pqc-key", b.deps.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := missingPQ.AddSignKey(ecdsaLeg); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithPolicy(m, missingPQ, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("verifier keyset missing the ML-DSA leg must reject the envelope")
	}

	// Verifier missing the classical leg.
	missingClassical := pqcsign.NewKeySet()
	if err := missingClassical.AddSignKey(mldsaKey); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithPolicy(m, missingClassical, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("verifier keyset missing the classical leg must reject the envelope")
	}

	// Nil keyset is fail-closed.
	if _, err := VerifyWithPolicy(m, nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("nil keyset must be rejected for an enveloped manifest")
	}

	// Nil manifest is fail-closed.
	if _, err := VerifyWithPolicy(nil, ks, nil, time.Now().UTC()); err == nil {
		t.Fatal("nil manifest must be rejected")
	}
}

// TestVerifyWithPolicy_ClassicalOnlyEnvelopeAfterCutoff: a
// classical-only pqcsign envelope issued after the cutoff is
// rejected; the zero policy rejects classical-only envelopes
// regardless of issuance date.
func TestVerifyWithPolicy_ClassicalOnlyEnvelopeAfterCutoff(t *testing.T) {
	b, _, _, ks := newPQCTestBuilder(t)
	m := buildTestManifest(t, b)
	payload, err := pqcPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, "test-pqc-key", b.deps.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	afterCutoff := ClassicalIssuanceCutoff().Add(time.Hour)
	env, err := pqcsign.Sign(payload, afterCutoff, nil, ecdsaLeg)
	if err != nil {
		t.Fatal(err)
	}
	m.PQCEnvelope = env
	if _, err := VerifyWithPolicy(m, ks, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("classical-only envelope issued after cutoff must be rejected")
	}
	// Issued before the cutoff it is accepted (grandfathered).
	envOK, err := pqcsign.Sign(payload, ClassicalIssuanceCutoff().Add(-24*time.Hour), nil, ecdsaLeg)
	if err != nil {
		t.Fatal(err)
	}
	m.PQCEnvelope = envOK
	if _, err := VerifyWithPolicy(m, ks, DefaultSunsetPolicy(), time.Now().UTC()); err != nil {
		t.Errorf("classical-only envelope issued before cutoff must verify: %v", err)
	}
	// Zero policy rejects it regardless.
	zero := &pqcsign.SunsetPolicy{}
	if _, err := VerifyWithPolicy(m, ks, zero, time.Now().UTC()); err == nil {
		t.Fatal("zero policy must reject classical-only envelopes")
	}
}

// TestSignKeysForBuilder: no PQ keys -> no envelope keys; non-ECDSA
// classical signing key is an error.
func TestSignKeysForBuilder(t *testing.T) {
	if keys, err := SignKeysForBuilder(nil, "", nil); err != nil || keys != nil {
		t.Errorf("empty PQ key list should be a no-op, got %v, %v", keys, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SignKeysForBuilder(key, "kid", []pqcsign.SignKey{mldsaKey})
	if err != nil {
		t.Fatalf("SignKeysForBuilder: %v", err)
	}
	if len(keys) != 2 || keys[0].KeyID != "kid" || keys[1].KeyID != mldsaKey.KeyID {
		t.Errorf("keys = %+v, want [classical kid, mldsa]", keys)
	}
	// Non-ECDSA signing key with PQ keys configured is an error.
	if _, err := SignKeysForBuilder(struct{}{}, "kid", []pqcsign.SignKey{mldsaKey}); err == nil {
		t.Fatal("non-ECDSA signing key must be rejected")
	}
}

// TestClassicalIssuanceCutoff_Value documents the constant and its
// fail-closed properties.
func TestClassicalIssuanceCutoff_Value(t *testing.T) {
	c := ClassicalIssuanceCutoff()
	if c.IsZero() {
		t.Fatal("ClassicalIssuanceCutoff must not be the zero value")
	}
	if c.UTC().Format(time.DateOnly) != "2027-06-30" {
		t.Errorf("cutoff = %s, want 2027-06-30 (switchover + 2 quarterly releases, matches design-doc MCP sunset date)", c.UTC().Format(time.DateOnly))
	}
	pol := DefaultSunsetPolicy()
	if !pol.ClassicalAcceptable(ClassicalIssuanceCutoff()) {
		t.Error("cutoff date itself must be acceptable (inclusive)")
	}
	if pol.ClassicalAcceptable(ClassicalIssuanceCutoff().Add(time.Second)) {
		t.Error("date after cutoff must not be acceptable")
	}
}

// TestKeySetHandler: GET serves the keyset, HEAD is a no-body 200,
// other methods are 405.
func TestKeySetHandler(t *testing.T) {
	_, _, _, ks := newPQCTestBuilder(t)
	h := KeySetHandler(ks)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rr.Code)
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Errorf("GET status = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	parsed, err := pqcsign.UnmarshalKeySet(rr.Body.Bytes())
	if err != nil {
		t.Fatalf("served keyset does not parse: %v", err)
	}
	if len(parsed.Keys) != 2 {
		t.Errorf("served keyset has %d keys, want 2", len(parsed.Keys))
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodHead, "/", nil))
	if rr.Code != http.StatusOK || rr.Body.Len() != 0 {
		t.Errorf("HEAD status = %d, body = %d bytes, want 200/0", rr.Code, rr.Body.Len())
	}
}

// TestVerifyCrossProtocolWithPolicy exercises both window paths for
// the cross-protocol artifact.
func TestVerifyCrossProtocolWithPolicy(t *testing.T) {
	b, _, _, ks := newPQCTestBuilder(t)
	now := time.Now().UTC()
	cp := &CrossProtocolManifest{
		ManifestID:     "cp-test-1",
		GeneratedAt:    now,
		BuilderVersion: "v3.5.0-pqctest",
	}
	if err := b.signCrossProtocol(cp, now); err != nil {
		t.Fatalf("signCrossProtocol: %v", err)
	}
	if cp.PQCEnvelope == nil {
		t.Fatal("cross-protocol manifest has no PQC envelope")
	}
	res, err := VerifyCrossProtocolWithPolicy(cp, ks, DefaultSunsetPolicy(), now)
	if err != nil {
		t.Fatalf("dual-signed cross-protocol manifest rejected: %v", err)
	}
	if !res.PQVerified {
		t.Errorf("result = %+v, want PQVerified", res)
	}

	// Tamper.
	cp2 := &CrossProtocolManifest{
		ManifestID:     "cp-test-2",
		GeneratedAt:    now,
		BuilderVersion: "v3.5.0-pqctest",
	}
	if err := b.signCrossProtocol(cp2, now); err != nil {
		t.Fatal(err)
	}
	cp2.BuilderVersion = "tampered"
	if _, err := VerifyCrossProtocolWithPolicy(cp2, ks, DefaultSunsetPolicy(), now); err == nil {
		t.Fatal("tampered cross-protocol manifest must be rejected")
	}

	// Legacy path: classical-only artifact issued now verifies;
	// issued after the cutoff it is rejected. The legacy artifact
	// is signed by a downlevel builder (no PQ keys), NOT by
	// stripping a dual-signed envelope — the legacy signature
	// covers the envelope, so stripping correctly breaks the
	// signature (that is the anti-downgrade property).
	lb, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     b.deps.LicenseMgr,
		SigningKey:     b.deps.SigningKey,
		KeyID:          b.deps.KeyID,
		BuilderVersion: "v3.4.0-beta.1-downlevel",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp3 := &CrossProtocolManifest{
		ManifestID:     "cp-test-3",
		GeneratedAt:    now,
		BuilderVersion: "v3.4.0-beta.1-downlevel",
	}
	if err := lb.signCrossProtocol(cp3, now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCrossProtocolWithPolicy(cp3, nil, DefaultSunsetPolicy(), now); err != nil {
		t.Errorf("legacy cross-protocol artifact rejected during window: %v", err)
	}
	cp3.Signature.SignedAt = ClassicalIssuanceCutoff().Add(time.Hour)
	if _, err := VerifyCrossProtocolWithPolicy(cp3, nil, DefaultSunsetPolicy(), now); err == nil {
		t.Fatal("legacy cross-protocol artifact issued after cutoff must be rejected")
	}
	// Nil manifest and zero-SignedAt are fail-closed.
	if _, err := VerifyCrossProtocolWithPolicy(nil, ks, nil, now); err == nil {
		t.Fatal("nil cross-protocol manifest must be rejected")
	}
	cp4 := &CrossProtocolManifest{}
	if _, err := VerifyCrossProtocolWithPolicy(cp4, ks, DefaultSunsetPolicy(), now); err == nil {
		t.Fatal("empty cross-protocol manifest must be rejected")
	}
}
