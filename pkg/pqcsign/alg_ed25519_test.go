// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — pqcsign Ed25519 algorithm tests (Phase 2).
//
// Ed25519 is the assessment signed-report classical leg (design
// doc surface 2: "Ed25519 + ECDSA P-256"); it joins the registry as
// part of the classical transition set (subject to the sunset
// policy, PQ = false).

package pqcsign

import (
	"bytes"
	"testing"
	"time"
)

// TestEd25519Algorithm exercises the registered Ed25519
// implementation: generate, sign, verify, tamper, and seed
// reconstruction.
func TestEd25519Algorithm(t *testing.T) {
	impl, err := lookupAlg(AlgEd25519)
	if err != nil {
		t.Fatalf("Ed25519 not registered: %v", err)
	}
	if impl.PQ {
		t.Error("Ed25519 must be classical (PQ = false) — it is subject to the sunset policy")
	}
	pq, err := IsPQ(AlgEd25519)
	if err != nil || pq {
		t.Errorf("IsPQ(Ed25519) = %v, %v; want false", pq, err)
	}

	priv, pub, err := impl.Generate()
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := impl.PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, gotPub) {
		t.Error("PublicKeyFromPrivate disagrees with Generate's public key")
	}

	msg := []byte("phase-2 evidence assessment report payload")
	sig, err := impl.Sign(priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := impl.Verify(pub, msg, sig); err != nil {
		t.Errorf("verify valid signature: %v", err)
	}
	if err := impl.Verify(pub, append(msg, '!'), sig); err == nil {
		t.Error("tampered message must fail verification")
	}
	if err := impl.Verify(append(pub, 0), msg, sig); err == nil {
		t.Error("malformed public key must fail verification")
	}

	// Seed reconstruction: same seed, same key.
	seed, err := NewCeremonySeed()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := NewSeededSignKey(AlgEd25519, seed, "")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := NewSeededSignKey(AlgEd25519, seed, "")
	if err != nil {
		t.Fatal(err)
	}
	if k1.KeyID != k2.KeyID {
		t.Errorf("seeded keyIds differ: %q vs %q", k1.KeyID, k2.KeyID)
	}

	// End-to-end envelope: dual-sign Ed25519 + ML-DSA-65 and
	// verify against a keyset anchoring both legs.
	mldsa, err := GenerateSignKey(AlgMLDSA65, "")
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(msg, time.Now().UTC(), nil, k1, mldsa)
	if err != nil {
		t.Fatal(err)
	}
	ks := NewKeySet()
	if err := ks.AddSignKey(k1); err != nil {
		t.Fatal(err)
	}
	if err := ks.AddSignKey(mldsa); err != nil {
		t.Fatal(err)
	}
	res, err := Verify(env, msg, ks, nil, time.Now().UTC())
	if err != nil {
		t.Fatalf("dual-sign envelope rejected: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Errorf("result = %+v, want both legs", res)
	}

	// Classical-only Ed25519 envelope issued after the cutoff is
	// rejected (transition-set semantics).
	late := time.Now().UTC().Add(24 * time.Hour)
	envLate, err := Sign(msg, late, nil, k1)
	if err != nil {
		t.Fatal(err)
	}
	zero := &SunsetPolicy{}
	if _, err := Verify(envLate, msg, ks, zero, time.Now().UTC()); err == nil {
		t.Error("zero policy must reject classical-only Ed25519 envelopes")
	}

	// Wrong-type private key is an error (fail-closed type guard).
	if _, err := impl.PublicKeyFromPrivate(mldsa.priv); err == nil {
		t.Error("ML-DSA private key must be rejected by the Ed25519 impl")
	}
	if _, err := impl.Sign(mldsa.priv, msg); err == nil {
		t.Error("Sign with wrong key type must be rejected")
	}
}
