// SPDX-License-Identifier: Apache-2.0
// Error-branch coverage lift for pkg/pqcsign (platform 90%
// per-package floor). Each case pins a fail-closed branch.

package pqcsign

import (
	"strings"
	"testing"
	"time"
)

func TestNilGuardBranches(t *testing.T) {
	var nilEnv *Envelope
	if _, err := nilEnv.SignedBytes(); err == nil || !strings.Contains(err.Error(), "nil envelope") {
		t.Fatalf("nil-envelope SignedBytes: %v", err)
	}
	var nilKS *KeySet
	if err := nilKS.AddKey(PublicKeyEntry{KeyID: "k", Alg: AlgMLDSA65, Key: []byte{1}}); err == nil {
		t.Fatal("nil keyset AddKey must error")
	}
	if err := nilKS.AddSignKey(SignKey{}); err == nil {
		t.Fatal("nil keyset AddSignKey must error")
	}
	if _, err := nilKS.Lookup("k"); err == nil {
		t.Fatal("nil keyset Lookup must error")
	}
	if err := nilKS.SetCurrent(AlgMLDSA65, "k"); err == nil {
		t.Fatal("nil keyset SetCurrent must error")
	}
	if nilKS.CurrentKeyID(AlgMLDSA65) != "" {
		t.Fatal("nil keyset CurrentKeyID must be empty")
	}
	if _, err := nilKS.Marshal(); err == nil {
		t.Fatal("nil keyset Marshal must error")
	}
	if err := nilKS.Retire("k", time.Now()); err == nil {
		t.Fatal("nil keyset Retire must error")
	}
}

func TestKeysetErrorBranches(t *testing.T) {
	ks := NewKeySet()
	// Empty alg and unregistered alg on AddKey.
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: "", Key: []byte{1}}); err == nil ||
		!strings.Contains(err.Error(), "alg is empty") {
		t.Fatalf("want empty-alg error, got %v", err)
	}
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: "Falcon-512", Key: []byte{1}}); err == nil ||
		!strings.Contains(err.Error(), "unknown signature algorithm") {
		t.Fatalf("want unknown-alg error, got %v", err)
	}
	// SetCurrent alg mismatch.
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: AlgMLDSA65, Key: []byte{1}, CreatedAt: now}); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if err := ks.SetCurrent(AlgECDSAP256, "k"); err == nil ||
		!strings.Contains(err.Error(), "not ECDSA-P256") {
		t.Fatalf("want SetCurrent alg-mismatch error, got %v", err)
	}
	// AddSignKey with a broken SignKey (unregistered alg).
	broken := SignKey{KeyID: "b", Alg: "NOPE"}
	if err := ks.AddSignKey(broken); err == nil {
		t.Fatal("want AddSignKey unknown-alg error")
	}
	// AddSignKey with a registered alg but no private key loaded.
	unloaded := SignKey{KeyID: "u", Alg: AlgMLDSA65}
	if err := ks.AddSignKey(unloaded); err == nil {
		t.Fatal("want AddSignKey unloaded-key error")
	}
	// UnmarshalKeySet with an empty keyId in the keys map.
	badID := `{"version":1,"keys":{"":{"keyId":"","alg":"ML-DSA-65","key":"AA==","createdAt":"2026-01-01T00:00:00Z"}}}`
	if _, err := UnmarshalKeySet([]byte(badID)); err == nil ||
		!strings.Contains(err.Error(), "empty keyId") {
		t.Fatalf("want empty-keyId map error, got %v", err)
	}
	// UnmarshalKeySet with a current pointer whose alg doesn't match.
	badAlgPtr := `{"version":1,"current":{"ECDSA-P256":"k1"},"keys":{"k1":{"keyId":"k1","alg":"ML-DSA-65","key":"AA==","createdAt":"2026-01-01T00:00:00Z"}}}`
	if _, err := UnmarshalKeySet([]byte(badAlgPtr)); err == nil ||
		!strings.Contains(err.Error(), "references ML-DSA-65 key") {
		t.Fatalf("want current-pointer alg mismatch error, got %v", err)
	}
}

func TestSignKeyErrorBranches(t *testing.T) {
	// PublicKeyBytes on a key with an unregistered alg.
	broken := SignKey{KeyID: "b", Alg: "NOPE"}
	if _, err := broken.PublicKeyBytes(); err == nil {
		t.Fatal("want unknown-alg error from PublicKeyBytes")
	}
	// NewSignKey with a private key whose type does not match the
	// classical alg's expectations (an ML-DSA key registered as
	// ECDSA hits the PublicKeyFromPrivate mismatch branch).
	seed, err := NewCeremonySeed()
	if err != nil {
		t.Fatal(err)
	}
	mk, err := NewSeededSignKey(AlgMLDSA65, seed, "m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSignKey(AlgECDSAP256, "wrong", mk.priv); err == nil ||
		!strings.Contains(err.Error(), "not an ECDSA private key") {
		t.Fatalf("want key-type mismatch error, got %v", err)
	}
	// Sign with an unregistered alg in the key list.
	if _, err := Sign(payload, now, nil, SignKey{KeyID: "x", Alg: "NOPE"}); err == nil {
		t.Fatal("want sign unknown-alg error")
	}
}

func TestCeremonyErrorBranches(t *testing.T) {
	// RunCeremony with an unregistered alg, both seeded and random.
	if _, err := RunCeremony("Falcon-512", "", true, CeremonySeed{}); err == nil {
		t.Fatal("want seeded ceremony unknown-alg error")
	}
	if _, err := RunCeremony("Falcon-512", "", false, CeremonySeed{}); err == nil {
		t.Fatal("want random ceremony unknown-alg error")
	}
	// Seeded ceremony with a wrong-size supplied seed.
	if _, err := RunCeremony(AlgMLDSA65, "", true, CeremonySeed{Bytes: []byte("short")}); err == nil ||
		!strings.Contains(err.Error(), "seed must be") {
		t.Fatalf("want short-seed error, got %v", err)
	}
	// Seeded ceremony for an alg without seed support (classical).
	if _, err := RunCeremony(AlgECDSAP256, "", true, CeremonySeed{}); err == nil ||
		!strings.Contains(err.Error(), "does not support seed-based") {
		t.Fatalf("want classical-seed rejection, got %v", err)
	}
}

func TestVerifyStructuralBranches(t *testing.T) {
	ks := NewKeySet()
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: AlgMLDSA65, Key: []byte{1}, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Version-mismatched and empty envelopes reach validateStructure
	// through Verify as well.
	env := &Envelope{Version: 99, PayloadHash: PayloadHashOf(payload), IssuedAt: now,
		Signatures: []Signature{{Alg: AlgMLDSA65, KeyID: "k", Value: []byte{1}, Timestamp: now}}}
	if _, err := Verify(env, payload, ks, strict, now); err == nil ||
		!strings.Contains(err.Error(), "unsupported envelope version") {
		t.Fatalf("want version error via Verify, got %v", err)
	}
}
