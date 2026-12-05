// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Attestation & Keyring Branch Coverage Tests
//
// Covers the sign/verify error branches of IOC attestations and the
// keyring's lookup, verify, and persist error paths.
package ioc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func covAttestation() *IOCAttestation {
	return &IOCAttestation{
		Fingerprint: strings.Repeat("ab", 32),
		InstanceID:  "covtest-instance",
		IOCType:     IOCTypePromptInjection,
		Severity:    SeverityHigh,
	}
}

func TestAttestation_SignWithKeyRing(t *testing.T) {
	kr, err := LoadKeyRing("data/seed-keyring.json")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}

	// Negative guards.
	if err := SignAttestationWithKeyRing(nil, kr); err == nil {
		t.Error("nil attestation: expected error")
	}
	if err := SignAttestationWithKeyRing(covAttestation(), nil); err == nil {
		t.Error("nil keyring: expected error")
	}

	a := covAttestation()
	if err := SignAttestationWithKeyRing(a, kr); err != nil {
		t.Fatalf("SignAttestationWithKeyRing: %v", err)
	}
	if a.Signature.Algorithm != AlgorithmECDSAP256 || a.Signature.KeyID == "" {
		t.Errorf("signature envelope not populated: %+v", a.Signature)
	}
	if a.PublicKey.Algorithm != AlgorithmECDSAP256 {
		t.Errorf("public key envelope not populated: %+v", a.PublicKey)
	}
	if err := VerifyAttestation(a); err != nil {
		t.Fatalf("VerifyAttestation after sign: %v", err)
	}
}

func TestAttestation_SignWithKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if err := SignAttestation(nil, priv, "k"); err == nil {
		t.Error("nil attestation: expected error")
	}
	if err := SignAttestation(covAttestation(), nil, "k"); err == nil {
		t.Error("nil private key: expected error")
	}

	a := covAttestation()
	if err := SignAttestation(a, priv, "covtest-key"); err != nil {
		t.Fatalf("SignAttestation: %v", err)
	}
	if err := VerifyAttestation(a); err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}

	// Tampering with any signed field must break verification.
	a.Fingerprint = strings.Repeat("cd", 32)
	if err := VerifyAttestation(a); err == nil {
		t.Error("tampered fingerprint: expected verification failure")
	}
}

func TestAttestation_VerifyNegativeBranches(t *testing.T) {
	if err := VerifyAttestation(nil); err == nil {
		t.Error("nil attestation: expected error")
	}

	a := covAttestation()
	if err := VerifyAttestation(a); err == nil {
		t.Error("unsigned attestation: expected error")
	}

	badAlg := covAttestation()
	badAlg.Signature.Algorithm = "rsa-4096"
	if err := VerifyAttestation(badAlg); err == nil ||
		!strings.Contains(err.Error(), "unsupported signature algorithm") {
		t.Errorf("bad algorithm: %v", err)
	}

	badPubAlg := covAttestation()
	badPubAlg.PublicKey.Algorithm = "rsa-4096"
	if err := VerifyAttestation(badPubAlg); err == nil {
		t.Error("bad public key algorithm: expected error")
	}

	keyMismatch := covAttestation()
	keyMismatch.Signature.Algorithm = AlgorithmECDSAP256
	keyMismatch.PublicKey.Algorithm = AlgorithmECDSAP256
	keyMismatch.PublicKey.KeyID = "key-a"
	keyMismatch.Signature.KeyID = "key-b"
	if err := VerifyAttestation(keyMismatch); err == nil ||
		!strings.Contains(err.Error(), "keyId mismatch") {
		t.Errorf("keyId mismatch: %v", err)
	}

	badKey := covAttestation()
	badKey.Signature.Algorithm = AlgorithmECDSAP256
	badKey.PublicKey.Value = "!!!notbase64!!!"
	if err := VerifyAttestation(badKey); err == nil {
		t.Error("corrupt public key: expected error")
	}

	emptySig := covAttestation()
	emptySig.Signature.Algorithm = AlgorithmECDSAP256
	emptySig.Signature.Value = ""
	if err := VerifyAttestation(emptySig); err == nil {
		t.Error("empty signature: expected error")
	}
}

func TestKeyRing_LookupAndVerify(t *testing.T) {
	kr, err := LoadKeyRing("data/seed-keyring.json")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}

	digest := []byte("covtest-digest-32-bytes-aaaaaaaaaa")

	// Lookup of an unknown key returns nil.
	if got := kr.LookupKey("no-such-key"); got != nil {
		t.Error("LookupKey(unknown): expected nil")
	}

	// Verify with an unknown key ID must fail.
	keyID, sig, err := kr.Sign(digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := kr.Verify(keyID, digest, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := kr.Verify("no-such-key", digest, sig); err == nil {
		t.Error("Verify(unknown key): expected error")
	}
	// Wrong signature must fail.
	if err := kr.Verify(keyID, []byte("other digest 32 bytes bbbbbbbbbb"), sig); err == nil {
		t.Error("Verify(wrong digest): expected error")
	}
	// Corrupt signature bytes must fail.
	corrupt := append([]byte(nil), sig...)
	corrupt[0] ^= 0xff
	if err := kr.Verify(keyID, digest, corrupt); err == nil {
		t.Error("Verify(corrupt sig): expected error")
	}
}

func TestKeyRing_PersistErrorBranches(t *testing.T) {
	kr, err := LoadKeyRing("data/seed-keyring.json")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}

	// Persisting to a path whose parent is a file must fail.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("blocker: %v", err)
	}
	kr.persist = filepath.Join(blocker, "nested", "kr.json")
	if _, err := kr.Rotate(); err == nil {
		t.Error("Rotate with unwritable persist path: expected error")
	}
	// Loading a nonexistent path is a supported first run: a fresh
	// keyring is created and persisted.
	fresh, err := LoadKeyRing(filepath.Join(dir, "fresh-keyring.json"))
	if err != nil || fresh == nil {
		t.Errorf("LoadKeyRing(first run): expected fresh keyring, got (%v, %v)", fresh, err)
	}
	if fresh.CurrentKeyID() == "" {
		t.Error("fresh keyring must have a current key")
	}
	if _, err := os.Stat(filepath.Join(dir, "fresh-keyring.json")); err != nil {
		t.Errorf("fresh keyring not persisted: %v", err)
	}
	// A path blocked by a directory must surface the read error.
	if _, err := LoadKeyRing(filepath.Join(dir, "blocker", "nested")); err == nil {
		t.Error("LoadKeyRing(unreadable path): expected error")
	}
}
