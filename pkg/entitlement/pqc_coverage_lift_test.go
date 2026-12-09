// SPDX-License-Identifier: Apache-2.0
// Phase 6 (surface 6) coverage lift: error branches of the
// entitlement PQC dual-sign paths (fail-closed decoding, malformed
// key material, missing private keys, malformed envelope legs).

package entitlement

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

func TestSignDualWithKeyRing_FailClosedInputs(t *testing.T) {
	kr, mldsa, _ := pqcTestKeys(t)
	now := time.Now().UTC()

	// nil keyring
	if err := pqcTestAttestation().SignDualWithKeyRing(nil, nil); err == nil {
		t.Fatal("nil keyring must error")
	}
	// empty ring (no current key) — build one with no keys.
	empty, err := ioc.LoadKeyRing(t.TempDir() + "/empty-keyring.json")
	if err != nil {
		t.Fatal(err)
	}
	// Drain the ring by pointing CurrentKey at a nonexistent keyId is
	// impossible via the public API; instead exercise the private-key
	// missing path: a SignKey with no private key fails the envelope
	// sign (fail-closed).
	att := pqcTestAttestation()
	att.IssuedAt = now
	att.ExpiresAt = now.Add(time.Hour)
	ghost := pqcsign.SignKey{KeyID: "k-ghost", Alg: pqcsign.AlgMLDSA65}
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{ghost}); err == nil {
		t.Fatal("SignKey without a private key must fail envelope signing")
	}
	// A key with an unregistered algorithm fails NewSignKey.
	_ = empty
	badAlg := pqcsign.SignKey{KeyID: "k-bad", Alg: pqcsign.Algorithm("SLH-DSA-128s")}
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{badAlg}); err == nil {
		t.Fatal("unregistered algorithm must fail envelope signing")
	}
	// Valid dual sign still works after the failures above (no
	// partial state: envelope stays nil on failure).
	if att.PQCEnvelope != nil {
		t.Fatal("failed dual-sign must not leave a partial envelope")
	}
	if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
		t.Fatalf("dual sign after failures: %v", err)
	}
}

func TestVerifyPQC_MalformedKeyMaterial(t *testing.T) {
	kr, mldsa, ks := pqcTestKeys(t)
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)

	newSigned := func() *EntitlementAttestation {
		att := pqcTestAttestation()
		if err := att.SignDualWithKeyRing(kr, []pqcsign.SignKey{mldsa}); err != nil {
			t.Fatal(err)
		}
		return att
	}

	// Bad base64 in the attestation public key.
	att := newSigned()
	att.PublicKey.Value = "!!!not base64!!!"
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("bad base64 public key must fail")
	}
	// Valid base64 but not a SEC1 P-256 point.
	att = newSigned()
	att.PublicKey.Value = base64.StdEncoding.EncodeToString([]byte{0x01, 0x02})
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("malformed SEC1 public key must fail")
	}
	// Bad base64 in the attestation signature.
	att = newSigned()
	att.Signature.Value = "%%%not base64%%%"
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("bad base64 signature must fail")
	}
	// Empty signature bytes.
	att = newSigned()
	att.Signature.Value = base64.StdEncoding.EncodeToString(nil)
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("empty signature must fail")
	}
	// Valid base64, well-formed point, but WRONG signature (the
	// envelope verifies while the anti-stripping attestation bind
	// catches a swapped signature).
	att = newSigned()
	other := newSigned()
	att.Signature = other.Signature // signed over a different envelope
	if _, err := att.VerifyPQC(ks, nil, now); err == nil {
		t.Fatal("attestation signature not covering THIS envelope must fail")
	}
}
