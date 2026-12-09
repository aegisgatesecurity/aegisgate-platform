// SPDX-License-Identifier: Apache-2.0
// P7 switchover tests: the /verify endpoint + `evidence verify` CLI
// path (VerifyDetailedWithPolicy) and the cross-protocol CLI PQ key
// plumbing (BuildCrossProtocolCLI dual-sign).
package evidence

import (
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// TestVerifyDetailedWithPolicy_LegacyCompat: every classical-only
// artifact shape in the field today (issued before the 2027-06-30
// cutoff) still reports verified=true — the switchover breaks no
// existing artifact API response.
func TestVerifyDetailedWithPolicy_LegacyCompat(t *testing.T) {
	_, key, _, _ := newPQCTestBuilder(t)
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	lb, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     mgr,
		SigningKey:     key,
		KeyID:          "legacy-key",
		BuilderVersion: "v3.4.0-legacy",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := buildTestManifest(t, lb)
	now := time.Now().UTC()

	// Identical verdict to the pre-P7 VerifyDetailed on classical-only.
	res := VerifyDetailedWithPolicy(m, nil, DefaultSunsetPolicy(), now)
	if !res.Verified {
		t.Fatalf("legacy artifact failed the switchover verifier: %s", res.Reason)
	}
	if res.PQCVerified != nil {
		t.Errorf("classical-only artifact must not claim pqc_verified, got %v", *res.PQCVerified)
	}
	// The response shape is a superset: Verified/Reason/ManifestID/KeyID/
	// SignedAt keys are unchanged.
	if res.ManifestID != m.ManifestID || res.KeyID != m.Signature.KeyID {
		t.Errorf("response identity fields changed: %+v", res)
	}

	// And an artifact forged with a later issuance date (post-cutoff
	// classical-only) is refused — the point of the switchover.
	m2 := buildTestManifest(t, lb)
	m2.Signature.SignedAt = ClassicalIssuanceCutoff().Add(time.Hour)
	res = VerifyDetailedWithPolicy(m2, nil, DefaultSunsetPolicy(), now)
	if res.Verified {
		t.Fatal("post-cutoff classical-only artifact must be refused")
	}
}

// TestVerifyDetailedWithPolicy_EnvelopePaths: with the keyset wired
// the envelope is authoritative and strict; without a keyset the
// verifier keeps the pre-P7 trust (legacy field + window) for
// back-compat, visibly (pqc_verified absent).
func TestVerifyDetailedWithPolicy_EnvelopePaths(t *testing.T) {
	b, _, _, ks := newPQCTestBuilder(t)
	m := buildTestManifest(t, b)
	now := time.Now().UTC()

	// Keyset wired: strict envelope verification, PQ reported.
	res := VerifyDetailedWithPolicy(m, ks, DefaultSunsetPolicy(), now)
	if !res.Verified {
		t.Fatalf("dual-signed manifest rejected with keyset: %s", res.Reason)
	}
	if res.PQCVerified == nil || !*res.PQCVerified {
		t.Errorf("pqc_verified = %v, want true", res.PQCVerified)
	}
	if len(res.ValidKeyIDs) != 2 {
		t.Errorf("valid_key_ids = %v, want both legs", res.ValidKeyIDs)
	}

	// No keyset (a caller that did not load one): back-compat trust —
	// verified via the legacy field under the window policy, PQ leg
	// visibly not evaluated.
	res = VerifyDetailedWithPolicy(m, nil, DefaultSunsetPolicy(), now)
	if !res.Verified {
		t.Fatalf("dual-signed manifest without keyset must keep legacy compat, got: %s", res.Reason)
	}
	if res.PQCVerified != nil {
		t.Errorf("no-keyset compat path must not claim pqc_verified, got %v", *res.PQCVerified)
	}

	// Tampered content still fails both paths.
	m2 := buildTestManifest(t, b)
	m2.FrameworkEvidence.Score = 100
	if res := VerifyDetailedWithPolicy(m2, ks, DefaultSunsetPolicy(), now); res.Verified {
		t.Fatal("tampered manifest must fail with keyset")
	}
	if res := VerifyDetailedWithPolicy(m2, nil, DefaultSunsetPolicy(), now); res.Verified {
		t.Fatal("tampered manifest must fail the compat path too")
	}
}

// TestBuildCrossProtocolCLI_PQKeyPlumbing: the CLI helper dual-signs
// when PQ keys are supplied (envelope attached BEFORE the legacy
// signature — stripping it breaks the classical signature) and stays
// legacy-only (no envelope) when they are not.
func TestBuildCrossProtocolCLI_PQKeyPlumbing(t *testing.T) {
	b, key, mldsaKey, ks := newPQCTestBuilder(t)
	now := time.Now().UTC()

	// Dual-sign leg.
	cp := &CrossProtocolManifest{ManifestID: "cp-cli-pq"}
	if err := BuildCrossProtocolCLI(cp, key, "test-pqc-key", "v3.6.0-cli", mldsaKey); err != nil {
		t.Fatalf("BuildCrossProtocolCLI dual-sign: %v", err)
	}
	if cp.PQCEnvelope == nil {
		t.Fatal("CLI helper with PQ keys emitted no envelope")
	}
	res, err := VerifyCrossProtocolWithPolicy(cp, ks, DefaultSunsetPolicy(), now)
	if err != nil {
		t.Fatalf("dual-signed CLI manifest rejected: %v", err)
	}
	if !res.PQVerified {
		t.Errorf("result = %+v, want PQVerified", res)
	}
	// Anti-downgrade: stripping the envelope breaks the legacy field.
	cpStripped := *cp
	cpStripped.PQCEnvelope = nil
	if err := VerifyCrossProtocol(&cpStripped); err == nil {
		t.Fatal("envelope stripping must break the classical signature")
	}

	// Legacy leg (no PQ keys): byte-for-byte the old behavior.
	cpLegacy := &CrossProtocolManifest{ManifestID: "cp-cli-legacy"}
	if err := BuildCrossProtocolCLI(cpLegacy, key, "test-pqc-key", "v3.6.0-cli"); err != nil {
		t.Fatalf("BuildCrossProtocolCLI legacy: %v", err)
	}
	if cpLegacy.PQCEnvelope != nil {
		t.Fatal("CLI helper without PQ keys must not emit an envelope")
	}
	if _, err := VerifyCrossProtocolWithPolicy(cpLegacy, nil, DefaultSunsetPolicy(), now); err != nil {
		t.Errorf("legacy CLI manifest rejected during window: %v", err)
	}
	_ = b
}

// TestBuildCrossProtocolCLI_BadPQKey: a PQ key that cannot join the
// envelope fails loudly, never a silent classical-only downgrade.
func TestBuildCrossProtocolCLI_BadPQKey(t *testing.T) {
	_, key, _, _ := newPQCTestBuilder(t)
	cp := &CrossProtocolManifest{ManifestID: "cp-cli-bad"}
	bad := pqcsign.SignKey{Alg: pqcsign.AlgMLDSA65} // no private key material
	if err := BuildCrossProtocolCLI(cp, key, "test-pqc-key", "v3.6.0-cli", bad); err == nil {
		t.Fatal("bad PQ key must fail the build, not silently downgrade")
	}
	if cp.PQCEnvelope != nil {
		t.Fatal("failed build must not attach an envelope")
	}
}
