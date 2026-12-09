// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Assessment signed-report PQC dual-sign tests
// (Phase 2, surface 2).
//
// Covers the approved Phase 2 test matrix for the assessment
// signed-report envelope: field-compat (legacy Ed25519-only report
// verifies during the window; after the cutoff rejects), dual-signed
// report verifies (Ed25519 + ML-DSA-65), tamper rejection, strict
// keyset negatives (missing leg = rejection), and the key
// load/generate flow.

package assessment

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

func testResult() *AssessmentResult {
	return &AssessmentResult{
		ID:        "pqc-test-assessment",
		Timestamp: time.Now().UTC(),
		Score:     0.95,
	}
}

func testPQCKey(t *testing.T) pqcsign.SignKey {
	t.Helper()
	k, err := pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSignReport_DualSigned_Verifies: a report signed with an
// ML-DSA key carries a PQC envelope with both legs and verifies
// against a keyset anchoring both keyIds (and against its embedded
// keys, the self-contained model).
func TestSignReport_DualSigned_Verifies(t *testing.T) {
	key := testPQCKey(t)
	report := testResult()
	env, err := SignReport(report, []byte(`{"score":0.95}`), ReportFormatJSON, SignReportConfig{PQCSignKey: &key})
	if err != nil {
		t.Fatalf("SignReport: %v", err)
	}
	if env.PQCEnvelope == nil {
		t.Fatal("dual-signed report has no PQC envelope")
	}
	if len(env.PQCEnvelope.Signatures) != 2 {
		t.Fatalf("envelope legs = %d, want 2", len(env.PQCEnvelope.Signatures))
	}
	// Keyset anchoring both keyIds.
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(key); err != nil {
		t.Fatal(err)
	}
	edPub, err := base64.StdEncoding.DecodeString(env.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     env.KeyFingerprint,
		Alg:       pqcsign.AlgEd25519,
		Key:       edPub,
		CreatedAt: env.SignedAt,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := env.VerifyWithPolicy(ks, DefaultSunsetPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatalf("dual-signed report rejected: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Errorf("result = %+v, want both legs verified", res)
	}

	// Self-contained verification (nil keyset anchors from the
	// embedded public keys).
	res, err = env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatalf("self-contained verification rejected: %v", err)
	}
	if !res.PQVerified {
		t.Errorf("result = %+v, want PQVerified", res)
	}

	// Downlevel verifiers keep verifying via the legacy path.
	if err := env.Verify(); err != nil {
		t.Errorf("legacy Verify on dual-signed report: %v", err)
	}

	// JSON roundtrip preserves the envelope.
	js, err := env.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := SignedReportFromJSON(js)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err != nil {
		t.Errorf("roundtripped dual-signed report rejected: %v", err)
	}
}

// TestSignReport_LegacyFieldCompat: a legacy (Ed25519-only, no
// envelope) report issued today — the shape of every signed report
// in the field — keeps verifying during the window, and keeps
// verifying after the window too (issuance-date-keyed sunset).
func TestSignReport_LegacyFieldCompat(t *testing.T) {
	env, err := SignReport(testResult(), []byte(`{}`), ReportFormatJSON, SignReportConfig{})
	if err != nil {
		t.Fatalf("SignReport: %v", err)
	}
	if env.PQCEnvelope != nil {
		t.Fatal("legacy config emitted a PQC envelope")
	}
	now := time.Now().UTC()
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), now); err != nil {
		t.Fatalf("legacy field report rejected during window: %v", err)
	}
	afterWindow := ClassicalIssuanceCutoff().AddDate(1, 0, 0)
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), afterWindow); err != nil {
		t.Errorf("legacy report issued before cutoff must keep verifying after the window: %v", err)
	}

	// A classical-only report issued after the cutoff is rejected.
	afterCutoffEnv, err := SignReport(testResult(), []byte(`{}`), ReportFormatJSON, SignReportConfig{})
	if err != nil {
		t.Fatal(err)
	}
	afterCutoffEnv.SignedAt = ClassicalIssuanceCutoff().Add(time.Hour)
	if _, err := afterCutoffEnv.VerifyWithPolicy(nil, DefaultSunsetPolicy(), now); err == nil {
		t.Fatal("classical-only report issued after cutoff must be rejected")
	}

	// Zero SignedAt is fail-closed.
	afterCutoffEnv.SignedAt = time.Time{}
	if _, err := afterCutoffEnv.VerifyWithPolicy(nil, DefaultSunsetPolicy(), now); err == nil {
		t.Fatal("zero SignedAt must be rejected")
	}

	// Zero policy rejects classical-only reports regardless of date.
	env.SignedAt = ClassicalIssuanceCutoff().Add(-24 * time.Hour)
	if _, err := env.VerifyWithPolicy(nil, &pqcsign.SunsetPolicy{}, now); err == nil {
		t.Fatal("zero policy must reject classical-only reports")
	}
}

// TestSignReport_TamperRejected: mutating the report bytes breaks
// both verification paths.
func TestSignReport_TamperRejected(t *testing.T) {
	key := testPQCKey(t)
	env, err := SignReport(testResult(), []byte(`{"score":0.95}`), ReportFormatJSON, SignReportConfig{PQCSignKey: &key})
	if err != nil {
		t.Fatal(err)
	}
	env.ReportBase64 = base64.StdEncoding.EncodeToString([]byte(`{"score":1.0}`))
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("tampered report must be rejected")
	}
	if err := env.Verify(); err == nil {
		t.Fatal("tampered report must also fail legacy Verify")
	}
}

// TestVerifyWithPolicy_StrictMissingLeg: a verifier keyset missing
// a leg rejects the dual envelope (strict, fail-closed across the
// whole signature list).
func TestVerifyWithPolicy_StrictMissingLeg(t *testing.T) {
	key := testPQCKey(t)
	env, err := SignReport(testResult(), []byte(`{}`), ReportFormatJSON, SignReportConfig{PQCSignKey: &key})
	if err != nil {
		t.Fatal(err)
	}

	// Keyset missing the ML-DSA leg.
	missingPQ := pqcsign.NewKeySet()
	edPub, err := base64.StdEncoding.DecodeString(env.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := missingPQ.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     env.KeyFingerprint,
		Alg:       pqcsign.AlgEd25519,
		Key:       edPub,
		CreatedAt: env.SignedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.VerifyWithPolicy(missingPQ, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("verifier keyset missing the ML-DSA leg must reject the envelope")
	}

	// Keyset missing the Ed25519 leg.
	missingEd := pqcsign.NewKeySet()
	if err := missingEd.AddSignKey(key); err != nil {
		t.Fatal(err)
	}
	if _, err := env.VerifyWithPolicy(missingEd, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("verifier keyset missing the Ed25519 leg must reject the envelope")
	}

	// A dual-signed report whose embedded ML-DSA public key is
	// missing is rejected in the self-contained path.
	s := *env
	s.MLDSAPublicKeyBase64 = ""
	if _, err := s.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("missing embedded ML-DSA public key must be rejected")
	}
	s2 := *env
	s2.MLDSAPublicKeyBase64 = base64.StdEncoding.EncodeToString([]byte("garbage"))
	if _, err := s2.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("malformed embedded ML-DSA public key must be rejected")
	}

	// Nil envelope is fail-closed.
	var nilEnv *SignedAssessmentReport
	if _, err := nilEnv.VerifyWithPolicy(nil, nil, time.Now().UTC()); err == nil {
		t.Fatal("nil report must be rejected")
	}
}

// TestLoadOrGenerateMLDSAKey: first call performs the ceremony and
// persists the seed; the second call reconstructs the SAME key
// (stable keyId — rotation-safe bookkeeping), matching the
// existing LoadOrGenerateKey contract for the Ed25519 key.
func TestLoadOrGenerateMLDSAKey(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "mldsa-seed.hex")

	k1, err := LoadOrGenerateMLDSAKey(seedPath)
	if err != nil {
		t.Fatalf("first LoadOrGenerateMLDSAKey: %v", err)
	}
	if _, err := os.Stat(seedPath); err != nil {
		t.Fatalf("seed not persisted: %v", err)
	}
	info, err := os.Stat(seedPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("seed file perms = %v, want 0600", info.Mode().Perm())
	}
	k2, err := LoadOrGenerateMLDSAKey(seedPath)
	if err != nil {
		t.Fatalf("second LoadOrGenerateMLDSAKey: %v", err)
	}
	if k1.KeyID != k2.KeyID {
		t.Errorf("keyId not stable across load: %q vs %q", k1.KeyID, k2.KeyID)
	}

	// Sign with k1, verify with k2's public key (same key).
	msg := []byte("evidence-key-stability")
	env, err := pqcsign.Sign(msg, time.Now().UTC(), nil, k1)
	if err != nil {
		t.Fatal(err)
	}
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(k2); err != nil {
		t.Fatal(err)
	}
	if _, err := pqcsign.Verify(env, msg, ks, nil, time.Now().UTC()); err != nil {
		t.Errorf("verify with reloaded key: %v", err)
	}

	// Malformed seed file is an error, never silently replaced.
	if err := os.WriteFile(seedPath, []byte("zzzz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateMLDSAKey(seedPath); err == nil {
		t.Fatal("malformed seed file must be an error")
	}

	// Empty path = ephemeral key (mirrors KeyPath == "").
	k3, err := LoadOrGenerateMLDSAKey("")
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	if k3.KeyID == "" {
		t.Error("ephemeral key should derive a keyId from key material")
	}
}

// TestClassicalIssuanceCutoff_Assessment documents the assessment
// cutoff constant.
func TestClassicalIssuanceCutoff_Assessment(t *testing.T) {
	c := ClassicalIssuanceCutoff()
	if c.IsZero() {
		t.Fatal("cutoff must not be zero")
	}
	if c.UTC().Format(time.DateOnly) != "2027-06-30" {
		t.Errorf("cutoff = %s, want 2027-06-30", c.UTC().Format(time.DateOnly))
	}
}

// TestVerifyWithPolicy_EmbeddedFallbackWindowOnly (B4, P7): the
// embedded-keyset fallback (ks == nil) is a WINDOW-ONLY trust model.
// A dual-signed report ISSUED after the classical cutoff must NOT
// verify against its own embedded keys (self-asserted trust, the
// Lens-class hole) — it must be verified with an external keyset.
func TestVerifyWithPolicy_EmbeddedFallbackWindowOnly(t *testing.T) {
	key := testPQCKey(t)
	env, err := SignReport(testResult(), []byte(`{}`), ReportFormatJSON, SignReportConfig{PQCSignKey: &key})
	if err != nil {
		t.Fatalf("SignReport: %v", err)
	}

	// Simulate the migration end state: same envelope, issued past the
	// classical cutoff. SignedAt is envelope metadata (not covered by
	// the pqcsign legs, which carry their own iat), so re-dating it
	// models a post-window artifact without invalidating the legs.
	afterCutoff := ClassicalIssuanceCutoff().Add(24 * time.Hour)
	orig := env.SignedAt
	env.SignedAt = afterCutoff

	// Window-only fallback: embedded keys are now refused, even though
	// they are internally consistent (the signature is valid!).
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("post-cutoff dual-signed report verified against its OWN embedded keys — the fallback must be window-only")
	}

	// An external keyset still verifies the same envelope (both
	// legs anchored: the ML-DSA sign key + the report's own Ed25519
	// classical leg, exactly as the platform's served keyset would).
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(key); err != nil {
		t.Fatal(err)
	}
	edPub, err := base64.StdEncoding.DecodeString(env.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     env.KeyFingerprint,
		Alg:       pqcsign.AlgEd25519,
		Key:       edPub,
		CreatedAt: env.SignedAt,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := env.VerifyWithPolicy(ks, DefaultSunsetPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatalf("post-cutoff report with external keyset must still verify: %v", err)
	}
	if res == nil || !res.PQVerified {
		t.Fatalf("expected PQVerified with external keyset, got %+v", res)
	}

	// Window behavior unchanged: issued inside the window, the
	// embedded fallback still works (back-compat for existing
	// self-contained consumers during the migration).
	env.SignedAt = orig
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err != nil {
		t.Fatalf("in-window embedded fallback must keep working: %v", err)
	}

	// Fail-closed: a dual-signed envelope with no SignedAt and no
	// external keyset is rejected (cannot evaluate the window).
	env.SignedAt = time.Time{}
	if _, err := env.VerifyWithPolicy(nil, DefaultSunsetPolicy(), time.Now().UTC()); err == nil {
		t.Fatal("zero-SignedAt dual-signed report with nil keyset must be rejected")
	}
}
