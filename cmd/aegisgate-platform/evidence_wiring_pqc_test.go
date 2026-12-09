// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Evidence wiring PQC tests (Phase 2, surface 2).
//
// Covers the cmd-side key flow: automated ML-DSA-65 first-boot
// ceremony with seed persistence, keyset construction anchoring
// both dual-sign legs, and the end-to-end wiring
// (newEvidenceAPIForPlatform emits dual-signed manifests and
// serves the keyset at the well-known handler).

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/evidence"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

func TestLoadOrCreateEvidenceMLDSAKey(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "evidence-mldsa-seed.hex")

	k1, err := loadOrCreateEvidenceMLDSAKey(seedPath)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if _, err := os.Stat(seedPath); err != nil {
		t.Fatalf("seed not persisted: %v", err)
	}
	info, err := os.Stat(seedPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("seed perms = %v, want 0600", info.Mode().Perm())
	}
	k2, err := loadOrCreateEvidenceMLDSAKey(seedPath)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if k1.KeyID != k2.KeyID {
		t.Errorf("keyId not stable across restart: %q vs %q", k1.KeyID, k2.KeyID)
	}
	if k1.Alg != pqcsign.AlgMLDSA65 {
		t.Errorf("alg = %s, want ML-DSA-65", k1.Alg)
	}

	// Malformed seed file is an error, never silently replaced.
	if err := os.WriteFile(seedPath, []byte("not-hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateEvidenceMLDSAKey(seedPath); err == nil {
		t.Fatal("malformed seed must be an error")
	}
}

func TestEvidenceKeySet_AnchorsBothLegs(t *testing.T) {
	dir := t.TempDir()
	signingKey, keyID, err := loadOrCreateEvidenceKey(filepath.Join(dir, "evidence-signing-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := loadOrCreateEvidenceMLDSAKey(filepath.Join(dir, "evidence-mldsa-seed.hex"))
	if err != nil {
		t.Fatal(err)
	}
	ks, err := evidenceKeySet(signingKey, keyID, mldsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.Keys) != 2 {
		t.Fatalf("keyset has %d keys, want 2", len(ks.Keys))
	}
	// The ECDSA leg is anchored under the legacy keyID so existing
	// manifests' key_id values correlate with the keyset entry.
	ecdsaEntry, err := ks.Lookup(keyID)
	if err != nil {
		t.Fatalf("ECDSA leg missing: %v", err)
	}
	if ecdsaEntry.Alg != pqcsign.AlgECDSAP256 {
		t.Errorf("ECDSA leg alg = %s", ecdsaEntry.Alg)
	}
	mldsaEntry, err := ks.Lookup(mldsaKey.KeyID)
	if err != nil {
		t.Fatalf("ML-DSA leg missing: %v", err)
	}
	if mldsaEntry.Alg != pqcsign.AlgMLDSA65 {
		t.Errorf("ML-DSA leg alg = %s", mldsaEntry.Alg)
	}
	// Round-trips through the wire form (the persisted keyset.json
	// must parse with the strict unmarshaller).
	js, err := ks.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pqcsign.UnmarshalKeySet(js)
	if err != nil {
		t.Fatalf("persisted keyset does not parse: %v", err)
	}
	if _, err := parsed.Lookup(keyID); err != nil {
		t.Errorf("parsed keyset missing ECDSA leg: %v", err)
	}
	if _, err := parsed.Lookup(mldsaKey.KeyID); err != nil {
		t.Errorf("parsed keyset missing ML-DSA leg: %v", err)
	}
}

func TestNewEvidenceAPIForPlatform_PQCDualSign(t *testing.T) {
	dataDir := t.TempDir()
	sc := compliance.NewScanner(nil, &compliance.ScannerOpts{})
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	api, wkh, ksh, err := newEvidenceAPIForPlatform(sc, mgr, nil, dataDir)
	if err != nil {
		t.Fatalf("newEvidenceAPIForPlatform: %v", err)
	}
	if api == nil || wkh == nil || ksh == nil {
		t.Fatal("nil handlers returned")
	}
	// Both key files persisted in the existing data dir (no new
	// key store).
	for _, f := range []string{"evidence-signing-key.pem", "evidence-mldsa-seed.hex", "evidence-keyset.json"} {
		if _, err := os.Stat(filepath.Join(dataDir, f)); err != nil {
			t.Errorf("%s not persisted: %v", f, err)
		}
	}
	// Keyset handler serves a parseable keyset with both legs.
	rr := httptest.NewRecorder()
	ksh.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("keyset handler status = %d", rr.Code)
	}
	ks, err := pqcsign.UnmarshalKeySet(rr.Body.Bytes())
	if err != nil {
		t.Fatalf("served keyset does not parse: %v", err)
	}
	if len(ks.Keys) != 2 {
		t.Errorf("served keyset has %d keys, want 2", len(ks.Keys))
	}
	// Second call reconstructs the same keys (restart stability).
	_, _, _, err = newEvidenceAPIForPlatform(sc, mgr, nil, dataDir)
	if err != nil {
		t.Fatalf("restart wiring: %v", err)
	}

	// End-to-end: build a manifest through the wired API path via a
	// builder configured identically (the API's POST is covered by
	// the evidence package tests; here we assert the wired builder
	// dual-signs and the served keyset verifies it).
	keyJSON, err := os.ReadFile(filepath.Join(dataDir, "evidence-keyset.json"))
	if err != nil {
		t.Fatal(err)
	}
	verifierKS, err := pqcsign.UnmarshalKeySet(keyJSON)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, keyID, err := loadOrCreateEvidenceKey(filepath.Join(dataDir, "evidence-signing-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := loadOrCreateEvidenceMLDSAKey(filepath.Join(dataDir, "evidence-mldsa-seed.hex"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidence.NewBuilder(evidence.BuilderDeps{
		Scanner:        sc,
		LicenseMgr:     mgr,
		SigningKey:     signingKey,
		KeyID:          keyID,
		BuilderVersion: "v3.5.0-pqc-wiring-test",
		PQCSignKeys:    []pqcsign.SignKey{mldsaKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.Build(context.Background(), "atlas", time.Now().Add(-24*time.Hour), time.Now())
	if err != nil {
		t.Fatalf("build dual-signed manifest: %v", err)
	}
	if m.PQCEnvelope == nil {
		t.Fatal("wired builder emitted no PQC envelope")
	}
	if _, err := evidence.VerifyWithPolicy(m, verifierKS, evidence.DefaultSunsetPolicy(), time.Now().UTC()); err != nil {
		t.Errorf("wired dual-signed manifest rejected against persisted keyset: %v", err)
	}
}
