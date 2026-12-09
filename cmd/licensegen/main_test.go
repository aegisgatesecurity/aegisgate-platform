// SPDX-License-Identifier: Apache-2.0
// Phase 3 (PQC surface 1) licensegen tests: ceremony flow, seeded
// dual-sign issuance, v1 compat, and verifier round-trip through
// pkg/license. Also covers the CLI's error branches for package
// coverage.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// resetFlags restores every flag to its default value between tests
// (the CLI uses package-level flag variables).
func resetFlags() {
	*flagCustomer = ""
	*flagTier = "professional"
	*flagDuration = "365d"
	*flagKey = ""
	*flagOutput = ""
	*flagFeatures = ""
	*flagMaxServers = 0
	*flagMaxUsers = 0
	*flagQuiet = false
	*flagDev = false
	*flagPQCSeed = ""
	*flagPQCKeysetOut = ""
	*flagPQCCeremony = false
}

// writeTestKey generates a fresh ECDSA P-256 key, writes it as a PEM
// file, and returns the key plus the PEM of its public half.
func writeTestKey(t *testing.T, dir string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	path := filepath.Join(dir, "private.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

func TestCeremonyWritesSeedAndKeyset(t *testing.T) {
	dir := t.TempDir()
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "license-root-seed.hex")
	*flagPQCKeysetOut = filepath.Join(dir, "license-root-keyset.json")

	if err := run(); err != nil {
		t.Fatalf("ceremony: %v", err)
	}
	seedHex, err := os.ReadFile(*flagPQCSeed)
	if err != nil {
		t.Fatalf("seed file: %v", err)
	}
	seed, err := pqcsign.CeremonySeedFromHex(strings.TrimSpace(string(seedHex)))
	if err != nil {
		t.Fatalf("seed parse: %v", err)
	}
	// Seed reconstruction determinism: same seed => same key => same
	// material-derived keyId as the anchored keyset entry.
	sk, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("rebuild key: %v", err)
	}
	ksData, err := os.ReadFile(*flagPQCKeysetOut)
	if err != nil {
		t.Fatalf("keyset file: %v", err)
	}
	ks, err := pqcsign.UnmarshalKeySet(ksData)
	if err != nil {
		t.Fatalf("keyset parse: %v", err)
	}
	if ks.CurrentKeyID(pqcsign.AlgMLDSA65) != sk.KeyID {
		t.Fatalf("ceremony keyset current %q does not match rebuilt key %q", ks.CurrentKeyID(pqcsign.AlgMLDSA65), sk.KeyID)
	}
	if _, err := ks.Lookup(sk.KeyID); err != nil {
		t.Fatalf("rebuilt key must address the keyset entry: %v", err)
	}

	// Second ceremony on the same seed path must refuse to overwrite
	// (silently orphaning every license signed by the previous root).
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "license-root-seed.hex")
	if err := run(); err == nil {
		t.Fatalf("ceremony must refuse to overwrite an existing seed file")
	}

	// Missing seed path is a usage error.
	resetFlags()
	*flagPQCCeremony = true
	if err := run(); err == nil {
		t.Fatalf("ceremony without --pqc-seed must fail")
	}
}

func TestGenerateDualSignedVerifiesInPackage(t *testing.T) {
	dir := t.TempDir()
	priv, pubPEM := writeTestKey(t, dir)
	seedPath := filepath.Join(dir, "root-seed.hex")
	if err := os.WriteFile(seedPath, []byte(strings.Repeat("9c", pqcsign.CeremonySeedSize)+"\n"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	out := filepath.Join(dir, "license.key")

	resetFlags()
	*flagCustomer = "Acme Corp"
	*flagTier = "enterprise"
	*flagDuration = "365d"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagPQCSeed = seedPath
	*flagOutput = out
	*flagDev = true
	if err := run(); err != nil {
		t.Fatalf("generate: %v", err)
	}

	keyBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read license: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var kf license.LicenseKeyFormat
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if kf.PQCEnvelope == nil {
		t.Fatalf("expected a v2 dual-signed license")
	}
	if len(kf.PQCEnvelope.Signatures) != 2 {
		t.Fatalf("expected 2 envelope legs (ECDSA + ML-DSA), got %d", len(kf.PQCEnvelope.Signatures))
	}
	algs := map[string]bool{}
	for _, s := range kf.PQCEnvelope.Signatures {
		algs[string(s.Alg)] = true
	}
	if !algs["ECDSA-P256"] || !algs["ML-DSA-65"] {
		t.Fatalf("expected ECDSA-P256 + ML-DSA-65 legs, got %v", algs)
	}

	// Full round-trip: verify the generated license with the pkg/license
	// Manager anchored to the same two legs.
	mgr, err := license.NewManagerWithKey(pubPEM)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	// Build the verifier keyset from the test public key + the seeded
	// ML-DSA root leg (mirrors the post-ceremony embedded anchor).
	seed, _ := pqcsign.CeremonySeedFromHex(strings.Repeat("9c", pqcsign.CeremonySeedSize))
	mldsa, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("mldsa: %v", err)
	}
	ks, err := license.PQCKeySetFor(&priv.PublicKey)
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	if err := ks.AddSignKey(mldsa); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	mgr.SetPQCKeySet(ks)
	res := mgr.Validate(strings.TrimSpace(string(keyBytes)))
	if !res.Valid {
		t.Fatalf("generated v2 license must verify: %+v (%v)", res, res.Error)
	}
}

func TestGenerateV1CompatStillWorks(t *testing.T) {
	dir := t.TempDir()
	_, pubPEM := writeTestKey(t, dir)
	out := filepath.Join(dir, "license-v1.key")

	resetFlags()
	*flagCustomer = "Legacy Customer"
	*flagTier = "professional"
	*flagDuration = "never"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagOutput = out
	*flagDev = true
	*flagQuiet = true
	if err := run(); err != nil {
		t.Fatalf("generate v1: %v", err)
	}
	keyBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var kf license.LicenseKeyFormat
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if kf.PQCEnvelope != nil {
		t.Fatalf("no --pqc-seed must produce a v1 license without an envelope")
	}
	// And it must verify as a grandfathered v1 license.
	mgr, err := license.NewManagerWithKey(pubPEM)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if res := mgr.Validate(strings.TrimSpace(string(keyBytes))); !res.Valid {
		t.Fatalf("v1 license must verify: %+v (%v)", res, res.Error)
	}
}

func TestLoadPQCSeedKeyErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadPQCSeedKey(filepath.Join(dir, "missing.hex")); err == nil {
		t.Fatalf("missing seed file must error")
	}
	bad := filepath.Join(dir, "bad.hex")
	if err := os.WriteFile(bad, []byte("not-hex"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadPQCSeedKey(bad); err == nil {
		t.Fatalf("malformed seed must error")
	}
	short := filepath.Join(dir, "short.hex")
	if err := os.WriteFile(short, []byte("abcd\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadPQCSeedKey(short); err == nil {
		t.Fatalf("short seed must error")
	}
	// Valid seed round-trips.
	good := filepath.Join(dir, "good.hex")
	if err := os.WriteFile(good, []byte(strings.Repeat("22", pqcsign.CeremonySeedSize)+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	sk, err := loadPQCSeedKey(good)
	if err != nil {
		t.Fatalf("valid seed: %v", err)
	}
	if sk.Alg != pqcsign.AlgMLDSA65 || sk.KeyID == "" {
		t.Fatalf("unexpected sign key: %+v", sk)
	}
}

func TestRunValidationBranches(t *testing.T) {
	dir := t.TempDir()
	writeTestKey(t, dir)

	// Missing customer.
	resetFlags()
	*flagKey = filepath.Join(dir, "private.pem")
	*flagDev = true
	if err := run(); err == nil || err.Error() != "--customer is required" {
		t.Fatalf("missing customer: got %v", err)
	}
	// Missing key.
	resetFlags()
	*flagCustomer = "acme"
	*flagDev = true
	if err := run(); err == nil || !strings.Contains(err.Error(), "--key is required") {
		t.Fatalf("missing key: got %v", err)
	}
	// Bad tier.
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagTier = "platinum"
	*flagDev = true
	if err := run(); err == nil || !strings.Contains(err.Error(), "invalid tier") {
		t.Fatalf("bad tier: got %v", err)
	}
	// Bad duration.
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagDuration = "12parsecs"
	*flagDev = true
	if err := run(); err == nil || !strings.Contains(err.Error(), "duration") {
		t.Fatalf("bad duration: got %v", err)
	}
	// Bad seed during generate.
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagPQCSeed = filepath.Join(dir, "nope.hex")
	*flagDev = true
	if err := run(); err == nil || !strings.Contains(err.Error(), "ML-DSA root key") {
		t.Fatalf("bad seed: got %v", err)
	}
	// Unwritable output path.
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagOutput = filepath.Join(dir, "missing-dir", "out.key")
	*flagDev = true
	if err := run(); err == nil || !strings.Contains(err.Error(), "write output file") {
		t.Fatalf("bad output: got %v", err)
	}
}

func TestLoadPrivateKeyBranches(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadPrivateKey(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatalf("missing file must error")
	}
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a pem"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadPrivateKey(bad); err == nil {
		t.Fatalf("bad pem must error")
	}
	wrongCurve := filepath.Join(dir, "p384.pem")
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(wrongCurve, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadPrivateKey(wrongCurve); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("wrong curve must error: %v", err)
	}
	// Non-EC PEM.
	other := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("junk")}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadPrivateKey(other); err == nil {
		t.Fatalf("non-EC pem must error")
	}
}

func TestVerifyKeyPairMismatch(t *testing.T) {
	// A fresh test key can never match the embedded production public
	// key: verifyKeyPair must fail closed (this is the guard that
	// prevents licensegen from signing with a non-production key
	// outside --dev mode).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if err := verifyKeyPair(priv); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected key-mismatch error, got %v", err)
	}
}

func TestCeremonyKeysetToStdoutAndMainPath(t *testing.T) {
	dir := t.TempDir()
	// runCeremony with no --pqc-keyset-out emits the keyset JSON on
	// stdout (operator pipes it wherever).
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "stdout-seed.hex")
	if err := run(); err != nil {
		t.Fatalf("ceremony: %v", err)
	}
	if _, err := os.Stat(*flagPQCSeed); err != nil {
		t.Fatalf("seed must be written: %v", err)
	}

	// main() success path: ceremony mode runs end-to-end without
	// touching the error exit. (testing registers the -test.* flags
	// in flag.CommandLine, so flag.Parse inside main is safe here.)
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "main-seed.hex")
	*flagPQCKeysetOut = filepath.Join(dir, "main-keyset.json")
	main()
	if _, err := os.Stat(*flagPQCKeysetOut); err != nil {
		t.Fatalf("keyset must be written: %v", err)
	}
}

func TestGenerateStdoutSummaryBranches(t *testing.T) {
	dir := t.TempDir()
	writeTestKey(t, dir)
	resetFlags()
	*flagCustomer = "Stdout Co"
	*flagTier = "developer"
	*flagDuration = "30d"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagFeatures = "mtls,compliance_hipaa"
	*flagMaxServers = 5
	*flagMaxUsers = 10
	*flagDev = true
	// No --output: the license goes to stdout, full summary to stderr.
	if err := run(); err != nil {
		t.Fatalf("generate: %v", err)
	}
}

func TestRunNonDevKeyChecks(t *testing.T) {
	dir := t.TempDir()
	// P7/B3: non-dev runs require --pqc-seed up-front; give both legs a
	// seed file so these tests still exercise the KEY-loading paths.
	seedPath := writeTestSeed(t, dir)
	// Unreadable/bad key file in non-dev mode.
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "missing.pem")
	*flagPQCSeed = seedPath
	if err := run(); err == nil || !strings.Contains(err.Error(), "failed to load private key") {
		t.Fatalf("expected load failure, got %v", err)
	}
	// Valid P-256 key that does NOT match the embedded production
	// public key: non-dev mode must refuse to sign.
	writeTestKey(t, dir)
	resetFlags()
	*flagCustomer = "acme"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagPQCSeed = seedPath
	if err := run(); err == nil || !strings.Contains(err.Error(), "does not match embedded public key") {
		t.Fatalf("expected key-mismatch refusal, got %v", err)
	}
}

func TestCeremonyWriteFailures(t *testing.T) {
	dir := t.TempDir()
	// Seed path in a nonexistent directory: the ceremony must fail
	// rather than pretend the seed was recorded.
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "no-such-dir", "seed.hex")
	if err := run(); err == nil || !strings.Contains(err.Error(), "write seed file") {
		t.Fatalf("expected seed write failure, got %v", err)
	}
	// Keyset output path in a nonexistent directory.
	resetFlags()
	*flagPQCCeremony = true
	*flagPQCSeed = filepath.Join(dir, "ok-seed.hex")
	*flagPQCKeysetOut = filepath.Join(dir, "no-such-dir", "keyset.json")
	if err := run(); err == nil || !strings.Contains(err.Error(), "write keyset") {
		t.Fatalf("expected keyset write failure, got %v", err)
	}
}

func TestParseDurationAndUUID(t *testing.T) {
	for _, in := range []string{"never", "0", "", "30d", "2y", "48h"} {
		if _, err := parseDuration(in); err != nil {
			t.Fatalf("parseDuration(%q): %v", in, err)
		}
	}
	if _, err := parseDuration("xyz"); err == nil {
		t.Fatalf("garbage must error")
	}
	if _, err := parseDuration("xd"); err == nil {
		t.Fatalf("bad day count must error")
	}
	if _, err := parseDuration("xy"); err == nil {
		t.Fatalf("bad year count must error")
	}
	// 30d == 720h, 2y == 730d.
	d, _ := parseDuration("30d")
	if d != 720*time.Hour {
		t.Fatalf("30d = %v", d)
	}
	y, _ := parseDuration("2y")
	if y != 2*365*24*time.Hour {
		t.Fatalf("2y = %v", y)
	}
	// UUID shape (v4).
	id := generateUUID()
	if len(id) != 36 || id[14] != '4' {
		t.Fatalf("unexpected uuid %q", id)
	}
}

// TestGenerateV1WithoutSeedHardFailsOutsideDev (B3, P7): with no
// --pqc-seed and NOT in --dev mode, licensegen must refuse to mint a
// v1 classical-only license — v1 is the dev/test escape hatch only;
// production licenses must be dual-signed.
func TestGenerateV1WithoutSeedHardFailsOutsideDev(t *testing.T) {
	dir := t.TempDir()
	writeTestKey(t, dir)
	out := filepath.Join(dir, "license-should-not-exist.key")

	resetFlags()
	*flagCustomer = "Prod Customer"
	*flagTier = "professional"
	*flagDuration = "never"
	*flagKey = filepath.Join(dir, "private.pem")
	*flagOutput = out
	*flagDev = false
	*flagQuiet = true
	err := run()
	if err == nil {
		t.Fatal("generate without --pqc-seed outside --dev must hard-fail")
	}
	if !strings.Contains(err.Error(), "--pqc-seed") {
		t.Fatalf("error must point at the ceremony flow, got: %v", err)
	}
	if _, serr := os.Stat(out); serr == nil {
		t.Fatal("hard-fail must not leave a license file behind")
	}
}

// writeTestSeed writes a fresh ML-DSA-65 ceremony seed (hex, 0600)
// and returns its path — the non-dev generate path requires one.
func writeTestSeed(t *testing.T, dir string) string {
	t.Helper()
	seed, err := pqcsign.NewCeremonySeed()
	if err != nil {
		t.Fatalf("ceremony seed: %v", err)
	}
	p := filepath.Join(dir, "test-root-seed.hex")
	if err := os.WriteFile(p, []byte(seed.Hex), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
