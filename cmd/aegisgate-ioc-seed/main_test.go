// SPDX-License-Identifier: Apache-2.0
// Tests for the IOC Baseline Seeder.
//
// These tests verify:
// 1. Every IOC fingerprint matches what the proxy would produce
//    (Type="proxy_response", no ThreatType in the canonical JSON).
// 2. All fingerprints are unique.
// 3. IOC types are diverse and correctly mapped from scanner categories.
// 4. Severity distribution covers the expected range.
// 5. The generated bundle is importable by the IOC Store.
// 6. The count matches the number of real scanner patterns.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// runSeeder executes the seeder as a subprocess and returns the
// path to the generated bundle file.
func runSeeder(t *testing.T, signed bool) string {
	t.Helper()
	tmpDir := t.TempDir()
	output := filepath.Join(tmpDir, "baseline-iocs.json")

	_ = tmpDir
	// generateBundle executes the real run() path; signing uses the
	// repository's seed keyring (the actual publisher key).
	generateBundle(t, output, signed)
	return output
}

// generateBundle now exercises the REAL seeder path (run()) — the
// previous version duplicated main()'s logic in the test and never
// executed the production code (coverage-theater fix, 2026-11-30).
func generateBundle(t *testing.T, outputPath string, sign bool) {
	t.Helper()
	keyring := ""
	if sign {
		// LoadKeyRing rejects path traversal, so copy the repo's seed
		// keyring into the test temp dir first.
		src, err := os.ReadFile(filepath.Join("..", "..", "pkg", "ioc", "data", "seed-keyring.json"))
		if err != nil {
			t.Fatalf("read seed keyring: %v", err)
		}
		keyring = filepath.Join(t.TempDir(), "keyring.json")
		if err := os.WriteFile(keyring, src, 0o600); err != nil {
			t.Fatalf("stage seed keyring: %v", err)
		}
	}
	if err := run(outputPath, keyring, false); err != nil {
		t.Fatalf("run seeder: %v", err)
	}
}

// loadBundle reads a bundle from a JSON file.
func loadBundle(t *testing.T, path string) *ioc.Bundle {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var b ioc.Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	return &b
}

// TestSeederFingerprintsMatchProxy verifies that every IOC fingerprint
// in the bundle matches what the proxy's iocFingerprintFromFinding()
// would produce. This is the critical test: if fingerprints don't
// match, the IOCs are cryptographically orphaned.
func TestSeederFingerprintsMatchProxy(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	patterns := scanner.DefaultPatterns()
	patternByName := make(map[string]*scanner.Pattern)
	for _, p := range patterns {
		patternByName[p.Name] = p
	}

	// Re-compute all fingerprints from patterns and verify
	// every one appears in the bundle.
	bundleFPs := make(map[string]bool)
	for _, att := range bundle.Attestations {
		bundleFPs[att.Fingerprint] = true
	}

	for _, p := range patterns {
		// Reproduce exactly what the proxy does:
		type proxyDetection struct {
			Pattern  string `json:"pattern,omitempty"`
			Severity string `json:"severity"`
			Type     string `json:"type"`
		}
		d := proxyDetection{
			Pattern:  p.Name,
			Severity: scannerSeverityToIOC(p.Severity),
			Type:     "proxy_response",
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Errorf("marshal proxy detection for %s: %v", p.Name, err)
			continue
		}
		// Canonical JSON with sorted keys (matches ioc.canonicalJSON)
		var generic interface{}
		if err := json.Unmarshal(b, &generic); err != nil {
			t.Errorf("unmarshal for canonical: %v", err)
			continue
		}
		canonical := canonicalJSONForTest(t, generic)
		sum := sha256.Sum256(canonical)
		proxyFP := hex.EncodeToString(sum[:])

		if !bundleFPs[proxyFP] {
			t.Errorf("pattern %q: proxy fingerprint %s not found in bundle", p.Name, proxyFP)
		}
	}
}

// canonicalJSONForTest is a test-only reimplementation of the
// canonical JSON function used by the IOC library.
func canonicalJSONForTest(t *testing.T, v interface{}) []byte {
	t.Helper()
	switch x := v.(type) {
	case map[string]interface{}:
		if len(x) == 0 {
			return []byte("{}")
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var buf strings.Builder
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			buf.Write(canonicalJSONForTest(t, x[k]))
		}
		buf.WriteByte('}')
		return []byte(buf.String())
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal canonical: %v", err)
		}
		return b
	}
}

// TestSeederGeneratesUniqueFingerprints verifies all fingerprints
// in the bundle are unique 64-character hex strings.
func TestSeederGeneratesUniqueFingerprints(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	seen := make(map[string]bool)
	for _, att := range bundle.Attestations {
		if len(att.Fingerprint) != 64 {
			t.Errorf("fingerprint %s: length=%d, want 64", att.Fingerprint, len(att.Fingerprint))
		}
		if seen[att.Fingerprint] {
			t.Errorf("duplicate fingerprint: %s", att.Fingerprint)
		}
		seen[att.Fingerprint] = true
	}
	if len(seen) != len(bundle.Attestations) {
		t.Errorf("unique fingerprints: %d, want %d", len(seen), len(bundle.Attestations))
	}
}

// TestSeederCoversAllScannerPatterns verifies that the bundle
// contains one IOC per unique scanner pattern fingerprint (some
// patterns may produce the same fingerprint if they share the
// same name+severity — but that should be rare).
func TestSeederCoversAllScannerPatterns(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	patterns := scanner.DefaultPatterns()

	// Count expected unique fingerprints
	expectedFPs := make(map[string]bool)
	for _, p := range patterns {
		detection := ioc.Detection{
			Type:     "proxy_response",
			Severity: ioc.Severity(scannerSeverityToIOC(p.Severity)),
			Pattern:  p.Name,
		}
		fp := ioc.Fingerprint(detection)
		expectedFPs[fp] = true
	}

	bundleFPs := make(map[string]bool)
	for _, att := range bundle.Attestations {
		bundleFPs[att.Fingerprint] = true
	}

	if len(bundleFPs) != len(expectedFPs) {
		t.Errorf("bundle IOC count: %d, expected unique fingerprints: %d",
			len(bundleFPs), len(expectedFPs))
	}

	for fp := range expectedFPs {
		if !bundleFPs[fp] {
			t.Errorf("expected fingerprint %s missing from bundle", fp)
		}
	}
}

// TestSeederSeverityDistribution verifies the severity distribution
// is reasonable — we expect a spread across critical/high/medium/low.
func TestSeederSeverityDistribution(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	counts := map[string]int{}
	for _, att := range bundle.Attestations {
		counts[string(att.Severity)]++
	}

	// We should have at least some critical and high severity IOCs
	if counts["critical"] == 0 {
		t.Error("expected at least 1 critical IOC, got 0")
	}
	if counts["high"] == 0 {
		t.Error("expected at least 1 high IOC, got 0")
	}

	total := len(bundle.Attestations)
	t.Logf("Severity distribution: critical=%d, high=%d, medium=%d, low=%d, info=%d (total=%d)",
		counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"], total)
}

// TestSeederBundleImportableByStore verifies that the IOC Store can
// ingest every attestation in the bundle.
func TestSeederBundleImportableByStore(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	store, err := ioc.NewStore(ioc.StoreConfig{Capacity: 10000})
	if err != nil {
		t.Fatalf("create store: %v", err)
	}

	receiver := ioc.NewReceiver(store)
	n, err := receiver.Ingest(bundle)
	if err != nil {
		t.Fatalf("ingest bundle: %v", err)
	}
	if n != len(bundle.Attestations) {
		t.Errorf("ingested %d IOCs, want %d", n, len(bundle.Attestations))
	}
	if store.Size() != len(bundle.Attestations) {
		t.Errorf("store size after ingest: %d, want %d", store.Size(), len(bundle.Attestations))
	}
}

// TestSeederSignedBundle verifies that when a keyring is provided,
// the bundle and all attestations are properly signed.
func TestSeederSignedBundle(t *testing.T) {
	path := runSeeder(t, true)
	bundle := loadBundle(t, path)

	// Check bundle-level signature
	if bundle.Signature.Value == "" {
		t.Error("bundle signature is empty — bundle was not signed")
	}
	if bundle.PublicKey.Value == "" {
		t.Error("bundle public key is empty")
	}
	if bundle.PublicKey.Algorithm == "" {
		t.Error("bundle public key algorithm is empty")
	}

	// Check attestation-level signatures
	unsignedCount := 0
	for _, att := range bundle.Attestations {
		if att.Signature.Value == "" {
			unsignedCount++
		}
		if att.PublicKey.Value == "" {
			t.Error("attestation public key is empty")
		}
	}
	if unsignedCount > 0 {
		t.Errorf("%d attestations have no signature", unsignedCount)
	}

	// Verify the bundle signature cryptographically
	if err := ioc.VerifyBundleSignature(bundle); err != nil {
		t.Errorf("bundle signature verification failed: %v", err)
	}
}

// TestSeederCountMatchesScannerPatterns verifies the total IOC count
// equals the number of unique fingerprints from scanner patterns.
func TestSeederCountMatchesScannerPatterns(t *testing.T) {
	path := runSeeder(t, false)
	bundle := loadBundle(t, path)

	patterns := scanner.DefaultPatterns()
	if len(patterns) == 0 {
		t.Fatal("scanner.DefaultPatterns() returned 0 patterns")
	}

	// Count unique fingerprints
	expectedFPs := make(map[string]bool)
	for _, p := range patterns {
		detection := ioc.Detection{
			Type:     "proxy_response",
			Severity: ioc.Severity(scannerSeverityToIOC(p.Severity)),
			Pattern:  p.Name,
		}
		fp := ioc.Fingerprint(detection)
		expectedFPs[fp] = true
	}

	if bundle.Count != len(expectedFPs) {
		t.Errorf("bundle count: %d, expected unique fingerprints: %d",
			bundle.Count, len(expectedFPs))
	}
	t.Logf("Total patterns: %d, unique fingerprints: %d, bundle count: %d",
		len(patterns), len(expectedFPs), bundle.Count)
}

// TestRunVerbose covers the -v listing block (every pattern row).
func TestRunVerbose(t *testing.T) {
	out := filepath.Join(t.TempDir(), "verbose-bundle.json")
	if err := run(out, "", true); err != nil {
		t.Fatalf("run verbose: %v", err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatalf("verbose run must still write the bundle: %v", err)
	}
}

// TestRunCorruptKeyring: a CORRUPT keyring file must fail cleanly.
// (Note: an ABSENT keyring path is legitimate — LoadKeyRing
// auto-creates an ephemeral keyring on first run; that behavior is
// asserted by TestSeederSignedBundle's predecessors.)
func TestRunCorruptKeyring(t *testing.T) {
	dir := t.TempDir()
	keyring := filepath.Join(dir, "corrupt-keyring.json")
	if err := os.WriteFile(keyring, []byte("not a keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "never-written.json")
	err := run(out, keyring, false)
	if err == nil {
		t.Fatal("corrupt keyring must fail")
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Fatal("no output must be written on keyring failure")
	}
}

// Branch pins for the mapping helpers — every branch must be exact,
// including branches not present in the default pattern set (the
// fingerprint depends on these mappings being correct).
func TestScannerSeverityToIOCBranches(t *testing.T) {
	cases := map[scanner.Severity]string{
		scanner.Critical:             "critical",
		scanner.High:                 "high",
		scanner.Medium:               "medium",
		scanner.Low:                  "low",
		scanner.Info:                 "info",
		scanner.Severity(999):        "medium", // default branch
	}
	for in, want := range cases {
		if got := scannerSeverityToIOC(in); got != want {
			t.Errorf("scannerSeverityToIOC(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestCategoryToIOCTypeBranches(t *testing.T) {
	cases := map[scanner.Category]ioc.IOCType{
		scanner.CategoryPrompt:        ioc.IOCTypePromptInjection,
		scanner.CategoryXSS:           ioc.IOCTypeXSSDetected,
		scanner.CategoryCredential:    ioc.IOCTypeSecretLeak,
		scanner.CategoryPII:           ioc.IOCTypePIIDetected,
		scanner.CategoryFinancial:     ioc.IOCTypePIIDetected,
		scanner.CategoryCryptographic: ioc.IOCTypeSecretLeak,
		scanner.CategoryNetwork:       ioc.IOCTypeProxyResponse,
		scanner.CategoryCompliance:    ioc.IOCTypeComplianceViolation,
		scanner.Category("unmapped"):  ioc.IOCTypeProxyResponse, // default branch
	}
	for in, want := range cases {
		if got := categoryToIOCType(in); got != want {
			t.Errorf("categoryToIOCType(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParseFlags covers the CLI surface: defaults, explicit values,
// and the bad-flag error path.
func TestParseFlags(t *testing.T) {
	o, k, v, err := parseFlags([]string{})
	if err != nil || o != "baseline-iocs.json" || k != "" || v {
		t.Fatalf("defaults wrong: %q %q %v err=%v", o, k, v, err)
	}
	o, k, v, err = parseFlags([]string{"-o", "x.json", "-keyring", "kr.json", "-v"})
	if err != nil || o != "x.json" || k != "kr.json" || !v {
		t.Fatalf("explicit args wrong: %q %q %v err=%v", o, k, v, err)
	}
	if _, _, _, err := parseFlags([]string{"-nope"}); err == nil {
		t.Fatal("unknown flag must error")
	}
}

// TestRunWriteError: an unwritable output path (a directory) must
// return the write error — no panic, no partial output.
func TestRunWriteError(t *testing.T) {
	dir := t.TempDir()
	err := run(dir, "", false) // a directory is not a writable file
	if err == nil {
		t.Fatal("writing to a directory path must fail")
	}
}

// TestSeedCLI: the full CLI entry — success exit 0, bad flag exit 1,
// bad keyring exit 1, all through the REAL path.
func TestSeedCLI(t *testing.T) {
	dir := t.TempDir()
	if code := seedCLI([]string{"-o", filepath.Join(dir, "ok.json")}, os.Stderr); code != 0 {
		t.Fatalf("success path: want 0, got %d", code)
	}
	if code := seedCLI([]string{"-nope"}, os.Stderr); code != 1 {
		t.Fatalf("bad flag: want 1, got %d", code)
	}
	if code := seedCLI([]string{"-o", dir, "-keyring", filepath.Join(dir, "kr.json")}, os.Stderr); code != 1 {
		t.Fatalf("write failure: want 1, got %d", code)
	}
}
