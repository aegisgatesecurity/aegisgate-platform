package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// seedKeyring stages the repo's publisher keyring into a temp file
// (LoadKeyRing rejects path traversal).
func seedKeyring(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "pkg", "ioc", "data", "seed-keyring.json"))
	if err != nil {
		t.Fatalf("read seed keyring: %v", err)
	}
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(p, src, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// End-to-end through the REAL run(): the emitted bundle must verify
// through the trust-anchor path and carry exactly the 15 approved
// indicators with values.
func TestARTEXGeneratorEndToEnd(t *testing.T) {
	out := filepath.Join(t.TempDir(), "artex.json")
	if err := run(out, seedKeyring(t)); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var bundle ioc.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Count != 15 || len(bundle.Attestations) != 15 {
		t.Fatalf("want 15 indicators, got %d/%d", bundle.Count, len(bundle.Attestations))
	}
	ips, domains := 0, 0
	for _, a := range bundle.Attestations {
		if a.Value == "" {
			t.Fatal("attestation missing Value")
		}
		if a.Signature.Value == "" {
			t.Fatal("attestation unsigned")
		}
		switch a.IOCType {
		case ioc.IOCTypeInfrastructureIP:
			ips++
		case ioc.IOCTypeInfrastructureDomain:
			domains++
		default:
			t.Fatalf("unexpected IOC type %q", a.IOCType)
		}
	}
	if ips != 14 || domains != 1 {
		t.Fatalf("want 14 IPs + 1 domain, got %d+%d", ips, domains)
	}
	anchor, err := base64.StdEncoding.DecodeString(bundle.PublicKey.Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := ioc.VerifyBundleSignatureWithKey(&bundle, anchor); err != nil {
		t.Fatalf("trust-anchor verify: %v", err)
	}
}

// Unsigned generation must be REFUSED — published bundles are always signed.
func TestARTEXGeneratorRequiresKeyring(t *testing.T) {
	if err := run(filepath.Join(t.TempDir(), "x.json"), ""); err == nil {
		t.Fatal("empty keyring must fail")
	}
}

// Corrupt keyring fails cleanly; no output written.
func TestARTEXGeneratorCorruptKeyring(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "kr.json")
	os.WriteFile(kr, []byte("garbage"), 0o600)
	out := filepath.Join(dir, "out.json")
	if err := run(out, kr); err == nil {
		t.Fatal("corrupt keyring must fail")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("no output on failure")
	}
}

// TestARTEXCLI: full CLI entry — success, missing keyring, bad flag.
func TestARTEXCLI(t *testing.T) {
	dir := t.TempDir()
	if code := artexCLI([]string{"-o", filepath.Join(dir, "a.json"), "-keyring", seedKeyring(t)}, os.Stderr); code != 0 {
		t.Fatalf("success: want 0, got %d", code)
	}
	if code := artexCLI([]string{"-o", filepath.Join(dir, "b.json")}, os.Stderr); code != 1 {
		t.Fatalf("missing keyring: want 1, got %d", code)
	}
	if code := artexCLI([]string{"-nope"}, os.Stderr); code != 1 {
		t.Fatalf("bad flag: want 1, got %d", code)
	}
}

// TestARTEXRunWriteError: unwritable output path must return the error.
func TestARTEXRunWriteError(t *testing.T) {
	if err := run(t.TempDir(), seedKeyring(t)); err == nil {
		t.Fatal("directory output path must fail")
	}
}

// TestARTEXRunSignFailure: a keyring whose current keyID references a
// missing key must fail at signing time (error branch), not silently
// produce an unsigned bundle.
func TestARTEXRunSignFailure(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "ring.json")
	os.WriteFile(kr, []byte(`{"version":2,"current":"k-nonexistent","keys":[]}`), 0o600)
	out := filepath.Join(dir, "out.json")
	err := run(out, kr)
	if err == nil {
		t.Fatal("keyring with missing current key must fail at sign time")
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Fatal("no output on signing failure")
	}
}
