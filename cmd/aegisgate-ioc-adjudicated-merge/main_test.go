package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// makeExisting builds a small signed "existing active bundle" the way the
// 2026-12-10 generator did, so merge tests run against realistic input.
func makeExisting(t *testing.T, krFile string) string {
	t.Helper()
	kr, err := ioc.LoadKeyRing(krFile)
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	b := ioc.NewBundle("test-existing-instance")
	b.Context = "existing bundle context"
	for _, v := range []string{"1.2.3.4", "evil.example"} {
		a := ioc.IOCAttestation{
			IOCType:   ioc.IOCTypeInfrastructureIP,
			Severity:  ioc.SeverityHigh,
			FirstSeen: b.IssuedAt,
			LastSeen:  b.IssuedAt,
			Count:     1,
			Value:     v,
			Context:   "existing attestation",
			ExpiresAt: "2027-03-10T00:00:00Z",
		}
		a.Fingerprint = iocFingerprint(string(a.IOCType), v)
		if err := ioc.SignAttestationWithKeyRing(&a, kr); err != nil {
			t.Fatalf("sign att: %v", err)
		}
		b.Attestations = append(b.Attestations, a)
	}
	b.Count = len(b.Attestations)
	if err := b.SignWithKeyRing(kr); err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "existing.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func iocFingerprint(iocType, value string) string {
	sum := sha256.Sum256([]byte(iocType + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

// writeInput writes approved JSONL lines for the merge tests.
func writeInput(t *testing.T, dir string, lines []string) string {
	t.Helper()
	p := filepath.Join(dir, "input.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func approvedLine(iocType, value, severity, expiresAt string) string {
	row := map[string]interface{}{
		"fingerprint": iocFingerprint(iocType, value),
		"iocType":     iocType,
		"value":       value,
		"severity":    severity,
		"sources":     []string{"test feed"},
		"context":     "test candidate",
	}
	if expiresAt != "" {
		row["expiresAt"] = expiresAt
	}
	data, _ := json.Marshal(row)
	return string(data)
}

// End-to-end through the REAL run(): existing attestations carried over
// byte-identical (still verifying), new rows appended and signed, dupes
// (case-insensitive identity) skipped, merged bundle fully verifies.
func TestMergeGeneratorEndToEnd(t *testing.T) {
	dir := t.TempDir()
	krFile := seedKeyring(t)
	existing := makeExisting(t, krFile)
	prevData, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	var prev ioc.Bundle
	if err := json.Unmarshal(prevData, &prev); err != nil {
		t.Fatal(err)
	}

	input := writeInput(t, dir, []string{
		// duplicate of existing (case-insensitive) -> must be skipped
		approvedLine("infrastructure_ip", "1.2.3.4", "high", "2027-03-10T00:00:00Z"),
		// same type, different case value spelling -> still skipped
		approvedLine("infrastructure_ip", "EVIL.Example", "medium", ""),
		// genuinely new rows
		approvedLine("user_agent", "BadAgent/1.0", "high", ""),
		approvedLine("string", "suspicious-fragment", "low", "2027-01-10T00:00:00Z"),
	})
	out := filepath.Join(dir, "merged.json")
	if err := run(existing, input, out, krFile); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var merged ioc.Bundle
	if err := json.Unmarshal(data, &merged); err != nil {
		t.Fatal(err)
	}
	if merged.Count != 4 || len(merged.Attestations) != 4 {
		t.Fatalf("want 4 indicators (2 carried + 2 added), got %d/%d", merged.Count, len(merged.Attestations))
	}
	if merged.InstanceID != instanceID {
		t.Fatalf("want instance %q, got %q", instanceID, merged.InstanceID)
	}
	if err := merged.VerifyAll(); err != nil {
		t.Fatalf("merged bundle does not verify: %v", err)
	}
	// The two carried attestations must be byte-identical to the originals.
	for i := range prev.Attestations {
		got, _ := json.Marshal(merged.Attestations[i])
		want, _ := json.Marshal(prev.Attestations[i])
		if string(got) != string(want) {
			t.Fatalf("carried attestation %d mutated by merge", i)
		}
	}
	// Time-box semantics: new time-boxed row carries the 30-day expiry.
	byValue := map[string]ioc.IOCAttestation{}
	for _, a := range merged.Attestations {
		byValue[strings.ToLower(a.Value)] = a
	}
	if a := byValue["suspicious-fragment"]; a.ExpiresAt != "2027-01-10T00:00:00Z" {
		t.Fatalf("time-boxed row lost expiry: %+v", a)
	}
	if a := byValue["badagent/1.0"]; a.ExpiresAt != "" {
		t.Fatalf("permanent row gained expiry: %+v", a)
	}
}

func TestMergeGeneratorErrors(t *testing.T) {
	dir := t.TempDir()
	krFile := seedKeyring(t)
	existing := makeExisting(t, krFile)
	out := filepath.Join(dir, "merged.json")

	cases := []struct {
		name          string
		existingFile  string
		lines         []string
		wantSubstring string
	}{
		{"bad fingerprint", existing, []string{
			`{"fingerprint":"00","iocType":"user_agent","value":"x","severity":"high","sources":[],"context":""}`,
		}, "fingerprint mismatch"},
		{"invalid severity", existing, []string{
			approvedLine("user_agent", "x", "urgent", ""),
		}, "invalid severity"},
		{"missing value", existing, []string{
			`{"fingerprint":"` + iocFingerprint("user_agent", "") + `","iocType":"user_agent","value":"","severity":"high","sources":[],"context":""}`,
		}, "missing iocType or value"},
		{"bad expiresAt", existing, []string{
			approvedLine("user_agent", "x", "high", "not-a-date"),
		}, "is not RFC3339"},
		{"malformed row", existing, []string{"{not-json"}, "parse approved row"},
		{"all duplicates", existing, []string{
			approvedLine("infrastructure_ip", "1.2.3.4", "high", ""),
		}, "no new approved rows"},
		{"tampered existing bundle", filepath.Join(dir, "tampered.json"), nil, "failed verification"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "tampered existing bundle" {
				// flip the count so the signature no longer matches
				data, _ := os.ReadFile(existing)
				var b ioc.Bundle
				if err := json.Unmarshal(data, &b); err != nil {
					t.Fatal(err)
				}
				b.Count++
				bad, _ := json.Marshal(b)
				if err := os.WriteFile(tc.existingFile, bad, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			input := writeInput(t, t.TempDir(), tc.lines)
			err := run(tc.existingFile, input, out, krFile)
			if err == nil || !strings.Contains(err.Error(), tc.wantSubstring) {
				t.Fatalf("want error containing %q, got %v", tc.wantSubstring, err)
			}
		})
	}

	// Flag validation failures.
	if err := run("", "x", out, krFile); err == nil || !strings.Contains(err.Error(), "-existing") {
		t.Fatalf("want -existing error, got %v", err)
	}
	if err := run(existing, "", out, krFile); err == nil || !strings.Contains(err.Error(), "-input") {
		t.Fatalf("want -input error, got %v", err)
	}
	if err := run(existing, "x", out, ""); err == nil || !strings.Contains(err.Error(), "-keyring") {
		t.Fatalf("want -keyring error, got %v", err)
	}
	badKr := filepath.Join(dir, "bad-keyring.json")
	if err := os.WriteFile(badKr, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(existing, "x", out, badKr); err == nil || !strings.Contains(err.Error(), "keyring") {
		t.Fatalf("want keyring load error, got %v", err)
	}
	if err := run(filepath.Join(dir, "missing.json"), "x", out, krFile); err == nil || !strings.Contains(err.Error(), "existing bundle") {
		t.Fatalf("want existing-read error, got %v", err)
	}
	if err := run(existing, filepath.Join(dir, "missing.jsonl"), out, krFile); err == nil || !strings.Contains(err.Error(), "input") {
		t.Fatalf("want input-read error, got %v", err)
	}
}

// mergeCLI wiring: flag errors, run-failure passthrough, and the happy
// path through the real CLI entry.
func TestMergeCLI(t *testing.T) {
	dir := t.TempDir()
	krFile := seedKeyring(t)
	existing := makeExisting(t, krFile)
	input := writeInput(t, dir, []string{
		approvedLine("user_agent", "CLI-agent/2.0", "medium", "2027-01-10T00:00:00Z"),
	})
	out := filepath.Join(dir, "cli.json")
	var sb strings.Builder
	if code := mergeCLI([]string{"-badflag"}, &sb); code != 1 {
		t.Fatalf("want exit 1 on flag error, got %d", code)
	}
	sb.Reset()
	if code := mergeCLI([]string{"-existing", existing, "-input", input, "-o", out, "-keyring", krFile}, &sb); code != 0 || sb.String() != "" {
		t.Fatalf("want clean exit 0, got %d / %q", code, sb.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("merged bundle not written: %v", err)
	}
	sb.Reset()
	if code := mergeCLI([]string{"-existing", existing, "-input", filepath.Join(dir, "nope.jsonl"), "-o", out, "-keyring", krFile}, &sb); code != 1 || !strings.Contains(sb.String(), "error:") {
		t.Fatalf("want exit 1 with error text, got %d / %q", code, sb.String())
	}
}
