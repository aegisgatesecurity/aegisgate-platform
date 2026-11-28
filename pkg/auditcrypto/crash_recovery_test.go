package auditcrypto

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

// Break-the-toys item 5: crash-recovery simulation for the encrypted
// audit backend. Kill -9 mid-write leaves a torn tail; bit rot leaves
// corrupt lines; the wrong passphrase must fail clean. Recovery must
// quarantine damage, never abort the file, and never lie about it.

func writeEntries(t *testing.T, dir, passphrase string, n int) string {
	t.Helper()
	b, err := NewEncryptedFileBackend(dir, passphrase, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := b.Write(context.Background(), &opsec.AuditEntry{
			ID:        fmt.Sprintf("entry-%d", i),
			Level:     opsec.AuditLevelInfo,
			EventType: "test",
			Message:   fmt.Sprintf("crash-recovery test entry %d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "audit-encrypted.jsonl")
}

func TestCrashRecovery_TornTailAfterKill9(t *testing.T) {
	dir := t.TempDir()
	encPath := writeEntries(t, dir, "correct-horse-battery", 20)

	// Simulate kill -9 mid-write: truncate the file mid-line.
	data, rerr := os.ReadFile(encPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(data) < 30 {
		t.Fatalf("backend wrote too little to simulate a torn tail (%d bytes)", len(data))
	}
	torn := data[:len(data)-25] // cut inside the last line
	if err := os.WriteFile(encPath, torn, 0600); err != nil {
		t.Fatal(err)
	}

	dec := NewDecryptor("correct-horse-battery")
	out := filepath.Join(dir, "recovered.jsonl")
	err := dec.DecryptFile(encPath, out)
	if err == nil {
		t.Fatal("torn tail must be REPORTED (non-nil error carrying the skip count)")
	}
	if !strings.Contains(err.Error(), "skipped 1") {
		t.Fatalf("error must report 1 skipped line: %v", err)
	}
	rec, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rec)), "\n")
	if len(lines) != 19 {
		t.Fatalf("torn tail: recovered %d of 19 intact entries", len(lines))
	}
}

func TestCrashRecovery_CorruptMiddleLine(t *testing.T) {
	dir := t.TempDir()
	encPath := writeEntries(t, dir, "correct-horse-battery", 20)

	// Bit-flip the middle of line 10 (inside ciphertext → AEAD failure).
	data, _ := os.ReadFile(encPath)
	lines := strings.SplitN(string(data), "\n", -1)
	b := []byte(lines[9])
	b[len(b)/2] ^= 0xFF
	lines[9] = string(b)
	if err := os.WriteFile(encPath, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}

	dec := NewDecryptor("correct-horse-battery")
	out := filepath.Join(dir, "recovered.jsonl")
	err := dec.DecryptFile(encPath, out)
	if err == nil || !strings.Contains(err.Error(), "skipped 1") {
		t.Fatalf("corrupt middle line must be skipped and reported: %v", err)
	}
	rec, _ := os.ReadFile(out)
	got := len(strings.Split(strings.TrimSpace(string(rec)), "\n"))
	if got != 19 {
		t.Fatalf("corrupt middle: recovered %d of 19 intact entries", got)
	}
}

func TestCrashRecovery_WrongPassphraseFailsClean(t *testing.T) {
	dir := t.TempDir()
	encPath := writeEntries(t, dir, "correct-horse-battery", 5)
	dec := NewDecryptor("WRONG-passphrase")
	out := filepath.Join(dir, "recovered.jsonl")
	err := dec.DecryptFile(encPath, out)
	if err == nil {
		t.Fatal("wrong passphrase must fail")
	}
	if strings.Contains(err.Error(), "recovered 5") {
		t.Fatal("wrong passphrase must recover NOTHING (not silently succeed)")
	}
	// output must be empty — no partial plaintext from wrong keys
	if fi, err := os.Stat(out); err == nil && fi.Size() > 0 {
		t.Fatal("wrong passphrase wrote plaintext output")
	}
}

func TestCrashRecovery_ParallelOrderPreserved(t *testing.T) {
	dir := t.TempDir()
	encPath := writeEntries(t, dir, "correct-horse-battery", 30)

	dec := NewDecryptor("correct-horse-battery")
	out := filepath.Join(dir, "recovered.jsonl")
	if err := dec.DecryptFile(encPath, out); err != nil {
		t.Fatalf("clean file recovery failed: %v", err)
	}
	rec, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rec)), "\n")
	if len(lines) != 30 {
		t.Fatalf("recovered %d of 30", len(lines))
	}
	// IDs must be in strict file order despite parallel decryption.
	for i, l := range lines {
		var e struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if e.ID != fmt.Sprintf("entry-%d", i) {
			t.Fatalf("ORDER VIOLATION: line %d has ID %s (want entry-%d)", i, e.ID, i)
		}
	}
}
