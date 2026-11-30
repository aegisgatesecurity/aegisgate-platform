// SPDX-License-Identifier: Apache-2.0
// In-package error-path coverage for EncryptedFileBackend (injection-based;
// safe because these tests live in the same package).

package auditcrypto

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

// unmarshalable returns an entry JSON cannot serialize (channel value).
func unmarshalable(id string) *opsec.AuditEntry {
	return &opsec.AuditEntry{
		ID:        id,
		Timestamp: time.Now().UTC(),
		Data:      map[string]interface{}{"ch": make(chan int)},
	}
}

func TestBackend_WriteErrorPaths(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "p", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	// Marshal failure: entry with unmarshalable field.
	if err := b.Write(context.Background(), unmarshalable("bad")); err == nil {
		t.Error("Write unmarshalable entry: want error")
	}

	// Write-after-Close resilience: Close, then Write reopens the log.
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	e := mkEntry("after-close", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil)
	if err := b.Write(context.Background(), e); err != nil {
		t.Errorf("Write after Close: %v (reopen branch)", err)
	}
	if got, err := b.Read(context.Background(), "after-close"); err != nil || got == nil {
		t.Errorf("Read after write-after-close: %v", err)
	}

	// Write failure: point b.file at an already-closed handle (Stat fails
	// silently, Write fails, entry not indexed).
	f := b.file
	_ = f.Close()
	stale := b.file
	b.file = mustClosedFile(t)
	_ = stale.Close()
	if err := b.Write(context.Background(), mkEntry("stale", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil)); err == nil {
		t.Error("Write on closed handle: want error")
	}
}

func mustClosedFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Create(t.TempDir() + "/closed.txt")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	return f
}

func TestBackend_RotateOnClosedHandle(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "p", 1) // tiny: forces rotate
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if err := b.Write(context.Background(), mkEntry("r1", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil)); err != nil {
		t.Fatal(err)
	}
	// b.file now > maxFileSize: next write rotates. Give rotate a handle
	// whose Close errors (already closed) to cover the close-error branch.
	f := b.file
	b.file = mustClosedFile(t)
	_ = f.Close()
	err = b.Write(context.Background(), mkEntry("r2", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil))
	// rotate's error is swallowed ("don't block the audit write"): the write
	// proceeds to the reopened file.
	if err != nil {
		t.Logf("write during forced rotate failure: %v", err)
	}
}

func TestBackend_DeleteErrorPaths(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "p", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	_ = b.Write(context.Background(), mkEntry("d1", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil))
	_ = b.Write(context.Background(), mkEntry("d2", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil))

	// Rewrite-marshal failure: an indexed entry that cannot be re-marshaled.
	b.mu.Lock()
	b.entries["poison"] = unmarshalable("poison")
	b.mu.Unlock()
	if err := b.Delete(context.Background(), "d1"); err == nil {
		t.Error("Delete with unmarshalable sibling: want error")
	}
	// Delete is atomic w.r.t. the index only after success: d1 was removed
	// from the index before the rewrite failed — re-add for the next case.
	b.mu.Lock()
	b.entries["d1"] = mkEntry("d1", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil)
	b.mu.Unlock()

	// Close-error branch: file handle already closed.
	f := b.file
	b.file = mustClosedFile(t)
	_ = f.Close()
	if err := b.Delete(context.Background(), "d1"); err == nil {
		t.Error("Delete on closed handle: want error")
	}
}

func TestBackend_LoadDecryptErrors(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "p", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	_ = b.Write(context.Background(), mkEntry("l1", time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil))

	// Line parses as JSON but is not a valid encrypted entry (decrypt fails).
	// P1 fix (audit 2026-11-30): Load QUARANTINES bad lines instead of
	// aborting — success + reported quarantine is the contract.
	// Torn-tail scenario (P1 fix, audit 2026-11-30): one intact entry +
	// one undecryptable line -> Load succeeds, bad line quarantined.
	good, err := b.encryptor.Encrypt(mustEntryJSON(t, "g1"))
	if err != nil {
		t.Fatal(err)
	}
	goodLine, _ := json.Marshal(good)
	p := dir + "/partial.jsonl"
	content := append(goodLine, '\n')
	content = append(content, []byte(`{"v":1,"n":"AAAA"}`)...)
	content = append(content, '\n')
	_ = os.WriteFile(p, content, 0600)
	if err := b.Load(p, "p"); err != nil {
		t.Errorf("Load torn tail: want quarantine-success, got %v", err)
	}
	if q := b.QuarantinedLines(); len(q) != 1 {
		t.Errorf("torn tail should be quarantined, got %v", q)
	}
	// A file with ONLY bad lines still fails hard (wrong passphrase class).
	pOnly := dir + "/onlybad.jsonl"
	_ = os.WriteFile(pOnly, []byte(`{"v":1,"n":"AAAA"}`+"\n"), 0600)
	if err := b.Load(pOnly, "p"); err == nil {
		t.Error("Load all-bad file: want hard error")
	}

	// Decrypted plaintext is not a valid AuditEntry (entry-unmarshal fails):
	// encrypt a non-entry payload with the same passphrase.
	enc, err := b.encryptor.Encrypt([]byte("this is not an audit entry"))
	if err != nil {
		t.Fatal(err)
	}
	line, err2 := json.Marshal(enc)
	if err2 != nil {
		t.Fatal(err2)
	}
	line = append(line, '\n')
	p2 := dir + "/notentry.jsonl"
	_ = os.WriteFile(p2, line, 0600)
	if err := b.Load(p2, "p"); err == nil {
		t.Error("Load non-entry-only file: want hard error (nothing readable)")
	}
}

// mustEntryJSON marshals a minimal AuditEntry for torn-tail fixtures.
func mustEntryJSON(t *testing.T, id string) []byte {
	t.Helper()
	e := opsec.AuditEntry{ID: id, Timestamp: time.Now().UTC(), Level: opsec.AuditLevelInfo, EventType: "test", Message: "m"}
	j, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return j
}
