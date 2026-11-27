// SPDX-License-Identifier: Apache-2.0
// Tests for pkg/auditcrypto (Phase 3 GAP R4). Core tests adapted from
// aegisgate-rampart internal/auditlog/encryption_test.go; backend tests
// verify the opsec.StorageBackend contract and at-rest ciphertext.

package auditcrypto

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

func TestEncryptor_Roundtrip(t *testing.T) {
	enc, err := NewEncryptor("correct horse battery staple")
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	payload := []byte(`{"id":"a1","message":"secret finding: AKIAIOSFODNN7EXAMPLE"}`)

	wire, err := enc.Encrypt(payload)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if wire.Algorithm != "xchacha20-poly1305" || wire.Version != 1 {
		t.Errorf("unexpected metadata: %+v", wire)
	}

	dec := NewDecryptor("correct horse battery staple")
	got, err := dec.DecryptEntry(wire)
	if err != nil {
		t.Fatalf("DecryptEntry: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("roundtrip mismatch: %q != %q", got, payload)
	}
}

func TestEncryptor_WrongPassphraseFails(t *testing.T) {
	enc, _ := NewEncryptor("right passphrase")
	wire, err := enc.Encrypt([]byte(`{"x":1}`))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := NewDecryptor("wrong passphrase").DecryptEntry(wire); err == nil {
		t.Fatal("wrong passphrase must fail authentication")
	}
}

func TestEncryptor_TamperFails(t *testing.T) {
	enc, _ := NewEncryptor("pass")
	wire, _ := enc.Encrypt([]byte(`{"x":1}`))
	// Flip one ciphertext byte.
	b, err := decodeB64(wire.Cipher)
	if err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xFF
	wire.Cipher = encodeB64(b)
	if _, err := NewDecryptor("pass").DecryptEntry(wire); err == nil {
		t.Fatal("tampered ciphertext must fail authentication")
	}
}

func TestEncryptor_MetaDataMismatchFails(t *testing.T) {
	enc, _ := NewEncryptor("pass")
	wire, _ := enc.Encrypt([]byte(`{}`))
	wire.Version = 99 // AAD mismatch
	if _, err := NewDecryptor("pass").DecryptEntry(wire); err == nil {
		t.Fatal("version tamper (AAD mismatch) must fail")
	}
}

func TestEncryptor_EmptyPassphraseRejected(t *testing.T) {
	if _, err := NewEncryptor(""); err == nil {
		t.Fatal("empty passphrase must be rejected")
	}
}

func TestEncryptor_UniqueNonces(t *testing.T) {
	enc, _ := NewEncryptor("pass")
	a, _ := enc.Encrypt([]byte("same"))
	b, _ := enc.Encrypt([]byte("same"))
	if a.Nonce == b.Nonce {
		t.Error("nonce must be unique per entry")
	}
	if a.Cipher == b.Cipher {
		t.Error("ciphertext must differ (random nonce)")
	}
}

func TestDecryptFile_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "audit-encrypted.jsonl")
	outPath := filepath.Join(dir, "plain.jsonl")

	// Write two entries through the backend.
	backend, err := NewEncryptedFileBackend(dir, "file passphrase", 1024*1024)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	for _, id := range []string{"e1", "e2"} {
		if err := backend.Write(context.Background(), &opsec.AuditEntry{
			ID:        id,
			Timestamp: time.Now(),
			Level:     opsec.AuditLevel(2),
			EventType: "security",
			Message:   "message " + id,
		}); err != nil {
			t.Fatalf("write %s: %v", id, err)
		}
	}
	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// At-rest file must NOT contain plaintext.
	raw, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "message e1") {
		t.Fatal("PLAINTEXT FOUND IN ENCRYPTED AUDIT FILE")
	}
	if strings.Count(string(raw), "\n") != 2 {
		t.Errorf("expected 2 encrypted lines, got %d", strings.Count(string(raw), "\n"))
	}

	// DecryptFile must reproduce the plaintext entries.
	if err := NewDecryptor("file passphrase").DecryptFile(encPath, outPath); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	plain, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), "message e1") || !strings.Contains(string(plain), "message e2") {
		t.Errorf("decrypted output missing entries: %s", plain)
	}
	if strings.Contains(string(plain), `"c":"`) {
		t.Error("decrypted output still contains ciphertext fields")
	}
}

func TestBackend_StorageContract(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "contract pass", 1024*1024)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	defer b.Close()
	ctx := context.Background()

	ts := time.Now()
	entries := []*opsec.AuditEntry{
		{ID: "1", Timestamp: ts, EventType: "auth", Message: "one", TenantID: "t1"},
		{ID: "2", Timestamp: ts, EventType: "secrets", Message: "two", TenantID: "t1"},
		{ID: "3", Timestamp: ts, EventType: "auth", Message: "three", TenantID: "t2"},
	}
	for _, e := range entries {
		if err := b.Write(ctx, e); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	// Read
	got, err := b.Read(ctx, "2")
	if err != nil || got.Message != "two" {
		t.Errorf("Read: %v %+v", err, got)
	}
	if _, err := b.Read(ctx, "missing"); err == nil {
		t.Error("Read of missing id must fail")
	}

	// Query by event type
	q, err := b.Query(ctx, opsec.AuditFilter{EventTypes: []string{"auth"}})
	if err != nil || len(q) != 2 {
		t.Errorf("Query(auth): %v len=%d", err, len(q))
	}

	// Query by tenant
	q, err = b.Query(ctx, opsec.AuditFilter{TenantID: "t2"})
	if err != nil || len(q) != 1 || q[0].ID != "3" {
		t.Errorf("Query(t2): %v %+v", err, q)
	}

	// Delete
	if err := b.Delete(ctx, "2"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := b.Read(ctx, "2"); err == nil {
		t.Error("deleted entry must not be readable")
	}
	if got := b.Stats(); got != 2 {
		t.Errorf("Stats after delete = %d, want 2", got)
	}
}

func TestBackend_LoadAfterRestart(t *testing.T) {
	dir := t.TempDir()
	pass := "restart pass"

	b1, err := NewEncryptedFileBackend(dir, pass, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	if err := b1.Write(context.Background(), &opsec.AuditEntry{ID: "persist", Timestamp: time.Now(), Message: "survives restart"}); err != nil {
		t.Fatal(err)
	}
	if err := b1.Close(); err != nil {
		t.Fatal(err)
	}

	b2, err := NewEncryptedFileBackend(dir, pass, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if err := b2.Load(b2.logPath(), pass); err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := b2.Read(context.Background(), "persist")
	if err != nil || got.Message != "survives restart" {
		t.Errorf("entry did not survive restart: %v %+v", err, got)
	}
}

func TestGenerateRandomPassphrase(t *testing.T) {
	p1, err := GenerateRandomPassphrase()
	if err != nil || len(p1) != 64 {
		t.Fatalf("passphrase: %v len=%d", err, len(p1))
	}
	p2, _ := GenerateRandomPassphrase()
	if p1 == p2 {
		t.Error("passphrases must be unique")
	}
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
