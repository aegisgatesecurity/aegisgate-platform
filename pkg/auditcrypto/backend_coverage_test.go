// SPDX-License-Identifier: Apache-2.0
// EncryptedFileBackend coverage tests (break-the-toys coverage pass 2026-11-28).

package auditcrypto

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

func mkEntry(id string, ts time.Time, level opsec.AuditLevel, evType, tenant string, tags []string) *opsec.AuditEntry {
	return &opsec.AuditEntry{
		ID:             id,
		Timestamp:      ts,
		Level:          level,
		EventType:      evType,
		Message:        "msg " + id,
		Source:         "test",
		ComplianceTags: tags,
		TenantID:       tenant,
	}
}

func newBackend(t *testing.T, dir, pass string, maxFileSize int64) *EncryptedFileBackend {
	t.Helper()
	b, err := NewEncryptedFileBackend(dir, pass, maxFileSize)
	if err != nil {
		t.Fatalf("NewEncryptedFileBackend: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestBackend_WriteReadQueryDelete(t *testing.T) {
	dir := t.TempDir()
	b := newBackend(t, dir, "pass-123", 0) // default max size branch
	base := time.Now().UTC().Add(-2 * time.Hour)

	entries := []*opsec.AuditEntry{
		mkEntry("e1", base, opsec.AuditLevelInfo, "tool.call", "tA", []string{"SOC2"}),
		mkEntry("e2", base.Add(time.Hour), opsec.AuditLevelWarning, "policy.block", "tB", []string{"HIPAA"}),
		mkEntry("e3", base.Add(2*time.Hour), opsec.AuditLevelError, "tool.call", "tA", nil),
	}
	for _, e := range entries {
		if err := b.Write(context.Background(), e); err != nil {
			t.Fatalf("Write %s: %v", e.ID, err)
		}
	}
	if b.Stats() != 3 {
		t.Fatalf("Stats = %d, want 3", b.Stats())
	}
	if !strings.HasSuffix(b.LogPath(), "audit-encrypted.jsonl") {
		t.Errorf("LogPath = %s", b.LogPath())
	}

	// Read hit + miss.
	got, err := b.Read(context.Background(), "e2")
	if err != nil || got.ID != "e2" {
		t.Errorf("Read e2: %v %v", got, err)
	}
	if _, err := b.Read(context.Background(), "missing"); err == nil {
		t.Error("Read missing: want error")
	}

	// Nil entry.
	if err := b.Write(context.Background(), nil); err == nil {
		t.Error("Write nil: want error")
	}

	// Query: by time window.
	res, err := b.Query(context.Background(), opsec.AuditFilter{
		StartTime: base.Add(30 * time.Minute),
		EndTime:   base.Add(90 * time.Minute),
	})
	if err != nil || len(res) != 1 || res[0].ID != "e2" {
		t.Errorf("time-window query: n=%d err=%v", len(res), err)
	}
	// Query: by levels.
	res, _ = b.Query(context.Background(), opsec.AuditFilter{Levels: []opsec.AuditLevel{opsec.AuditLevelError}})
	if len(res) != 1 || res[0].ID != "e3" {
		t.Errorf("levels query: n=%d", len(res))
	}
	// Query: by event type.
	res, _ = b.Query(context.Background(), opsec.AuditFilter{EventTypes: []string{"tool.call"}})
	if len(res) != 2 {
		t.Errorf("event-type query: n=%d", len(res))
	}
	// Query: by compliance tag (matches entry tags).
	res, _ = b.Query(context.Background(), opsec.AuditFilter{Compliance: []string{"HIPAA"}})
	if len(res) != 1 || res[0].ID != "e2" {
		t.Errorf("compliance query: n=%d", len(res))
	}
	// Query: by tenant.
	res, _ = b.Query(context.Background(), opsec.AuditFilter{TenantID: "tB"})
	if len(res) != 1 || res[0].ID != "e2" {
		t.Errorf("tenant query: n=%d", len(res))
	}
	// Order: newest first.
	res, _ = b.Query(context.Background(), opsec.AuditFilter{})
	if len(res) != 3 || res[0].ID != "e3" || res[2].ID != "e1" {
		t.Errorf("ordering: got %v", ids(res))
	}

	// Delete: miss then hit; remaining entries must be re-persisted encrypted.
	if err := b.Delete(context.Background(), "missing"); err == nil {
		t.Error("Delete missing: want error")
	}
	if err := b.Delete(context.Background(), "e1"); err != nil {
		t.Fatalf("Delete e1: %v", err)
	}
	if b.Stats() != 2 {
		t.Errorf("Stats after delete = %d, want 2", b.Stats())
	}
	// The rewritten active file must decrypt to exactly the remaining entries.
	dec := NewDecryptor("pass-123")
	out := filepath.Join(dir, "reload-check.jsonl")
	if err := dec.DecryptFile(b.LogPath(), out); err != nil {
		t.Fatalf("DecryptFile after delete: %v", err)
	}
	data, _ := os.ReadFile(out)
	for _, want := range []string{"e2", "e3"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("rewritten file missing %s", want)
		}
	}
	if strings.Contains(string(data), "e1") {
		t.Error("rewritten file still contains deleted e1")
	}
}

func ids(es []*opsec.AuditEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

func TestBackend_Rotation(t *testing.T) {
	dir := t.TempDir()
	// Tiny max size forces rotation on the second write.
	b := newBackend(t, dir, "rot-pass", 1)
	for i := 0; i < 3; i++ {
		if err := b.Write(context.Background(), mkEntry("r"+string(rune('a'+i)), time.Now().UTC(), opsec.AuditLevelInfo, "ev", "t", nil)); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	// The active file must exist; a rotated (timestamped) file must too.
	_, err := os.Stat(b.LogPath())
	if err != nil {
		t.Fatalf("active log missing: %v", err)
	}
	m, _ := filepath.Glob(b.LogPath() + ".*")
	if len(m) == 0 {
		t.Error("no rotated file created")
	}
	if b.Stats() != 3 {
		t.Errorf("Stats = %d, want 3", b.Stats())
	}
}

func TestBackend_LoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	b := newBackend(t, dir, "load-pass", 0)
	base := time.Now().UTC()
	for i := 0; i < 4; i++ {
		_ = b.Write(context.Background(), mkEntry("L"+string(rune('0'+i)), base.Add(time.Duration(i)*time.Minute), opsec.AuditLevelInfo, "ev", "t", nil))
	}
	active := b.LogPath()

	// Fresh backend loads the same file with the same passphrase.
	b2 := newBackend(t, dir, "load-pass", 0)
	if err := b2.Load(active, "load-pass"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if b2.Stats() != 4 {
		t.Fatalf("Stats after load = %d, want 4", b2.Stats())
	}
	// Wrong passphrase fails cleanly.
	b3 := newBackend(t, dir, "load-pass", 0)
	if err := b3.Load(active, "WRONG"); err == nil {
		t.Error("Load with wrong passphrase: want error")
	}
	// Missing file errors.
	if err := b3.Load(filepath.Join(dir, "nope.jsonl"), "x"); err == nil {
		t.Error("Load missing file: want error")
	}
	// Garbage line errors.
	garbage := filepath.Join(dir, "garbage.jsonl")
	_ = os.WriteFile(garbage, []byte("not-json\n"), 0600)
	if err := b3.Load(garbage, "load-pass"); err == nil {
		t.Error("Load garbage: want error")
	}
}

func TestBackend_CloseIdempotent(t *testing.T) {
	dir := t.TempDir()
	b := newBackend(t, dir, "p", 0)
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestBackend_BadPassphraseAndPath(t *testing.T) {
	if _, err := NewEncryptedFileBackend(t.TempDir(), "", 0); err == nil {
		t.Error("empty passphrase: want error")
	}
	// basePath is a FILE, not a dir: MkdirAll fails.
	f := filepath.Join(t.TempDir(), "afile")
	_ = os.WriteFile(f, []byte("x"), 0600)
	if _, err := NewEncryptedFileBackend(f, "p", 0); err == nil {
		t.Error("file-as-dir basePath: want error")
	}
}

func TestLoadablePassphrase(t *testing.T) {
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE", "")
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE", "")
	p, err := LoadablePassphrase()
	if err != nil || p != "" {
		t.Errorf("unset: got %q, %v", p, err)
	}

	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE", " direct-secret ")
	p, err = LoadablePassphrase()
	if err != nil || p != "direct-secret" {
		t.Errorf("direct: got %q, %v", p, err)
	}

	// File variant wins; missing file errors; empty file errors.
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE", "ignored")
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE", filepath.Join(t.TempDir(), "nope"))
	if _, err := LoadablePassphrase(); err == nil {
		t.Error("missing passphrase file: want error")
	}
	f := filepath.Join(t.TempDir(), "pass.txt")
	_ = os.WriteFile(f, []byte("   \n"), 0600)
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE", f)
	if _, err := LoadablePassphrase(); err == nil {
		t.Error("empty passphrase file: want error")
	}
	_ = os.WriteFile(f, []byte(" file-secret \n"), 0600)
	p, err = LoadablePassphrase()
	if err != nil || p != "file-secret" {
		t.Errorf("file: got %q, %v", p, err)
	}
}
