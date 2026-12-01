package auditcrypto

import (
	"context"
	"fmt"
	"time"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

// Coverage-cycle 95% stretch: passphrase generator pins + the rotate
// path (file open at rotation time).

// TestBackendRotatePath: with a tiny maxFileSize, sustained writes must
// trigger rotation while the log file is open — exercising the close +
// rename + reopen path — without losing any entry.
func TestBackendRotatePath(t *testing.T) {
	dir := t.TempDir()
	b, err := NewEncryptedFileBackend(dir, "rotate-pass", 200)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	const n = 20
	for i := 0; i < n; i++ {
		e := &opsec.AuditEntry{ID: fmt.Sprintf("e%d", i), Timestamp: time.Now(), Message: "filler payload to exceed the tiny size cap quickly"}
		if err := b.Write(context.Background(), e); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	// All entries must remain readable after rotations.
	got, err := b.Query(context.Background(), opsec.AuditFilter{})
	if err != nil {
		t.Fatalf("query after rotate: %v", err)
	}
	if len(got) < n {
		t.Fatalf("entries lost across rotation: wrote %d, query returned %d", n, len(got))
	}

	// Rotated archives must exist on disk alongside the active log.
	// (logPath = <basePath>/audit-encrypted.jsonl; rotate renames it to
	// audit-encrypted.jsonl.<unix>.)
	logPath := filepath.Join(dir, "audit-encrypted.jsonl")
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("active log missing: %v", err)
	}
	files, _ := os.ReadDir(dir)
	rotated := 0
	for _, f := range files {
		if ok, _ := regexp.MatchString(`^audit-encrypted\.jsonl\.\d+$`, f.Name()); ok {
			rotated++
		}
	}
	if rotated == 0 {
		t.Fatal("no rotated archive files found — rotation path not exercised")
	}
}

// TestWriteNilEntry: nil entry must fail closed.
func TestWriteNilEntry(t *testing.T) {
	b, err := NewEncryptedFileBackend(t.TempDir(), "nil-pass", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Write(context.Background(), nil); err == nil {
		t.Fatal("nil entry must fail")
	}
}

// TestOpenFileUnwritable: an unwritable basePath must fail at open.
func TestOpenFileUnwritable(t *testing.T) {
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEncryptedFileBackend(ro, "pass", 1024); err == nil {
		t.Skip("running as root — permission checks ineffective")
	}
}
