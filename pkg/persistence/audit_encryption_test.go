// SPDX-License-Identifier: Apache-2.0
// Integration test: persistence.New with the audit-encryption env opts in
// (Phase 3 GAP R4).

package persistence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

func TestNew_AuditEncryptionOptIn(t *testing.T) {
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE", "integration-pass")
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE", "")

	cfg := Config{
		Enabled:     true,
		DataDir:     t.TempDir(),
		AuditDir:    filepath.Join(t.TempDir(), "audit"),
		MaxFileSize: 1024 * 1024,
	}

	m, err := New(tier.TierCommunity, cfg)
	if err != nil {
		t.Fatalf("New with encryption: %v", err)
	}
	defer m.Close()

	if m.encryptedStorage == nil {
		t.Fatal("encrypted backend must be selected when passphrase env is set")
	}

	al := m.AuditLog()
	if al == nil {
		t.Fatal("audit log must be wired")
	}
	// Write through the full ComplianceAuditLog stack.
	if err := al.LogComplianceEvent(context.Background(), 2, "security", "encrypted persistence smoke",
		[]string{"SOC2"}, map[string]interface{}{
			"marker": "R4-SMOKE",
		}); err != nil {
		t.Fatalf("LogComplianceEvent: %v", err)
	}

	if err := m.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// The on-disk file must contain no plaintext marker.
	raw, err := os.ReadFile(filepath.Join(cfg.AuditDir, "audit-encrypted.jsonl"))
	if err != nil {
		t.Fatalf("read encrypted log: %v", err)
	}
	if strings.Contains(string(raw), "R4-SMOKE") {
		t.Fatal("PLAINTEXT MARKER FOUND — audit entries are NOT encrypted at rest")
	}
	if len(raw) == 0 {
		t.Fatal("encrypted log is empty — entry was not persisted")
	}
}

func TestNew_AuditEncryptionDisabledByDefault(t *testing.T) {
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE", "")
	t.Setenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE", "")

	cfg := Config{
		Enabled:     true,
		DataDir:     t.TempDir(),
		AuditDir:    filepath.Join(t.TempDir(), "audit"),
		MaxFileSize: 1024 * 1024,
	}
	m, err := New(tier.TierCommunity, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer m.Close()
	if m.encryptedStorage != nil {
		t.Fatal("encryption must be OFF when no passphrase is configured")
	}
	if m.fileStorage == nil {
		t.Fatal("plaintext file backend expected by default")
	}
	_ = context.Background()
	_ = time.Now()
}
