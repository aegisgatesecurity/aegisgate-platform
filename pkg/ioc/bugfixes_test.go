// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — proving tests for the pinned-bug fixes IOC-005,
// IOC-006 (store + STIX) and IOC-007 in pkg/ioc.
package ioc

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// IOC-005: NewPostgresStore must default HealthCheckInterval like it does
// MaxConns/MinConns. A zero interval assigned to pgxpool's HealthCheckPeriod
// panics in pgxpool's backgroundHealthCheck.
// ---------------------------------------------------------------------------

func TestNormalizeDatabaseConfig_HealthCheckInterval_Defaulted(t *testing.T) {
	// Positive: a hand-built config with only a URL gets all defaults,
	// including the previously-missing HealthCheckInterval.
	got := normalizeDatabaseConfig(DatabaseConfig{URL: "postgres://u:p@localhost/db"})
	if got.HealthCheckInterval != 30*time.Second {
		t.Errorf("HealthCheckInterval not defaulted: got %v, want 30s", got.HealthCheckInterval)
	}
	if got.MaxConns != 25 || got.MinConns != 5 {
		t.Errorf("MaxConns/MinConns defaults broken: got %d/%d, want 25/5", got.MaxConns, got.MinConns)
	}

	// Negative: a zero interval is defaulted too.
	if got := normalizeDatabaseConfig(DatabaseConfig{HealthCheckInterval: 0}); got.HealthCheckInterval != 30*time.Second {
		t.Errorf("zero HealthCheckInterval not defaulted: got %v", got.HealthCheckInterval)
	}

	// Explicit values are preserved (not clobbered by the defaulting).
	want := 5 * time.Second
	if got := normalizeDatabaseConfig(DatabaseConfig{HealthCheckInterval: want}); got.HealthCheckInterval != want {
		t.Errorf("explicit HealthCheckInterval clobbered: got %v, want %v", got.HealthCheckInterval, want)
	}
}

// ---------------------------------------------------------------------------
// IOC-006: the defensive zero-timestamp stamping in Store.Observe was dead
// code (Valid() rejects zero-timestamp IOCs first). The fix removes the dead
// branches; the documented reject-on-zero-timestamp contract is unchanged.
// ---------------------------------------------------------------------------

func validTestIOC(fp string) IOC {
	now := time.Now().UTC()
	return IOC{
		Fingerprint: fp,
		Type:        IOCTypeProxyResponse,
		Severity:    SeverityHigh,
		Count:       1,
		FirstSeen:   now.Add(-time.Hour),
		LastSeen:    now,
		Source:      "bugfix-test",
	}
}

func TestStoreObserve_ZeroTimestampsRejected(t *testing.T) {
	s, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Negative: zero FirstSeen → rejected, not defensively stamped.
	ioc := validTestIOC(strings.Repeat("aa", 32))
	ioc.FirstSeen = time.Time{}
	if _, err := s.Observe(ioc); err == nil {
		t.Error("zero FirstSeen must be rejected (documented contract)")
	}
	// Negative: zero LastSeen → rejected.
	ioc = validTestIOC(strings.Repeat("bb", 32))
	ioc.LastSeen = time.Time{}
	if _, err := s.Observe(ioc); err == nil {
		t.Error("zero LastSeen must be rejected (documented contract)")
	}
	if s.Get(strings.Repeat("aa", 32)) != nil || s.Get(strings.Repeat("bb", 32)) != nil {
		t.Error("rejected IOCs must not be stored")
	}
}

func TestStoreObserve_TimestampsStoredVerbatim(t *testing.T) {
	s, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Positive: caller-supplied timestamps are stored exactly, and a
	// second observation never restamps or rewrites FirstSeen.
	ioc := validTestIOC(strings.Repeat("cc", 32))
	got, err := s.Observe(ioc)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if !got.FirstSeen.Equal(ioc.FirstSeen) || !got.LastSeen.Equal(ioc.LastSeen) {
		t.Errorf("timestamps altered: got FirstSeen=%v LastSeen=%v, want %v/%v",
			got.FirstSeen, got.LastSeen, ioc.FirstSeen, ioc.LastSeen)
	}

	// Re-observe with a newer LastSeen: updates LastSeen, preserves FirstSeen.
	newer := validTestIOC(strings.Repeat("cc", 32))
	newer.LastSeen = ioc.LastSeen.Add(time.Hour)
	got2, err := s.Observe(newer)
	if err != nil {
		t.Fatalf("Observe (update): %v", err)
	}
	if !got2.FirstSeen.Equal(ioc.FirstSeen) {
		t.Errorf("FirstSeen not preserved on update: got %v, want %v", got2.FirstSeen, ioc.FirstSeen)
	}
	if !got2.LastSeen.Equal(newer.LastSeen) {
		t.Errorf("LastSeen not advanced on update: got %v, want %v", got2.LastSeen, newer.LastSeen)
	}
}

// ---------------------------------------------------------------------------
// IOC-007 (positive path): the flush fix must not break the happy path —
// a working writer still receives the full JSONL payload.
// ---------------------------------------------------------------------------

func TestExportToJSONLinesWriter_HappyPathStillWorks(t *testing.T) {
	exp := NewSTIXExporter(STIXExportConfig{})
	b := NewBundle("bugfix-test")
	var buf bytes.Buffer
	if err := exp.ExportToJSONLinesWriter(b, &buf); err != nil {
		t.Fatalf("ExportToJSONLinesWriter: %v", err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, `{"type":"bundle"`) {
		t.Errorf("JSONL header missing: %q", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Error("JSONL output must end with a newline")
	}
}
