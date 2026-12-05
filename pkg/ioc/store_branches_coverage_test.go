// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — In-Memory Store Branch Coverage Tests
//
// Drives the untested branches of the in-memory Store: eviction at
// capacity, upsert timestamp handling, tenant filtering, query filter
// combinations, disk load/flush error paths, peer merges, and the
// soft-quarantine promotion path.
package ioc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func memIOC(fp string, sev Severity) IOC {
	now := time.Now().UTC()
	// Valid() requires a 64-hex-char fingerprint.
	full := strings.Repeat(fp, 8)[:64]
	return IOC{
		Fingerprint:    full,
		Type:           IOCTypePromptInjection,
		Severity:       sev,
		FirstSeen:      now,
		LastSeen:       now,
		Count:          1,
		Source:         "covtest",
		Category:       "covtest-cat",
		Pattern:        "covtest-pattern",
		SourceProvider: "covtest-provider",
		AffectsLens:    true,
		AffectsGateway: true,
	}
}

func TestMemStore_ObserveUpsertAndEviction(t *testing.T) {
	s, err := NewStore(StoreConfig{Capacity: 2})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	a := memIOC("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SeverityLow)
	a.LastSeen = time.Now().UTC().Add(-time.Hour) // oldest
	b := memIOC("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SeverityLow)
	c := memIOC("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", SeverityLow)

	if _, err := s.Observe(a); err != nil {
		t.Fatalf("Observe a: %v", err)
	}
	if _, err := s.Observe(b); err != nil {
		t.Fatalf("Observe b: %v", err)
	}
	// Invalid IOC must be rejected.
	if _, err := s.Observe(IOC{}); err == nil {
		t.Error("Observe(invalid): expected error")
	}
	// Store is at capacity (2): inserting c must evict a (oldest LastSeen).
	if _, err := s.Observe(c); err != nil {
		t.Fatalf("Observe c: %v", err)
	}
	if s.Size() != 2 {
		t.Fatalf("expected capped size 2, got %d", s.Size())
	}
	if got := s.Get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); got != nil {
		t.Error("oldest IOC was not evicted at capacity")
	}
	if got := s.Get("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"); got == nil {
		t.Error("new IOC missing after eviction")
	}

	// Re-observe the same fingerprint: Count increments, LastSeen is
	// bumped, severity escalates to the worse of the two.
	// NOTE: a zero LastSeen is rejected by IOC.Valid() even though
	// Store.Observe contains defensive zero-stamping code for exactly
	// that case — reported as a real bug (dead defensive branch).
	dup := memIOC("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", SeverityCritical)
	dup.LastSeen = time.Now().UTC().Add(-time.Hour) // older: must NOT move LastSeen back
	before, err := s.Observe(dup)
	if err != nil {
		t.Fatalf("re-Observe: %v", err)
	}
	if before.Count != 2 {
		t.Errorf("expected count 2 after re-observe, got %d", before.Count)
	}
	if before.Severity != SeverityCritical {
		t.Errorf("expected severity escalation to critical, got %s", before.Severity)
	}
	if before.LastSeen.Before(time.Now().UTC().Add(-30 * time.Minute)) {
		t.Error("older LastSeen must not overwrite the stored one")
	}

	// Get of a missing fingerprint returns nil.
	if got := s.Get("nosuchfpnosuchfpnosuchfpnosuchfpnosuchfpnosuchfpnosuchfpnosuchfp"); got != nil {
		t.Errorf("Get(missing): expected nil, got %+v", got)
	}
}

func TestMemStore_SnapshotAndQueryTenantFilters(t *testing.T) {
	s, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	own := memIOC("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", SeverityLow)
	own.TenantID = "covtest-tenant-a"
	foreign := memIOC("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", SeverityLow)
	foreign.TenantID = "covtest-tenant-b"
	global := memIOC("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", SeverityLow) // no tenant
	for _, i := range []IOC{own, foreign, global} {
		if _, err := s.Observe(i); err != nil {
			t.Fatalf("Observe: %v", err)
		}
	}

	// Tenant-scoped snapshot must include own + tenant-less rows only.
	snap := s.Snapshot(TenantContext{TenantID: "covtest-tenant-a"})
	seen := map[string]bool{}
	for _, ioc := range snap {
		seen[ioc.Fingerprint] = true
	}
	if !seen["dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"] || !seen["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"] || seen["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"] {
		t.Errorf("tenant-scoped snapshot wrong: %v", seen)
	}

	// Admin sees everything.
	adminSnap := s.Snapshot(TenantContext{TenantID: "covtest-tenant-a", IsAdmin: true})
	if len(adminSnap) != 3 {
		t.Errorf("admin snapshot: expected 3, got %d", len(adminSnap))
	}

	// Query with tenant filter through both the fast (indexed by
	// SourceProvider) and slow (full-scan) paths.
	fast := s.Query(IOCQuery{SourceProvider: "covtest-provider"}, TenantContext{TenantID: "covtest-tenant-a"})
	if len(fast) != 2 {
		t.Errorf("tenant fast-path query: expected 2, got %d", len(fast))
	}
	slow := s.Query(IOCQuery{Type: IOCTypePromptInjection}, TenantContext{TenantID: "covtest-tenant-a"})
	if len(slow) != 2 {
		t.Errorf("tenant slow-path query: expected 2, got %d", len(slow))
	}

	// matchQuery: severity floor, category, affects flags.
	lens, gateway := true, false
	if got := s.Query(IOCQuery{SeverityMin: "critical"}); len(got) != 0 {
		t.Errorf("severity floor: expected 0, got %d", len(got))
	}
	if got := s.Query(IOCQuery{Category: "covtest-cat", SeverityMin: "low"}); len(got) != 3 {
		t.Errorf("category+severity: expected 3, got %d", len(got))
	}
	if got := s.Query(IOCQuery{AffectsLens: &lens, AffectsGateway: &gateway}); len(got) != 0 {
		t.Errorf("affects filter: expected 0 (gateway mismatch), got %d", len(got))
	}
}

func TestMemStore_PruneAndFlushPaths(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "iocs.json")

	s, err := NewStore(StoreConfig{DiskPath: disk, MaxAge: time.Hour})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := s.Observe(memIOC("1111111111111111111111111111111111111111111111111111111111111111", SeverityLow)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	// Second flush with no changes must short-circuit (not dirty).
	if err := s.Flush(); err != nil {
		t.Fatalf("clean Flush: %v", err)
	}
	// A store without DiskPath flushes as a no-op.
	memOnly, _ := NewStore(StoreConfig{})
	if err := memOnly.Flush(); err != nil {
		t.Errorf("Flush without DiskPath: %v", err)
	}

	// Reload from disk and confirm round-trip.
	s2, err := NewStore(StoreConfig{DiskPath: disk})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if s2.Get("1111111111111111111111111111111111111111111111111111111111111111") == nil {
		t.Error("reloaded store lost the flushed IOC")
	}

	// Corrupt disk file: load must fail.
	if err := os.WriteFile(disk, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("corrupt file: %v", err)
	}
	if _, err := NewStore(StoreConfig{DiskPath: disk}); err == nil {
		t.Error("corrupt disk state: expected load error")
	}

	// Unwritable target: flush must fail and re-mark dirty.
	s3, _ := NewStore(StoreConfig{DiskPath: filepath.Join(dir, "no-such-dir", "x", "iocs.json")})
	if _, err := s3.Observe(memIOC("2222222222222222222222222222222222222222222222222222222222222222", SeverityLow)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	// mkdir of a path whose parent is a FILE must fail.
	if err := os.WriteFile(filepath.Join(dir, "file-blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("blocker: %v", err)
	}
	s3.cfg.DiskPath = filepath.Join(dir, "file-blocker", "iocs.json")
	if err := s3.Flush(); err == nil {
		t.Error("flush into a path blocked by a file: expected error")
	}
	if !s3.dirty {
		t.Error("failed flush must re-mark the store dirty")
	}

	// Prune removes aged-out IOCs and rebuilds the order list.
	s4, _ := NewStore(StoreConfig{})
	old := memIOC("3333333333333333333333333333333333333333333333333333333333333333", SeverityLow)
	old.LastSeen = time.Now().UTC().Add(-48 * time.Hour)
	if _, err := s4.Observe(old); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if _, err := s4.Observe(memIOC("4444444444444444444444444444444444444444444444444444444444444444", SeverityLow)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if n := s4.Prune(24 * time.Hour); n != 1 {
		t.Errorf("Prune: expected 1 removed, got %d", n)
	}
	if s4.Get("3333333333333333333333333333333333333333333333333333333333333333") != nil {
		t.Error("Prune did not remove the aged IOC")
	}
	if s4.Get("4444444444444444444444444444444444444444444444444444444444444444") == nil {
		t.Error("Prune removed a fresh IOC")
	}
}

func TestMemStore_MergeAndQuarantine(t *testing.T) {
	s, _ := NewStore(StoreConfig{})

	// Merge a peer IOC into an existing local one: counts sum,
	// FirstSeen takes the min, LastSeen the max.
	if _, err := s.Observe(memIOC("5555555555555555555555555555555555555555555555555555555555555555", SeverityLow)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	peer := memIOC("5555555555555555555555555555555555555555555555555555555555555555", SeverityHigh)
	peer.Count = 5
	peer.FirstSeen = time.Now().UTC().Add(-time.Hour)
	peer.LastSeen = time.Now().UTC().Add(time.Hour)
	s.mergePeerIOC(peer)
	got := s.Get("5555555555555555555555555555555555555555555555555555555555555555")
	if got == nil || got.Count != 6 {
		t.Fatalf("mergePeerIOC count: %+v", got)
	}
	if got.Severity != SeverityHigh {
		t.Errorf("mergePeerIOC severity: got %s", got.Severity)
	}
	// Merging an invalid IOC is a silent no-op.
	s.mergePeerIOC(IOC{})

	// Quarantine merge: a fresh IOC from a low-rep peer is quarantined.
	q := memIOC("6666666666666666666666666666666666666666666666666666666666666666", SeverityLow)
	q.Source = "peer:bad-peer"
	s.mergeQuarantinedIOC(q)
	quarantined, active := s.QuarantineStats()
	if quarantined != 1 || active != 1 {
		t.Fatalf("QuarantineStats: expected (1,1), got (%d,%d)", quarantined, active)
	}
	// Merging a quarantined IOC into a non-quarantined local IOC must
	// NOT taint the local one.
	local := memIOC("7777777777777777777777777777777777777777777777777777777777777777", SeverityLow)
	if _, err := s.Observe(local); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	taint := memIOC("7777777777777777777777777777777777777777777777777777777777777777", SeverityCritical)
	taint.Count = 3
	s.mergeQuarantinedIOC(taint)
	if g := s.Get("7777777777777777777777777777777777777777777777777777777777777777"); g.Quarantined || g.Count != 1 {
		t.Errorf("quarantine merge tainted a trusted IOC: %+v", g)
	}
	// Merging a second quarantined observation into the quarantined
	// row keeps the flag and sums the count.
	q2 := memIOC("6666666666666666666666666666666666666666666666666666666666666666", SeverityLow)
	q2.Count = 2
	s.mergeQuarantinedIOC(q2)
	if g := s.Get("6666666666666666666666666666666666666666666666666666666666666666"); !g.Quarantined || g.Count != 3 {
		t.Errorf("quarantine re-merge failed: %+v", g)
	}
	// Invalid quarantined merge is a no-op.
	s.mergeQuarantinedIOC(IOC{})

	// Promotion by source prefix.
	if n := s.PromoteQuarantined(""); n != 0 {
		t.Errorf("PromoteQuarantined(\"\"): expected 0, got %d", n)
	}
	if n := s.PromoteQuarantined("peer:bad-peer"); n != 1 {
		t.Errorf("PromoteQuarantined: expected 1, got %d", n)
	}
	if g := s.Get("6666666666666666666666666666666666666666666666666666666666666666"); g.Quarantined {
		t.Error("promotion did not clear the quarantine flag")
	}
	// Promoting an unknown prefix removes nothing.
	if n := s.PromoteQuarantined("peer:never-seen"); n != 0 {
		t.Errorf("PromoteQuarantined(unknown): expected 0, got %d", n)
	}
}

func TestMemStore_LoadFromDiskSkipsInvalidRows(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "iocs.json")

	// A disk file containing an invalid row and a valid row: only the
	// valid one must be loaded.
	now := time.Now().UTC()
	good := memIOC("8888888888888888888888888888888888888888888888888888888888888888", SeverityLow)
	good.FirstSeen, good.LastSeen = now, now
	rows := "[" + `{"fingerprint":"8888888888888888888888888888888888888888888888888888888888888888","type":"prompt_injection","severity":"low","firstSeen":"` +
		now.Format(time.RFC3339Nano) + `","lastSeen":"` + now.Format(time.RFC3339Nano) +
		`","count":1},` + `{"fingerprint":"","type":"","severity":""}` + "]"
	if err := os.WriteFile(disk, []byte(rows), 0o600); err != nil {
		t.Fatalf("write disk: %v", err)
	}
	s, err := NewStore(StoreConfig{DiskPath: disk})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if s.Get("8888888888888888888888888888888888888888888888888888888888888888") == nil {
		t.Error("valid row was not loaded from disk")
	}
	if s.Size() != 1 {
		t.Errorf("invalid row must be skipped: size=%d", s.Size())
	}
}

func TestMemStore_RunFlusherStopsOnCancel(t *testing.T) {
	s, _ := NewStore(StoreConfig{FlushInterval: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.RunFlusher(ctx)
		close(done)
	}()
	time.Sleep(5 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunFlusher did not stop after cancel")
	}
}
