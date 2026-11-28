// SPDX-License-Identifier: Apache-2.0
// Cache load/save/clear and eviction coverage (scancache).

package scancache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testHeader() CacheHeader {
	return CacheHeader{Version: 1, ScannerVersion: "test-1", PatternSetHash: "abc123", MLEnabled: false}
}

func TestLoad_FreshStartPaths(t *testing.T) {
	dir := t.TempDir()

	// 1. Missing file: fresh cache.
	c, err := Load(filepath.Join(dir, "missing.json"), testHeader())
	if err != nil || c == nil {
		t.Fatalf("missing file: %v %v", c, err)
	}

	// 2. Corrupt file: fresh, no error.
	p := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(p, []byte("{not-json"), 0600)
	c, err = Load(p, testHeader())
	if err != nil || c == nil {
		t.Fatalf("corrupt file: %v %v", c, err)
	}
	if len(c.entries) != 0 {
		t.Error("corrupt file loaded entries")
	}

	// 3. Stale header (pattern-set hash mismatch): fresh.
	stale := CacheFile{Header: testHeader()}
	stale.Header.PatternSetHash = "different"
	data, _ := json.Marshal(stale)
	p2 := filepath.Join(dir, "stale.json")
	_ = os.WriteFile(p2, data, 0600)
	c, err = Load(p2, testHeader())
	if err != nil || c == nil {
		t.Fatalf("stale header: %v %v", c, err)
	}
	if len(c.entries) != 0 {
		t.Error("stale header loaded entries")
	}

	// 4. Unreadable path (directory as file): error.
	if _, err := Load(dir, testHeader()); err == nil {
		t.Error("directory-as-file: want error")
	}
}

func TestLoad_RoundtripWithEviction(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cache.json")

	// Save a cache with entries of varying age.
	c, err := Load(p, testHeader())
	if err != nil {
		t.Fatal(err)
	}
	c.Put("old", nil, 10)
	c.Put("new", []CacheFinding{{Category: "xss"}}, 20)
	// Age the "old" entry beyond MaxAge.
	c.mu.Lock()
	if e, ok := c.entries["old"]; ok {
		e.CachedAt = time.Now().Add(-2 * time.Hour)
		c.entries["old"] = e
	}
	c.mu.Unlock()
	if err := c.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Clean save: second Save is a no-op (dirty=false branch).
	if err := c.Save(); err != nil {
		t.Errorf("second Save: %v", err)
	}

	// Reload with MaxAge = 1h: the old entry must be evicted on load.
	c2, err := Load(p, testHeader())
	if err != nil {
		t.Fatal(err)
	}
	c2.MaxAge = time.Hour
	// Re-load is what applies eviction; emulate by direct call too.
	c2.evictExpired()
	if g := c2.Get("old"); g != nil {
		t.Error("aged entry survived MaxAge eviction")
	}
	if g := c2.Get("new"); g == nil {
		t.Error("fresh entry wrongly evicted")
	}

	// Size-based eviction: cap to 1.
	c3, err := Load(p, testHeader())
	if err != nil {
		t.Fatal(err)
	}
	c3.MaxEntries = 1
	c3.evictOldest(len(c3.entries) - c3.MaxEntries)
	if n := len(c3.entries); n != 1 {
		t.Errorf("size eviction: %d entries, want 1", n)
	}
	if g := c3.Get("new"); g == nil {
		t.Error("size eviction dropped the newest entry")
	}

	// EvictNow applies the configured policies (here: cap 1, no age limit)
	// — it is policy-driven, not a flush-all.
	c3.EvictNow()
	if n := len(c3.entries); n != 1 {
		t.Errorf("EvictNow: %d entries, want 1 (cap)", n)
	}
}

func TestSave_WriteFailure(t *testing.T) {
	// Valid load, then repoint the file path at a directory: WriteFile fails.
	c, err := Load(filepath.Join(t.TempDir(), "cache.json"), testHeader())
	if err != nil {
		t.Fatal(err)
	}
	c.Put("x", nil, 5)
	c.path = t.TempDir()
	if err := c.Save(); err == nil {
		t.Error("Save to directory path: want error")
	}
}

func TestClear(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	_ = os.WriteFile(p, []byte("x"), 0600)
	if err := Clear(p); err != nil {
		t.Errorf("Clear existing: %v", err)
	}
	if err := Clear(p); err != nil {
		t.Errorf("Clear missing: %v (must be nil)", err)
	}
}
