package scancache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Coverage 95% stretch: Clear (remove, missing, error paths) and
// EvictNow (expiry + MaxEntries pressure).
func TestClearPaths(t *testing.T) {
	dir := t.TempDir()
	// Missing file: no-op nil.
	if err := Clear(filepath.Join(dir, "nope.json")); err != nil {
		t.Fatalf("missing file must be nil: %v", err)
	}
	// Existing file: removed. (Build via Load + Put + Save pattern.)
	p := filepath.Join(dir, "c.json")
	c, err := Load(p, testHeader())
	if err != nil {
		t.Fatal(err)
	}
	c.Put("hash-x", []CacheFinding{}, 5)
	if err := c.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := Clear(p); err != nil {
		t.Fatalf("existing file: %v", err)
	}
	// A non-empty directory: Remove fails -> error surfaces. (An EMPTY
	// directory removes fine on POSIX — behavior noted.)
	if err := os.WriteFile(filepath.Join(dir, "filler"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Clear(dir); err == nil {
		t.Fatal("non-empty directory removal must fail with error")
	}
}

func TestEvictNowPressure(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(filepath.Join(dir, "cache.json"), testHeader())
	if err != nil {
		t.Fatal(err)
	}
	// Fill beyond MaxEntries.
	for i := 0; i < 25; i++ {
		c.Put(string(rune('a'+i%26))+string(rune('0'+i)), []CacheFinding{}, 10)
	}
	if c.MaxEntries <= 0 {
		c.MaxEntries = 10
	}
	c.EvictNow()
	if n := len(c.entries); n > c.MaxEntries {
		t.Fatalf("eviction failed: %d > %d", n, c.MaxEntries)
	}
	_ = time.Now
}
