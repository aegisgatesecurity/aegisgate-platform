package cve

import (
	"os"
	"path/filepath"
	"testing"
)

// Coverage 95% stretch: path-sanitizer pins (traversal rejection is a
// security control — every branch matters), feed file reader.

func TestCleanFilePathTraversal(t *testing.T) {
	// Clean paths pass.
	for _, ok := range []string{"", "feed.json", filepath.Join("data", "f.json")} {
		got, err := cleanFilePath(ok)
		if err != nil {
			t.Errorf("clean path %q rejected: %v", ok, err)
		}
		if ok != "" && got != filepath.Clean(ok) {
			t.Errorf("clean path %q -> %q", ok, got)
		}
	}
	// Traversal is rejected — prefix, mid-path, and suffix variants
	// that RESOLVE OUTSIDE the cleaned root.
	for _, bad := range []string{"../etc/passwd", "data/../../etc/passwd", "../../etc/shadow", ".."} {
		if _, err := cleanFilePath(bad); err == nil {
			t.Errorf("traversal %q must be rejected", bad)
		}
	}
	// "feed/.." cleans to "." — harmless, must be ACCEPTED (the
	// sanitizer rejects only paths that still escape after Clean).
	if got, err := cleanFilePath("feed/.."); err != nil || got != "." {
		t.Errorf("feed/.. must clean to '.', got %q err=%v", got, err)
	}
}

func TestReadJSONFile(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "feed.json")
	if err := os.WriteFile(fp, []byte(`{"cves":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := ReadJSONFile(fp)
	if err != nil {
		t.Fatalf("valid file: %v", err)
	}
	if f == nil {
		t.Fatal("nil feed")
	}
	// Traversal path rejected before any I/O.
	if _, err := ReadJSONFile("../escape.json"); err == nil {
		t.Fatal("traversal must fail")
	}
	// Missing file surfaces the read error.
	if _, err := ReadJSONFile(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatal("missing file must fail")
	}
	// Corrupt JSON fails with the parse error.
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("not json"), 0o600)
	if _, err := ReadJSONFile(bad); err == nil {
		t.Fatal("corrupt JSON must fail")
	}
}
