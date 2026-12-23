package toolexecutor

// Regression tests for GHSA-4cxw-q46q-c9xh (2026-12-23):
// file tools must FAIL CLOSED. The pre-fix behavior allowed every path
// when no allowedDirs were configured, and the raw HasPrefix comparison
// accepted "/data-other" for an allowlist of "/data".
//
// Any change that re-opens either hole fails here.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePath_FailClosedOnEmptyAllowlist(t *testing.T) {
	ft := NewFileTools(nil, 1024) // no allowlist configured
	if err := ft.validatePath("/etc/passwd"); err == nil {
		t.Fatal("empty allowlist must DENY (was: allow-all — GHSA-4cxw-q46q-c9xh)")
	}
}

func TestValidatePath_PrefixBypassDenied(t *testing.T) {
	dir := t.TempDir()
	ft := NewFileTools([]string{dir}, 1024)
	// A sibling directory whose name extends the allowed dir's name must
	// NOT pass (the old strings.HasPrefix(absPath, absDir) accepted it).
	sibling := dir + "-other"
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(sibling, "secret.txt")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ft.validatePath(probe); err == nil {
		t.Fatal("prefix bypass: sibling directory must be DENIED")
	}
}

func TestValidatePath_AllowedDirItselfAndChildrenPass(t *testing.T) {
	dir := t.TempDir()
	ft := NewFileTools([]string{dir}, 1024)
	if err := ft.validatePath(dir); err != nil {
		t.Fatalf("allowed dir itself must pass: %v", err)
	}
	child := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(child, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ft.validatePath(child); err != nil {
		t.Fatalf("child of allowed dir must pass: %v", err)
	}
}

func TestValidatePath_SymlinkEscapeDenied(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "escape")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	ft := NewFileTools([]string{dir}, 1024)
	if err := ft.validatePath(link); err == nil {
		t.Fatal("symlink escaping the allowed dir must be DENIED")
	}
}

func TestFileReadExecutor_EmptyAllowlistReturnsError(t *testing.T) {
	ft := NewFileTools(nil, 1024)
	ex := NewFileReadExecutor(ft)
	if _, err := ex.Execute(nil, map[string]interface{}{"path": "/etc/hostname"}); err == nil {
		t.Fatal("file_read with no allowlist must return an error, not file contents")
	}
}
