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
	"strings"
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

func TestFileReadExecutor_SymlinkDotDotBypassDenied(t *testing.T) {
	// The exact reported shape (kta1kri follow-up, 2026-12-23):
	// allowed/link_deep/../ok.txt where link_deep is a symlink to a
	// directory elsewhere. Lexical Clean puts the path INSIDE the allowed
	// dir, so pre-fix validation passed — but the OS follows link_deep
	// first. Requires a same-named file inside the allowed dir to mirror
	// the report. The executor must either deny or read the allowed copy —
	// never the outside file.
	allowed := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "ok.txt"), []byte("OUTSIDE-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	// same-named file inside the allowed dir
	if err := os.WriteFile(filepath.Join(allowed, "ok.txt"), []byte("allowed-copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(allowed, "link_deep")); err != nil {
		t.Fatal(err)
	}
	ft := NewFileTools([]string{allowed}, 1024)
	ex := NewFileReadExecutor(ft)
	res, err := ex.Execute(nil, map[string]interface{}{
		"path": filepath.Join(allowed, "link_deep", "..", "ok.txt"),
	})
	if err == nil {
		content := ""
		if m, ok := res.(map[string]interface{}); ok {
			content, _ = m["content"].(string)
		}
		if content == "OUTSIDE-SECRET" {
			t.Fatal("SYMLINK-DOTDOT BYPASS: outside file contents returned")
		}
		// Reading the allowed copy (the lexically-cleaned target) is the
		// acceptable outcome — the resolved path is inside the allowlist.
	}
}

func TestCodeSearchExecutor_FailClosedWithoutAllowlist(t *testing.T) {
	// The reported bypass: code_search ignored the allowlist entirely and
	// passed the path straight to grep. With no allowlist it must deny.
	ex := NewCodeSearchExecutor(NewFileTools(nil, 1024))
	if _, err := ex.Execute(nil, map[string]interface{}{"pattern": ".", "path": "/etc/passwd"}); err == nil {
		t.Fatal("code_search with empty allowlist must be DENIED")
	}
	// nil tools (unregistered gate) must also deny, never fall open.
	ex2 := NewCodeSearchExecutor(nil)
	if _, err := ex2.Execute(nil, map[string]interface{}{"pattern": ".", "path": "/etc"}); err == nil {
		t.Fatal("code_search with nil file tools must be DENIED")
	}
}

func TestCodeSearchExecutor_OutsideAllowlistDenied(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "target.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	ex := NewCodeSearchExecutor(NewFileTools([]string{allowed}, 1024))
	if _, err := ex.Execute(nil, map[string]interface{}{"pattern": "secret", "path": outside}); err == nil {
		t.Fatal("code_search outside the allowlist must be DENIED")
	}
}

func TestCodeSearch_PatternInjectionNeutralized(t *testing.T) {
	// The reported shape (kta1kri follow-up 3, 2026-12-23): pattern "-v"
	// reached grep as a POSITIONAL argument and was parsed as an OPTION
	// (inverted the search; "-Re." re-enabled symlink-following outside
	// the allowed directory). buildGrepArgs must force the pattern with
	// -e and terminate options with -- so no pattern string can ever be
	// parsed as a grep flag, and the path can never be one either.
	args := buildGrepArgs("-Re.", "/srv/allowed", 50)
	// options terminated: everything after "--" is positional only
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep == -1 {
		t.Fatal("grep args must contain -- (option terminator)")
	}
	for _, a := range args[sep:] {
		if strings.HasPrefix(a, "-") && a != "--" {
			t.Fatalf("argument after -- parsed as option: %q", a)
		}
	}
	// pattern forced by -e, before the terminator
	foundE := false
	for _, a := range args[:sep] {
		if a == "-e" {
			foundE = true
			break
		}
	}
	if !foundE {
		t.Fatal("grep args must use -e to force the pattern")
	}
}
