// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — ARTEX main() coverage test
//
// main() is a one-line os.Exit wrapper, so covering it requires a
// subprocess: the test re-executes its own binary with ARTEX_MAIN_CHILD=1,
// the child calls main() for real (and exits 0 via os.Exit), and the parent
// asserts on the exit status and the signed bundle main() wrote. Go 1.20+
// coverage tooling merges the child's counters via GOCOVERDIR, so the
// os.Exit path still counts toward the coverage profile.

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainCoverage(t *testing.T) {
	if os.Getenv("ARTEX_MAIN_CHILD") == "1" {
		// Child: run the real main() with controlled argv. On success
		// main() calls os.Exit(0), flushing coverage counters to
		// GOCOVERDIR (set by go test for the instrumented binary).
		os.Args = []string{
			"aegisgate-ioc-artex",
			"-o", os.Getenv("ARTEX_OUT"),
			"-keyring", os.Getenv("ARTEX_KEYRING"),
		}
		main() // exits the child process
		return
	}

	// Parent: run the full test binary as a subprocess.
	dir := t.TempDir()
	krPath := seedKeyring(t)
	outPath := filepath.Join(dir, "bundle.json")

	cmd := exec.Command(os.Args[0], "-test.run=^TestMainCoverage$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(),
		"ARTEX_MAIN_CHILD=1",
		"ARTEX_OUT="+outPath,
		"ARTEX_KEYRING="+krPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("main() subprocess failed: %v\noutput:\n%s", err, out)
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("main() exit code = %d, want 0", code)
	}
	if !strings.Contains(string(out), "ARTEX bundle:") {
		t.Errorf("main() should announce the bundle; got output:\n%s", out)
	}

	// The bundle main() wrote must be a signed, complete JSON document.
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("main() did not write the bundle: %v", err)
	}
	var bundle struct {
		BundleID     string          `json:"bundleId"`
		Count        int             `json:"count"`
		Attestations json.RawMessage `json:"attestations"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatalf("bundle is not valid JSON: %v", err)
	}
	if bundle.BundleID == "" {
		t.Error("bundle ID must be set")
	}
	if bundle.Count != len(approved) {
		t.Errorf("bundle count = %d, want %d (every approved indicator)", bundle.Count, len(approved))
	}
	if len(bundle.Attestations) == 0 {
		t.Error("bundle must carry the signed attestations")
	}

	// Negative: a keyring path that cannot be loaded (a directory) must
	// make main() exit 1. A nonexistent path would NOT work: LoadKeyRing
	// generates and persists a fresh keyring there.
	badKeyringDir := filepath.Join(dir, "keyring-is-a-dir")
	if err := os.Mkdir(badKeyringDir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	badCmd := exec.Command(os.Args[0], "-test.run=^TestMainCoverage$", "-test.timeout=60s")
	badCmd.Env = append(os.Environ(),
		"ARTEX_MAIN_CHILD=1",
		"ARTEX_OUT="+filepath.Join(dir, "bad.json"),
		"ARTEX_KEYRING="+badKeyringDir,
	)
	badOut, err := badCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("main() with missing keyring must exit non-zero\n%s", badOut)
	}
	if code := badCmd.ProcessState.ExitCode(); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(string(badOut), "error:") {
		t.Errorf("main() should print the error to stderr; got:\n%s", badOut)
	}

}
