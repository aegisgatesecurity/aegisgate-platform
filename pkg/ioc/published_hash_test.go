package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Published-hash assert (adversarial review round 2, finding 4): the
// adjudication attestation signed the hash of the PUBLISHED artifact —
// the 2,224-entry file users actually get. This test asserts the signed
// hash equals the real file on disk in this repo, so the build refuses if
// either side drifts. The attestation lives in the scanner repo; it is
// located via the CI checkout layout first, then the local monorepo layout.
func TestPublishedBundleHashMatchesAttestation(t *testing.T) {
	const publishedFile = "data/artex-adjudicated-2026-12-11.json" // relative to pkg/ioc
	data, err := os.ReadFile(publishedFile)
	if err != nil {
		t.Skipf("published artifact not present in this checkout: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])

	attestationCandidates := []string{
		// CI layout: scanner checked out beside the platform root
		filepath.Join("aegisgate-scanner", "internal", "ioc", "testdata", "adjudicated-2026-12-11", "attestation.json"),
		// local monorepo layout: pkg/ioc -> platform root -> consolidated -> AegisGate root
		filepath.Join("..", "..", "..", "..", "aegisgate-scanner", "internal", "ioc", "testdata", "adjudicated-2026-12-11", "attestation.json"),
	}
	var att struct {
		Attestation struct {
			Published *struct {
				Bundle *struct {
					Sha256 string `json:"sha256"`
					Count  int    `json:"count"`
				} `json:"publishedBundle"`
			} `json:"publishedFile"`
		} `json:"attestation"`
	}
	found := false
	for _, p := range attestationCandidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if err := json.Unmarshal(raw, &att); err != nil {
			t.Fatalf("attestation at %s malformed: %v", p, err)
		}
		found = true
		break
	}
	if !found {
		t.Skip("scanner attestation not present beside this checkout (platform-only build)")
	}
	if att.Attestation.Published == nil || att.Attestation.Published.Bundle == nil {
		t.Fatal("attestation carries no publishedBundle anchor")
	}
	if att.Attestation.Published.Bundle.Sha256 != got {
		t.Fatalf("published artifact hash drift: attestation signs %s but the file on disk is %s — the users-get-this-file check failed",
			att.Attestation.Published.Bundle.Sha256, got)
	}
	if att.Attestation.Published.Bundle.Count != 2224 {
		t.Fatalf("published entry count drift: attestation says %d, want 2224", att.Attestation.Published.Bundle.Count)
	}
}
