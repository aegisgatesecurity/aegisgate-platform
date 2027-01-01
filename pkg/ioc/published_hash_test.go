package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Published-hash assert (adversarial review round 2, finding 4; round 4,
// finding 1 fix 2027-01-01): the adjudication attestation signed the hash
// of the PUBLISHED artifact — the 2,224-entry file users actually get. This
// test asserts the signed hash equals the real file on disk, so the build
// refuses if either side drifts.
//
// Round-4 fix (Christian): the previous "CI layout" candidate resolved to
// pkg/ioc/aegisgate-scanner/... — a path that never exists — so CI hit the
// skip and stayed green while asserting nothing (his proof: the CI layout
// with a zeroed hash still SKIP/ok). Two changes:
//   1. the real CI path: the scanner is checked out at the platform root
//      (./aegisgate-scanner), which from pkg/ioc is ../../aegisgate-scanner.
//   2. a MISSING attestation now FAILS the test instead of skipping — the
//      published artifact is always in this repo (pkg/ioc/data), so a
//      missing attestation is a broken checkout or a broken link, not a
//      condition to quietly wave through. Scanner-less contributor clones
//      may opt out explicitly: AEGISGATE_SKIP_PUBLISHED_ATTESTATION=1.
func TestPublishedBundleHashMatchesAttestation(t *testing.T) {
	const publishedFile = "data/artex-adjudicated-2026-12-11.json" // relative to pkg/ioc
	data, err := os.ReadFile(publishedFile)
	if err != nil {
		t.Skipf("published artifact not present in this checkout: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])

	attestationCandidates := []string{
		// CI layout: scanner checked out at the platform root
		// (actions/checkout path: ./aegisgate-scanner) — from pkg/ioc that
		// is two levels up, NOT beside pkg/ioc.
		filepath.Join("..", "..", "aegisgate-scanner", "internal", "ioc", "testdata", "adjudicated-2026-12-11", "attestation.json"),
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
		if os.Getenv("AEGISGATE_SKIP_PUBLISHED_ATTESTATION") == "1" {
			t.Skip("scanner attestation not present — explicit contributor opt-out (AEGISGATE_SKIP_PUBLISHED_ATTESTATION=1)")
		}
		// The published artifact is in this repo; the attestation that signs
		// it is not. That is a broken checkout or a broken link — fail
		// closed, never a quiet green (round 4, finding 1).
		t.Fatalf("published artifact present but no attestation found at any known layout (%v) — the users-get-this-file check cannot run; this is a broken checkout, not a skip",
			attestationCandidates)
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
