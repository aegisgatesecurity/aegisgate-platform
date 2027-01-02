package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Published-hash assert (adversarial review rounds 2-6): the attestations
// anchor the PUBLISHED artifacts — the files users actually get. History:
// round 2 born; round 4's CI path never existed so CI skipped green on a
// zeroed hash; round 5 the filename was a constant so a rename passed
// SKIP/ok; round 6 the count was still a constant AND a second unsigned
// artex file passed untouched — Christian's proofs each time.
//
// The invariant now enforced, with ZERO constants:
//   - the attestations are DISCOVERED (glob adjudicated-*/attestation.json
//     across both checkout layouts), not named;
//   - each attestation's INSTANCE names its published file by convention
//     (aegisgate-adjudicated-YYYYMMDD-NNN -> data/artex-adjudicated-YYYY-MM-DD.json)
//     — the mapping is derived, never hardcoded;
//   - the signed sha must equal the named file's actual sha256;
//   - the signed count must equal the file's OWN attestations-array length
//     (recounted from the file — no 2,224 anywhere);
//   - inverted completeness: EVERY artex-adjudicated-*.json in data/ must be
//     anchored by some attestation — an unsigned artifact fails no matter
//     what it calls itself, and a vanished one fails its own anchor.
//
// A missing attestation is a broken checkout, never a skip (explicit
// contributor opt-out: AEGISGATE_SKIP_PUBLISHED_ATTESTATION=1).
func TestPublishedBundleHashMatchesAttestation(t *testing.T) {
	layouts := []string{
		filepath.Join("..", "..", "aegisgate-scanner"),             // CI: scanner at the platform root
		filepath.Join("..", "..", "..", "..", "aegisgate-scanner"), // local monorepo
	}
	var attestationFiles []string
	for _, root := range layouts {
		matches, _ := filepath.Glob(filepath.Join(root, "internal", "ioc", "testdata", "adjudicated-*", "attestation.json"))
		if len(matches) > 0 {
			attestationFiles = matches
			break
		}
	}
	if len(attestationFiles) == 0 {
		if os.Getenv("AEGISGATE_SKIP_PUBLISHED_ATTESTATION") == "1" {
			t.Skip("scanner attestation not present — explicit contributor opt-out")
		}
		t.Fatal("no attestations found at any known layout — broken checkout, not a skip (round 4, finding 1)")
	}

	signedHashes := map[string]bool{} // the anchored set
	for _, attPath := range attestationFiles {
		raw, err := os.ReadFile(attPath)
		if err != nil {
			t.Fatalf("attestation %s unreadable: %v", attPath, err)
		}
		var att struct {
			Attestation struct {
				Instance  string `json:"instance"`
				Published *struct {
					Bundle *struct {
						Sha256 string `json:"sha256"`
						Count  int    `json:"count"`
					} `json:"publishedBundle"`
				} `json:"publishedFile"`
			} `json:"attestation"`
		}
		if err := json.Unmarshal(raw, &att); err != nil {
			t.Fatalf("attestation at %s malformed: %v", attPath, err)
		}
		pf := att.Attestation.Published
		if pf == nil || pf.Bundle == nil {
			t.Fatalf("attestation at %s carries no publishedBundle anchor", attPath)
		}
		inst := att.Attestation.Instance
		// derive the published file name from the instance's date — the
		// convention is the contract; no per-bundle constants survive.
		const instPrefix = "aegisgate-adjudicated-"
		if len(inst) != len(instPrefix)+8+len("-001") {
			t.Fatalf("instance %q does not follow the adjudicated-YYYYMMDD-NNN convention", inst)
		}
		date := inst[len(instPrefix) : len(instPrefix)+8]
		pubName := "data/artex-adjudicated-" + date[:4] + "-" + date[4:6] + "-" + date[6:8] + ".json" // relative to pkg/ioc

		data, err := os.ReadFile(pubName)
		if err != nil {
			t.Fatalf("attested published file %s missing: %v — the users-get-this-file check refuses a vanished artifact (round 5, finding 3)", pubName, err)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if pf.Bundle.Sha256 != got {
			t.Fatalf("published artifact hash drift: attestation %s signs %s but %s on disk is %s", inst, pf.Bundle.Sha256[:16]+"…", pubName, got)
		}
		// the signed count derives from the file's OWN attestations array —
		// recounted here, never a constant (round 6, finding 3).
		var content struct {
			Attestations []json.RawMessage `json:"attestations"`
		}
		if err := json.Unmarshal(data, &content); err != nil {
			t.Fatalf("%s is not a valid published bundle: %v", pubName, err)
		}
		if pf.Bundle.Count != len(content.Attestations) {
			t.Fatalf("published count drift: attestation %s signs %d but %s carries %d attestations", inst, pf.Bundle.Count, pubName, len(content.Attestations))
		}
		signedHashes[got] = true
	}

	// inverted completeness (round 6, finding 3): every artex-adjudicated
	// artifact in data/ must be anchored — an unsigned artifact fails no
	// matter what it calls itself (Christian's second-file proof).
	published, err := filepath.Glob("data/artex-adjudicated-*.json") // relative to pkg/ioc
	if err != nil {
		t.Fatal(err)
	}
	if len(published) == 0 {
		t.Fatal("no artex-adjudicated artifacts in data/ — the published bundle vanished entirely")
	}
	for _, f := range published {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("published artifact %s unreadable: %v", f, err)
		}
		sum := sha256.Sum256(data)
		if !signedHashes[hex.EncodeToString(sum[:])] {
			t.Fatalf("unsigned published artifact: %s carries a hash no attestation signs — every artex-adjudicated file in data/ must match a signed hash (round 6, finding 3)", f)
		}
	}
}
