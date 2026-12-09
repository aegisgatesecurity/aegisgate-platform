// SPDX-License-Identifier: Apache-2.0
// Phase 3 (PQC surface 1): embedded post-quantum license root
// public-key entries.
//
// SECURITY NOTE: the ML-DSA-65 license ROOT key is produced by the
// OFFLINE two-person ceremony (cmd/licensegen --pqc-ceremony, the
// pqcsign.RunCeremony seeded flow: record the seed offline, rebuild
// the key on the signing machine, embed the PUBLIC half here). The
// ceremony has NOT yet been executed against this placeholder — as
// with the original ECDSA placeholder (keys.go, pre-Task 1.2), the
// embedded set below is EMPTY by design: v2 dual-signed licenses
// fail closed on verifiers built from this constant until the
// ceremony output is embedded, and v1 licenses keep verifying
// (grandfathered to natural expiry). Never trust a key carried
// inside a license file; verification is anchored to this set.
//
// To populate after running the ceremony:
//
//	licensegen --pqc-ceremony --pqc-seed <seedfile> --pqc-keyset-out keyset.json
//
// then paste the ML-DSA-65 entries array from keyset.json into
// embeddedPQCEntriesJSON below and ship a platform release.
package license

import (
	"encoding/json"
	"log"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// embeddedPQCEntriesJSON carries the public-half keyset entries for
// the post-quantum license root keys (the ML-DSA-65 legs). Empty
// until the offline licensegen ceremony output is embedded; an
// empty or malformed value simply yields zero entries (fail-closed
// for v2 licenses — never an open verification path).
const embeddedPQCEntriesJSON = `[]`

// EmbeddedPQCEntries parses the embedded post-quantum license root
// public-key entries. A parse failure is logged and yields NO
// entries (fail-closed: v2 dual-signed licenses are then refused
// rather than verified against unanchored keys).
func EmbeddedPQCEntries() []pqcsign.PublicKeyEntry {
	var entries []pqcsign.PublicKeyEntry
	if err := json.Unmarshal([]byte(embeddedPQCEntriesJSON), &entries); err != nil {
		log.Printf("license: malformed embedded PQC keyset entries (fail-closed for v2 licenses): %v", err)
		return nil
	}
	return entries
}
