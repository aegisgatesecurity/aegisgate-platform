// Founder-adjudicated IOC bundle MERGE generator (verdict 2026-12-11).
//
// Extends the published active bundle (the 2026-12-10 adjudicated bundle,
// 341 indicators) with the newly adjudicated approved set from the
// aegisgate-scanner candidate pipeline. The existing attestations are
// carried over UNTOUCHED — original fingerprints, contexts, expiry
// time-boxes, firstSeen/lastSeen, and per-attestation signatures all
// remain byte-identical and still verify against their embedded keys —
// and only genuinely new (iocType, value) pairs (case-insensitive
// identity) are appended, freshly signed with the seed keyring's
// current key. The merged bundle is re-signed under a new instanceId.
//
// The incoming approved list arrives as JSON lines (same scanner-pipeline
// format as cmd/aegisgate-ioc-adjudicated); every fingerprint is
// re-derived as hex(sha256(iocType+NUL+value)) and enforced fail-closed.
//
// Usage:
//
//	go run ./cmd/aegisgate-ioc-adjudicated-merge \
//	  -existing data/artex-adjudicated-2026-12-11.json \
//	  -input data/adjudicated-approved-2026-12-11-loopstrix.jsonl \
//	  -o data/artex-adjudicated-2026-12-11.json \
//	  -keyring data/seed-keyring.json
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// instanceID identifies the merged active bundle (founder ruling 2026-12-11,
// hexstrike+cyberstrikeai+pentagi batch — third same-day merge under instance -003).
const instanceID = "aegisgate-adjudicated-20261211-003"

// bundleContext documents the merge provenance and the new batch's policy.
const bundleContext = "Merged founder-adjudicated active IOC set, verdict 2026-12-11 " +
	"(candidates from aegisgate-scanner internal/ioc ingest: ARTEX/CAIRN batch 2026-12-10, " +
	"threatdefence-agentic batch 2026-12-11 and loop+Strix batch 2026-12-11 carried over " +
	"untouched + newly adjudicated hexstrike/cyberstrikeai/pentagi batch 2026-12-11: hexstrike " +
	"(github.com/0x4m4/hexstrike-ai, main), cyberstrikeai (frozen fork github.com/hyperion-wei/" +
	"CyberStrike @ 4311ade of the deleted AIPentest/CyberStrikeAI upstream) and PentAGI " +
	"(github.com/vxcontrol/PentAGI, main), all fetched 2026-12-11). Policy carried forward: " +
	"infrastructure_ip entries from the 2026-12-10 batch keep the 90-day time-box " +
	"(expiresAt 2027-03-10); graphics-hook-filter64.dll and graphics-hook_config.bin remain " +
	"CORRELATION-tier (high severity only with corroborating signal); review-timeboxed rows " +
	"carry a 30-day time-box (expiresAt 2027-01-10). Hexstrike/cyberstrikeai/pentagi batch " +
	"policy (ruling 2026-12-11): all 172 medium rows (hexstrike 145 collision-risk tool-specific " +
	"mediums, cyberstrikeai 10, pentagi 17 tool-specific env/string knobs) are MONITOR " +
	"severity — recorded, alert-only — and carry the 30-day time-box (expiresAt 2027-01-10); " +
	"the two PentAGI infrastructure domains (update.pentagi.com, support.pentagi.com) carry " +
	"the same 30-day monitor time-box — re-adjudicate or expire; all other approved rows are " +
	"permanent until superseded. Shared-infrastructure-shaped mediums (pgvector, scraper, " +
	"DOCKER_ALLOWED_IMAGES, DOCKER_WORK_DIR, DUCKDUCKGO_ENABLED, COOKIE_SIGNING_SALT, the " +
	"installer/summarizer/searcher role tokens, /api/v1, /flows) were rejected (not in the " +
	"bundle). Dedupe identity is (iocType, value), case-insensitive. Fingerprint scheme: " +
	"hex(sha256(iocType+NUL+value))."

// approvedRow is one line of the scanner-pipeline approved JSONL.
type approvedRow struct {
	Fingerprint string   `json:"fingerprint"`
	IOCType     string   `json:"iocType"`
	Value       string   `json:"value"`
	Severity    string   `json:"severity"`
	Sources     []string `json:"sources"`
	Context     string   `json:"context"`
	ExpiresAt   string   `json:"expiresAt"`
}

var (
	signAttestation = ioc.SignAttestationWithKeyRing
	signBundle      = func(b *ioc.Bundle, kr *ioc.KeyRing) error { return b.SignWithKeyRing(kr) }
)

func validSeverity(s string) bool {
	switch ioc.Severity(s) {
	case ioc.SeverityCritical, ioc.SeverityHigh, ioc.SeverityMedium, ioc.SeverityLow, ioc.SeverityInfo:
		return true
	}
	return false
}

// run is the testable core: merge the approved JSONL into the existing
// signed bundle and write the merged, re-signed bundle to out.
func run(existing, input, out, keyringFile string) error {
	if keyringFile == "" {
		return errors.New("-keyring is required (published bundles must be signed)")
	}
	if existing == "" {
		return errors.New("-existing is required (the active bundle to merge into)")
	}
	if input == "" {
		return errors.New("-input is required (the scanner-pipeline approved list)")
	}
	kr, err := ioc.LoadKeyRing(keyringFile)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	existingData, err := os.ReadFile(existing) // #nosec G304 -- operator-supplied CLI input path; reading the prior published bundle is the feature
	if err != nil {
		return fmt.Errorf("existing bundle: %w", err)
	}
	var prev ioc.Bundle
	if err := json.Unmarshal(existingData, &prev); err != nil {
		return fmt.Errorf("parse existing bundle: %w", err)
	}
	// Fail closed: the existing bundle must fully verify (bundle signature
	// plus every carried attestation) before anything is merged into it.
	if err := prev.VerifyAll(); err != nil {
		return fmt.Errorf("existing bundle failed verification: %w", err)
	}

	f, err := os.Open(input) // #nosec G304 -- operator-supplied CLI input path; the bundle parser fails closed on malformed content
	if err != nil {
		return fmt.Errorf("input: %w", err)
	}
	defer f.Close()

	now := time.Now().UTC()
	merged := ioc.NewBundle(instanceID)
	merged.Context = bundleContext
	// Carry the existing attestations over untouched.
	seen := map[string]bool{}
	for i := range prev.Attestations {
		a := prev.Attestations[i]
		seen[strings.ToLower(string(a.IOCType))+"\x00"+strings.ToLower(a.Value)] = true
		merged.Attestations = append(merged.Attestations, a)
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	added := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row approvedRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return fmt.Errorf("parse approved row: %w", err)
		}
		if row.Value == "" || row.IOCType == "" {
			return errors.New("approved row missing iocType or value")
		}
		if !validSeverity(row.Severity) {
			return fmt.Errorf("approved row %q has invalid severity %q", row.Value, row.Severity)
		}
		// Fail closed: the fingerprint must be the scanner-scheme
		// fingerprint of the (iocType, value) pair.
		sum := sha256.Sum256([]byte(row.IOCType + "\x00" + row.Value))
		want := hex.EncodeToString(sum[:])
		if row.Fingerprint != want {
			return fmt.Errorf("fingerprint mismatch for %s %q: want %s", row.IOCType, row.Value, want)
		}
		key := strings.ToLower(row.IOCType) + "\x00" + strings.ToLower(row.Value)
		if seen[key] {
			// Already in the active bundle (case-insensitive identity):
			// preserve the existing attestation untouched.
			continue
		}
		seen[key] = true
		if row.ExpiresAt != "" {
			if _, err := time.Parse(time.RFC3339, row.ExpiresAt); err != nil {
				return fmt.Errorf("row %q expiresAt %q is not RFC3339", row.Value, row.ExpiresAt)
			}
		}
		att := ioc.IOCAttestation{
			Fingerprint: want,
			InstanceID:  instanceID,
			IOCType:     ioc.IOCType(row.IOCType),
			Severity:    ioc.Severity(row.Severity),
			FirstSeen:   now,
			LastSeen:    now,
			Count:       1,
			Value:       row.Value,
			Context:     row.Context,
			ExpiresAt:   row.ExpiresAt,
		}
		if err := signAttestation(&att, kr); err != nil {
			return fmt.Errorf("signing %s: %w", row.Value, err)
		}
		merged.Attestations = append(merged.Attestations, att)
		added++
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	if added == 0 {
		return errors.New("no new approved rows in input (nothing to merge)")
	}
	// Count MUST be set before signing — it is part of the signed
	// bundle body (mutating it after signing invalidates the signature).
	merged.Count = len(merged.Attestations)
	if err := signBundle(merged, kr); err != nil {
		return fmt.Errorf("signing bundle: %w", err)
	}
	data, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil { // #nosec G306 -- signed bundle, owner-only perms
		return fmt.Errorf("write: %w", err)
	}
	fmt.Printf("merged bundle: %d carried + %d added = %d indicators -> %s (signed, instance %s)\n",
		len(prev.Attestations), added, merged.Count, out, instanceID)
	return nil
}

// mergeCLI is the testable CLI entry (main() is a one-line wrapper).
func mergeCLI(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisgate-ioc-adjudicated-merge", flag.ContinueOnError)
	existing := fs.String("existing", "", "existing signed bundle JSON to merge into (required)")
	input := fs.String("input", "", "approved-list JSONL (scanner-pipeline output, required)")
	out := fs.String("o", "artex-adjudicated-2026-12-11.json", "output bundle file")
	keyringFile := fs.String("keyring", "", "keyring JSON for signing (required for publish)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := run(*existing, *input, *out, *keyringFile); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(mergeCLI(os.Args[1:], os.Stderr))
}
