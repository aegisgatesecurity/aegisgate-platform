// Founder-adjudicated IOC bundle generator (verdict 2026-12-10).
// Emits the APPROVED candidate set from the ARTEX/CAIRN adjudication as
// signed IOC attestations — the second published threat-intelligence
// bundle and the first to carry adjudication metadata (per-attestation
// context + 90-day time-box expiry on infrastructure IPs).
//
// The approved list arrives as JSON lines produced by the
// aegisgate-scanner internal/ioc candidate pipeline, whose fingerprint
// scheme — hex(sha256(iocType + NUL + value)) — is byte-identical to this
// package's attestation fingerprints; the generator re-derives every
// fingerprint and fails closed on mismatch.
//
// Usage:
//
//	go run ./cmd/aegisgate-ioc-adjudicated \
//	  -input data/adjudicated-approved-2026-12-10.jsonl \
//	  -o data/artex-adjudicated-2026-12-10.json \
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

const instanceID = "aegisgate-adjudicated-20261210-001"

// bundleContext documents the adjudication provenance and policy in the
// bundle itself (founder verdict 2026-12-10).
const bundleContext = "Founder-adjudicated IOC set, verdict 2026-12-10 (ARTEX/CAIRN candidates " +
	"from aegisgate-scanner internal/ioc ingest). Policy: all infrastructure_ip entries carry " +
	"a 90-day time-box (expiresAt 2027-03-10) — re-adjudicate or expire; graphics-hook-filter64.dll " +
	"and graphics-hook_config.bin are CORRELATION-tier (legitimate OBS DLLs abused as LOLBIN — " +
	"high severity only with corroborating signal, not standalone). Rejected by verdict: AWS/Azure " +
	"SDK user-agents, AI-provider and public/dual-use service domains. Deferred by verdict: " +
	"review-tier candidates. Fingerprint scheme: hex(sha256(iocType+NUL+value))."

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

// signAttestation and signBundle are the signing seams (same shape as
// cmd/aegisgate-ioc-artex: tests override them to inject signing
// failures through a keyring that DID load).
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

// run is the testable core.
func run(input, out, keyringFile string) error {
	if keyringFile == "" {
		return errors.New("-keyring is required (published bundles must be signed)")
	}
	if input == "" {
		return errors.New("-input is required (the scanner-pipeline approved list)")
	}
	kr, err := ioc.LoadKeyRing(keyringFile)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	f, err := os.Open(input) // #nosec G304 -- operator-supplied CLI input path; opening the candidate CSV is the feature, and the bundle parser fails closed on malformed content
	if err != nil {
		return fmt.Errorf("input: %w", err)
	}
	defer f.Close()

	now := time.Now().UTC()
	bundle := ioc.NewBundle(instanceID)
	bundle.Context = bundleContext

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	seen := map[string]bool{}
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
		// fingerprint of the (iocType, value) pair. Data-not-code —
		// the generator never re-derives the verdict, only verifies
		// the pipeline's arithmetic.
		sum := sha256.Sum256([]byte(row.IOCType + "\x00" + row.Value))
		want := hex.EncodeToString(sum[:])
		if row.Fingerprint != want {
			return fmt.Errorf("fingerprint mismatch for %s %q: want %s", row.IOCType, row.Value, want)
		}
		if seen[want] {
			return fmt.Errorf("duplicate approved row for %s %q", row.IOCType, row.Value)
		}
		seen[want] = true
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
		bundle.Attestations = append(bundle.Attestations, att)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	// Count MUST be set before signing — it is part of the signed
	// bundle body (mutating it after signing invalidates the signature).
	bundle.Count = len(bundle.Attestations)
	if bundle.Count == 0 {
		return errors.New("no approved rows in input")
	}
	if err := signBundle(bundle, kr); err != nil {
		return fmt.Errorf("signing bundle: %w", err)
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil { // #nosec G306 -- signed bundle, owner-only perms
		return fmt.Errorf("write: %w", err)
	}
	fmt.Printf("adjudicated bundle: %d indicators -> %s (signed, instance %s)\n", bundle.Count, out, instanceID)
	return nil
}

// adjudicatedCLI is the testable CLI entry (main() is a one-line wrapper).
func adjudicatedCLI(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisgate-ioc-adjudicated", flag.ContinueOnError)
	input := fs.String("input", "", "approved-list JSONL (scanner-pipeline output)")
	out := fs.String("o", "artex-adjudicated-2026-12-10.json", "output bundle file")
	keyringFile := fs.String("keyring", "", "keyring JSON for signing (required for publish)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := run(*input, *out, *keyringFile); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(adjudicatedCLI(os.Args[1:], os.Stderr))
}
