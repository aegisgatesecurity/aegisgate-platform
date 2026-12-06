// ARTEX FLASH-20261113-001 indicator bundle generator.
// Emits the founder-approved set (14 IPs + xcai[.]pro, adjudication
// 2026-11-30) as signed IOC attestations — our first published
// threat-intelligence bundle. Data-not-code; shipped via the P0
// trust-anchored path.
//
// Usage: go run ./cmd/aegisgate-ioc-artex -o artex-iocs.json -keyring seed-keyring.json
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

var approved = []struct {
	Value string
	Type  ioc.IOCType
}{
	{"38.244.50.120", ioc.IOCTypeInfrastructureIP},
	{"144.172.64.60", ioc.IOCTypeInfrastructureIP},
	{"144.172.64.99", ioc.IOCTypeInfrastructureIP},
	{"144.172.64.128", ioc.IOCTypeInfrastructureIP},
	{"178.16.54.129", ioc.IOCTypeInfrastructureIP},
	{"199.19.95.66", ioc.IOCTypeInfrastructureIP},
	{"199.19.95.67", ioc.IOCTypeInfrastructureIP},
	{"199.19.95.68", ioc.IOCTypeInfrastructureIP},
	{"31.77.229.35", ioc.IOCTypeInfrastructureIP},
	{"85.11.167.52", ioc.IOCTypeInfrastructureIP},
	{"85.11.168.45", ioc.IOCTypeInfrastructureIP},
	{"91.92.240.238", ioc.IOCTypeInfrastructureIP},
	{"23.248.249.90", ioc.IOCTypeInfrastructureIP},
	{"203.160.133.172", ioc.IOCTypeInfrastructureIP},
	{"xcai.pro", ioc.IOCTypeInfrastructureDomain},
}

// signAttestation and signBundle are the signing seams. A valid
// keyring that passes ioc.LoadKeyRing cannot fail at sign time
// with the real crypto (parseRingKeyPEM already validated the
// P-256 key), so the sign-failure error branches in run() are
// only reachable through these package-level indirections —
// the tests override them to inject a genuine signing failure
// with a keyring that DID load (pinned-bug #10: the old test's
// keyring was rejected at load time, so the sign branches were
// never exercised).
var (
	signAttestation = ioc.SignAttestationWithKeyRing
	signBundle      = func(b *ioc.Bundle, kr *ioc.KeyRing) error { return b.SignWithKeyRing(kr) }
)

// run is the testable core (main() is a thin flag wrapper).
func run(out, keyringFile string) error {
	if keyringFile == "" {
		return errors.New("-keyring is required (published bundles must be signed)")
	}
	kr, err := ioc.LoadKeyRing(keyringFile)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	now := time.Now().UTC()
	instanceID := "aegisgate-artex-flash-20261113001"
	bundle := ioc.NewBundle(instanceID)
	for _, ind := range approved {
		sum := sha256.Sum256([]byte(string(ind.Type) + "\x00" + ind.Value))
		att := ioc.IOCAttestation{
			Fingerprint: hex.EncodeToString(sum[:]),
			InstanceID:  instanceID,
			IOCType:     ind.Type,
			Severity:    ioc.SeverityHigh,
			FirstSeen:   now,
			LastSeen:    now,
			Count:       1,
			Value:       ind.Value,
		}
		if err := signAttestation(&att, kr); err != nil {
			return fmt.Errorf("signing %s: %w", ind.Value, err)
		}
		bundle.Attestations = append(bundle.Attestations, att)
	}
	// Count MUST be set before signing — it is part of the signed
	// bundle body (mutating it after signing invalidates the signature).
	bundle.Count = len(bundle.Attestations)
	if err := signBundle(bundle, kr); err != nil {
		return fmt.Errorf("signing bundle: %w", err)
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil { // #nosec G306 -- output written with owner-only perms
		return fmt.Errorf("write: %w", err)
	}
	fmt.Printf("ARTEX bundle: %d indicators -> %s (signed, instance %s)\n", bundle.Count, out, instanceID)
	return nil
}

// artexCLI is the testable CLI entry (main() is a one-line wrapper).
func artexCLI(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisgate-ioc-artex", flag.ContinueOnError)
	out := fs.String("o", "artex-iocs.json", "output bundle file")
	keyringFile := fs.String("keyring", "", "keyring JSON for signing (required for publish)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := run(*out, *keyringFile); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(artexCLI(os.Args[1:], os.Stderr))
}
