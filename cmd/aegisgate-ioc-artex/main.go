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
	"flag"
	"fmt"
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

func main() {
	out := flag.String("o", "artex-iocs.json", "output bundle file")
	keyringFile := flag.String("keyring", "", "keyring JSON for signing (required for publish)")
	flag.Parse()
	if *keyringFile == "" {
		fmt.Fprintln(os.Stderr, "error: -keyring is required (published bundles must be signed)")
		os.Exit(1)
	}
	kr, err := ioc.LoadKeyRing(*keyringFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: keyring: %v\n", err)
		os.Exit(1)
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
		if err := ioc.SignAttestationWithKeyRing(&att, kr); err != nil {
			fmt.Fprintf(os.Stderr, "error: signing %s: %v\n", ind.Value, err)
			os.Exit(1)
		}
		bundle.Attestations = append(bundle.Attestations, att)
	}
	// Count MUST be set before signing — it is part of the signed
	// bundle body (mutating it after signing invalidates the signature).
	bundle.Count = len(bundle.Attestations)
	if err := bundle.SignWithKeyRing(kr); err != nil {
		fmt.Fprintf(os.Stderr, "error: signing bundle: %v\n", err)
		os.Exit(1)
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: marshal: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("ARTEX bundle: %d indicators -> %s (signed, instance %s)\n", bundle.Count, *out, instanceID)
}
