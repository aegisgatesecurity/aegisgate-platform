// SPDX-License-Identifier: Apache-2.0
// Package main implements the AegisGate license key generation CLI.
//
// Usage:
//
//	licensegen generate \
//	  --customer "Acme Corp" \
//	  --tier enterprise \
//	  --duration 365d \
//	  --key secrets/aegisgate-private.pem \
//	  --output license.key
//
// The generated license key is a base64-encoded JSON structure containing
// the license payload and an ECDSA P-256 signature. The AegisGate platform
// validates licenses using the embedded public key (pkg/license/keys.go).
//
// Phase 3 (PQC surface 1): with --pqc-seed (the offline ML-DSA-65 license
// root-key ceremony seed) the license is dual-signed — v2 pqcsign
// envelope (ECDSA-P256 + ML-DSA-65 legs) plus the legacy signature.
// The offline two-person ceremony itself:
//
//	licensegen --pqc-ceremony \
//	  --pqc-seed secrets/license-root-seed.hex \
//	  --pqc-keyset-out secrets/license-root-keyset.json
//
// Record the printed seed offline; embed the keyset JSON's entries in
// pkg/license/pqc_keys.go so shipped verifiers anchor the new leg.
package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

var (
	flagCustomer   = flag.String("customer", "", "Customer name or identifier (required)")
	flagTier       = flag.String("tier", "professional", "License tier: community, developer, professional, enterprise (Starter removed v3.5.0)")
	flagDuration   = flag.String("duration", "365d", "License duration (e.g., 30d, 365d, never)")
	flagKey        = flag.String("key", "", "Path to ECDSA P-256 private key PEM file (required)")
	flagOutput     = flag.String("output", "", "Output file path (default: stdout)")
	flagFeatures   = flag.String("features", "", "Comma-separated feature overrides (optional)")
	flagMaxServers = flag.Int("max-servers", 0, "Maximum servers (0 = unlimited)")
	flagMaxUsers   = flag.Int("max-users", 0, "Maximum users (0 = unlimited)")
	flagQuiet      = flag.Bool("quiet", false, "Suppress informational output")
	flagDev        = flag.Bool("dev", false, "Development mode: skip key pair verification (allows test keys)")

	// Phase 3 (PQC surface 1): ML-DSA-65 license root-key ceremony
	// and dual-signed (v2) issuance flags.
	flagPQCSeed      = flag.String("pqc-seed", "", "Path to the offline ML-DSA-65 ceremony seed file (hex, 0600). With --pqc-ceremony: where to write the fresh seed. With generate: dual-signs the license (v2).")
	flagPQCKeysetOut = flag.String("pqc-keyset-out", "", "With --pqc-ceremony: write the anchored keyset JSON (embed in pkg/license/pqc_keys.go) to this path")
	flagPQCCeremony  = flag.Bool("pqc-ceremony", false, "Run the offline ML-DSA-65 license root-key ceremony (seeded pqcsign.RunCeremony flow) and exit")
)

func main() {
	flag.Parse()

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	// Phase 3: offline ML-DSA-65 license root-key ceremony. Runs the
	// seeded pqcsign.RunCeremony flow and exits; no --customer/--key
	// required (the ceremony mints the PQ root key only).
	if *flagPQCCeremony {
		return runCeremony()
	}

	// Validate required flags
	if *flagCustomer == "" {
		return fmt.Errorf("--customer is required")
	}
	if *flagKey == "" {
		return fmt.Errorf("--key is required (path to ECDSA P-256 private key PEM)")
	}

	// B3 (P7 tightening), checked up-front: outside --dev mode a
	// missing --pqc-seed is a HARD FAIL — v1 classical-only issuance
	// is the operational escape hatch for dev/test flows only, and
	// this is an invocation-shape decision that must not depend on
	// whether the key material happens to load or match.
	if *flagPQCSeed == "" && !*flagDev {
		return fmt.Errorf("refusing to issue a v1 classical-only license without --pqc-seed: run the offline ML-DSA-65 ceremony (--pqc-ceremony), record the seed, and pass --pqc-seed (production licenses must be dual-signed; use --dev only for test licenses)")
	}

	// Parse tier
	licenseTier, err := tier.ParseTier(*flagTier)
	if err != nil {
		return fmt.Errorf("invalid tier %q: %w", *flagTier, err)
	}

	// Parse duration
	duration, err := parseDuration(*flagDuration)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", *flagDuration, err)
	}

	// Load private key
	privateKey, err := loadPrivateKey(*flagKey)
	if err != nil {
		return fmt.Errorf("failed to load private key: %w", err)
	}

	// Verify the key matches our embedded public key (skip in --dev mode for testing)
	if !*flagDev {
		if err := verifyKeyPair(privateKey); err != nil {
			return fmt.Errorf("private key does not match embedded public key: %w", err)
		}
	} else {
		fmt.Fprintf(os.Stderr, "WARNING: --dev mode enabled; skipping key pair verification\n")
	}

	// Parse optional features
	var features []string
	if *flagFeatures != "" {
		features = strings.Split(*flagFeatures, ",")
		for i, f := range features {
			features[i] = strings.TrimSpace(f)
		}
	}

	// Phase 3 (PQC surface 1): load the offline ML-DSA-65 license
	// root key from its ceremony seed when --pqc-seed is given; the
	// license is then dual-signed (v2 pqcsign envelope: ECDSA-P256
	// leg + ML-DSA-65 leg). Without a seed we still emit a v1
	// classical-only license (the ceremony has not run yet) with a
	// loud warning — never a silent downgrade.
	//
	// B3 (P7 tightening): OUTSIDE --dev mode a missing seed is now a
	// HARD FAIL — v1 issuance is the operational escape hatch for dev
	// and test flows only. Every production license must be dual-signed
	// (a classical-only license issued today stays forgeable the
	// moment a CRQC exists; the whole point of surface 1).
	var pqcKeys []pqcsign.SignKey
	if *flagPQCSeed != "" {
		sk, err := loadPQCSeedKey(*flagPQCSeed)
		if err != nil {
			return fmt.Errorf("failed to load ML-DSA root key: %w", err)
		}
		pqcKeys = append(pqcKeys, sk)
	} else {
		// Unreachable outside --dev (hard-failed up front); kept for
		// the dev-mode loud warning — never a silent downgrade.
		fmt.Fprintf(os.Stderr, "WARNING: --dev mode and no --pqc-seed given; issuing a v1 classical-only license. Run the offline ceremony (--pqc-ceremony) and pass --pqc-seed to dual-sign.\n")
	}

	// Build the license payload
	now := time.Now().UTC()
	expiresAt := time.Time{} // zero value = never for perpetual
	if duration > 0 {
		expiresAt = now.Add(duration)
	}

	payload := license.LicensePayload{
		LicenseID:  generateUUID(),
		Tier:       licenseTier.String(),
		Customer:   *flagCustomer,
		IssuedAt:   now,
		ExpiresAt:  expiresAt,
		Features:   features,
		MaxServers: *flagMaxServers,
		MaxUsers:   *flagMaxUsers,
	}

	// Sign the payload
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	hash := sha256.Sum256(payloadJSON)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hash[:])
	if err != nil {
		return fmt.Errorf("failed to sign payload: %w", err)
	}

	// Convert signature to r||s format (32 bytes each for P-256)
	sigBytes := make([]byte, 64)
	r.FillBytes(sigBytes[:32])
	s.FillBytes(sigBytes[32:])

	// Build the license key format
	keyFormat := license.LicenseKeyFormat{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(sigBytes),
	}

	// Phase 3: attach the v2 dual-signature envelope (ECDSA-P256 leg
	// keyed to the embedded verifier keyId + ML-DSA-65 root leg) over
	// the same canonical payload bytes the legacy signature covers.
	if len(pqcKeys) > 0 {
		keyID, err := license.LegacyECDSAKeyID(&privateKey.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to derive classical leg keyId: %w", err)
		}
		classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, privateKey)
		if err != nil {
			return fmt.Errorf("failed to build classical envelope leg: %w", err)
		}
		if err := license.SignDualLicense(&keyFormat, classicalLeg, pqcKeys, now); err != nil {
			return fmt.Errorf("failed to dual-sign license: %w", err)
		}
	}

	// Encode as base64 (JSON → base64)
	keyJSON, err := json.Marshal(keyFormat)
	if err != nil {
		return fmt.Errorf("failed to marshal license key: %w", err)
	}

	licenseKey := base64.StdEncoding.EncodeToString(keyJSON)

	// Output
	if *flagOutput != "" {
		if err := os.WriteFile(*flagOutput, []byte(licenseKey+"\n"), 0600); err != nil {
			return fmt.Errorf("failed to write output file: %w", err)
		}
		if !*flagQuiet {
			fmt.Fprintf(os.Stderr, "License key written to %s\n", *flagOutput)
		}
	} else {
		fmt.Println(licenseKey)
	}

	// Print summary unless quiet
	if !*flagQuiet {
		expiresStr := "never (perpetual)"
		if !expiresAt.IsZero() {
			expiresStr = expiresAt.Format(time.RFC3339)
		}
		fmt.Fprintf(os.Stderr, "--- License Summary ---\n")
		fmt.Fprintf(os.Stderr, "  Customer:  %s\n", payload.Customer)
		fmt.Fprintf(os.Stderr, "  License ID: %s\n", payload.LicenseID)
		fmt.Fprintf(os.Stderr, "  Tier:       %s\n", licenseTier.DisplayName())
		fmt.Fprintf(os.Stderr, "  Issued:     %s\n", payload.IssuedAt.Format(time.RFC3339))
		fmt.Fprintf(os.Stderr, "  Expires:    %s\n", expiresStr)
		if len(features) > 0 {
			fmt.Fprintf(os.Stderr, "  Features:   %s\n", strings.Join(features, ", "))
		}
		if *flagMaxServers > 0 {
			fmt.Fprintf(os.Stderr, "  Max Servers: %d\n", *flagMaxServers)
		}
		if *flagMaxUsers > 0 {
			fmt.Fprintf(os.Stderr, "  Max Users:   %d\n", *flagMaxUsers)
		}
		fmt.Fprintf(os.Stderr, "  Key Length:  %d bytes\n", len(licenseKey))
	}

	return nil
}

// loadPQCSeedKey reconstructs the offline ML-DSA-65 license root key
// from its recorded ceremony seed (hex file). Same seed = same key,
// on every signing machine (pqcsign seeded ceremony flow).
func loadPQCSeedKey(path string) (pqcsign.SignKey, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- Path from CLI flag, not user input
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("read seed file: %w", err)
	}
	seed, err := pqcsign.CeremonySeedFromHex(strings.TrimSpace(string(data)))
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("parse ceremony seed: %w", err)
	}
	sk, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("reconstruct ML-DSA-65 root key: %w", err)
	}
	return sk, nil
}

// runCeremony performs the offline ML-DSA-65 license root-key
// ceremony via the seeded pqcsign.RunCeremony flow (design doc §3:
// "license root key = offline, two-person, seed recorded"): a fresh
// 32-byte seed is generated, the root key is reconstructed from it,
// and the caller records the seed hex (printed to stderr, two-person
// protocol) and writes it to --pqc-seed (0600; refuses to overwrite
// an existing file). The anchored keyset JSON (the PUBLIC half,
// keyed by the material-derived keyId) is written to
// --pqc-keyset-out for embedding in pkg/license/pqc_keys.go.
func runCeremony() error {
	if *flagPQCSeed == "" {
		return fmt.Errorf("--pqc-seed is required with --pqc-ceremony (path to write the recorded seed)")
	}
	res, err := pqcsign.RunCeremony(pqcsign.AlgMLDSA65, "", true, pqcsign.CeremonySeed{})
	if err != nil {
		return fmt.Errorf("ceremony failed: %w", err)
	}
	if res.Seed == nil {
		return fmt.Errorf("ceremony returned no seed (seeded flow required for the license root key)")
	}
	// Refuse to overwrite an existing seed file: overwriting would
	// silently orphan every license signed by the previous root key.
	if _, err := os.Stat(*flagPQCSeed); err == nil {
		return fmt.Errorf("seed file %s already exists — refusing to overwrite (move it aside only after recording the seed offline)", *flagPQCSeed)
	}
	if err := os.WriteFile(*flagPQCSeed, []byte(res.Seed.Hex+"\n"), 0o600); err != nil {
		return fmt.Errorf("write seed file: %w", err)
	}
	fmt.Fprintf(os.Stderr, "--- ML-DSA-65 License Root Key Ceremony ---\n")
	fmt.Fprintf(os.Stderr, "  RECORD THIS SEED OFFLINE (two-person protocol): %s\n", res.Seed.Hex)
	fmt.Fprintf(os.Stderr, "  Seed file:  %s (0600)\n", *flagPQCSeed)
	fmt.Fprintf(os.Stderr, "  KeyId:      %s\n", res.SignKey.KeyID)
	if *flagPQCKeysetOut != "" {
		if err := os.WriteFile(*flagPQCKeysetOut, res.KeySetJS, 0o644); err != nil { // #nosec G306 -- public keyset, world-readable by design
			return fmt.Errorf("write keyset: %w", err)
		}
		fmt.Fprintf(os.Stderr, "  Keyset:     %s (embed entries in pkg/license/pqc_keys.go)\n", *flagPQCKeysetOut)
	} else {
		// Emit to stdout so the operator can pipe it wherever.
		fmt.Println(string(res.KeySetJS))
	}
	return nil
}

// loadPrivateKey loads an ECDSA P-256 private key from a PEM file
func loadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- Path from CLI flag, not user input
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}

	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w (ensure key is ECDSA P-256)", err)
	}

	if key.Curve.Params().Name != "P-256" {
		return nil, fmt.Errorf("key is on curve %s, expected P-256", key.Curve.Params().Name)
	}

	return key, nil
}

// verifyKeyPair ensures the private key matches the embedded public key
func verifyKeyPair(privateKey *ecdsa.PrivateKey) error {
	pubKey, err := license.GetEmbeddedPublicKey()
	if err != nil {
		return fmt.Errorf("get embedded public key: %w", err)
	}

	// Compare via PKIX-marshaled bytes. Direct comparison of PublicKey.X and
	// PublicKey.Y via big.Int.Cmp is deprecated as of Go 1.26 (SA1019) because
	// the raw-coordinate API can produce invalid keys and bypasses internal
	// optimizations. MarshalPKIXPublicKey is the recommended path for
	// key-equivalence checks. See: https://pkg.go.dev/crypto/x509#MarshalPKIXPublicKey
	privBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return fmt.Errorf("marshal private public key: %w", err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("marshal embedded public key: %w", err)
	}
	if subtle.ConstantTimeCompare(privBytes, pubBytes) != 1 {
		return fmt.Errorf("private key does not match embedded public key (key mismatch)")
	}

	return nil
}

// parseDuration parses a human-friendly duration string (e.g., "30d", "365d", "never")
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))

	if s == "never" || s == "0" || s == "" {
		return 0, nil // perpetual license
	}

	// Handle days: Nd or N days
	if strings.HasSuffix(s, "d") {
		daysStr := strings.TrimSuffix(s, "d")
		var days int
		if _, err := fmt.Sscanf(daysStr, "%d", &days); err != nil {
			return 0, fmt.Errorf("invalid day count: %q", daysStr)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}

	// Handle years: Ny
	if strings.HasSuffix(s, "y") {
		yearsStr := strings.TrimSuffix(s, "y")
		var years int
		if _, err := fmt.Sscanf(yearsStr, "%d", &years); err != nil {
			return 0, fmt.Errorf("invalid year count: %q", yearsStr)
		}
		return time.Duration(years) * 365 * 24 * time.Hour, nil
	}

	// Try Go duration
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("cannot parse duration %q (use Nd for days, Ny for years, or 'never')", s)
	}
	return d, nil
}

// generateUUID creates a UUID v4 for license identification
func generateUUID() string {
	var uuid [16]byte
	if _, err := rand.Read(uuid[:]); err != nil {
		// Fallback to timestamp-based ID (extremely unlikely)
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	uuid[6] = (uuid[6] & 0x0f) | 0x40 // Version 4
	uuid[8] = (uuid[8] & 0x3f) | 0x80 // Variant 2
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}
