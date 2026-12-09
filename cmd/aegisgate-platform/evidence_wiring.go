// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Evidence Package wiring to live Scanner (v3.3.0+)
// =========================================================================
//
// evidence_wiring.go provides the helpers that main.go uses to
// construct the evidence API on the live platform. The wiring is
// deliberately isolated in this file so main.go stays small and
// the evidence integration is auditable in one place.
//
// v3.3.0+ Track 2 wiring.

package main

//lint:file-ignore SA1019 U1000 -- D25 cleanup: elliptic deprecations + unused, deferred to Path B (Sprint 19+). See plans/TECHNICAL-DEBT.md.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/evidence"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// loadOrCreateEvidenceMLDSAKey loads the platform's ML-DSA-65
// evidence signing key, or performs the automated first-boot
// ceremony (pqcsign GenerateSignKey + ceremony seed) and persists
// the seed if the file does not exist. Same persistence pattern as
// loadOrCreateEvidenceKey: hex-encoded key material, 0600 perms,
// keyId derived from the key material, never silently overwrite a
// malformed existing file (that would invalidate previously
// dual-signed evidence).
func loadOrCreateEvidenceMLDSAKey(path string) (pqcsign.SignKey, error) {
	cleanPath, err := safeFilePath(path)
	if err != nil {
		return pqcsign.SignKey{}, err
	}
	path = cleanPath
	if data, err := os.ReadFile(filepath.Clean(path)); err == nil {
		seed, err := pqcsign.CeremonySeedFromHex(string(data))
		if err != nil {
			return pqcsign.SignKey{}, fmt.Errorf("malformed ML-DSA seed file %s: %w", path, err)
		}
		sk, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
		if err != nil {
			return pqcsign.SignKey{}, fmt.Errorf("load ML-DSA key from %s: %w", path, err)
		}
		return sk, nil
	}
	// Automated ceremony (design doc §3: evidence keys are
	// "automated generation at first boot"): fresh seed, fresh key.
	seed, err := pqcsign.NewCeremonySeed()
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("generate ceremony seed: %w", err)
	}
	sk, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("ceremony key: %w", err)
	}
	if err := os.WriteFile(filepath.Clean(path), []byte(seed.Hex), 0o600); err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("persist ML-DSA seed: %w", err)
	}
	return sk, nil
}

// evidenceKeySet builds the verifier keyset anchoring both
// dual-sign legs: the legacy ECDSA P-256 leg under the same keyId
// the legacy Signature field carries ("platform-<12hex>", so
// auditors correlate the keyset entry with every existing
// manifest's key_id), and the ML-DSA-65 leg under its
// material-derived pqcsign keyId.
func evidenceKeySet(signingKey *ecdsa.PrivateKey, keyID string, mldsaKey pqcsign.SignKey) (*pqcsign.KeySet, error) {
	ecdsaLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, signingKey)
	if err != nil {
		return nil, fmt.Errorf("ECDSA leg: %w", err)
	}
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(ecdsaLeg); err != nil {
		return nil, fmt.Errorf("anchor ECDSA leg: %w", err)
	}
	if err := ks.AddSignKey(mldsaKey); err != nil {
		return nil, fmt.Errorf("anchor ML-DSA leg: %w", err)
	}
	return ks, nil
}

// newEvidenceAPIForPlatform constructs the live evidence API bound
// to the platform Scanner, License manager, and persistent signing
// keys. Returns an http.Handler that main.go can mount on its mux,
// the legacy well-known ECDSA PEM handler, and the Phase 2
// well-known keyset handler (both legs of the dual-sign keyset).
//
// signingKeyPath is the file used to persist the ECDSA P-256 key.
// If the file does not exist, a fresh key is generated and persisted.
// If it exists but is malformed, returns an error - we never silently
// overwrite a customer's signing key (that would invalidate all
// previously issued evidence manifests).
//
// Phase 2 (PQC surface 2): alongside the ECDSA key, the wiring loads
// or performs the automated first-boot ceremony for the ML-DSA-65
// evidence key (pqcsign ceremony tooling; persisted as a 32-byte
// seed hex file next to the ECDSA key, same directory/permission
// pattern - NOT a new key store) and builds the verifier keyset
// anchoring BOTH keyIds (the ECDSA leg under the legacy "platform-"
// keyID, the ML-DSA leg under its material-derived keyId). New
// issuance dual-signs: every manifest carries a pqcsign envelope
// with both legs.
func newEvidenceAPIForPlatform(complianceSc *compliance.Scanner, licenseMgr *license.Manager, auditRing *logging.RingBuffer, dataDir string) (apiHandler http.Handler, wellKnownHandler http.Handler, keysetHandler http.Handler, err error) {
	if dataDir == "" {
		dataDir = "./var"
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: create data dir: %w", err)
	}
	keyPath := filepath.Join(dataDir, "evidence-signing-key.pem")
	signingKey, keyID, err := loadOrCreateEvidenceKey(keyPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: signing key: %w", err)
	}
	// Phase 2: ML-DSA-65 evidence key (same dataDir, same
	// hex-file persistence pattern as the ECDSA key above).
	mldsaKey, err := loadOrCreateEvidenceMLDSAKey(filepath.Join(dataDir, "evidence-mldsa-seed.hex"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: ML-DSA signing key: %w", err)
	}
	// Keyset anchoring both legs, persisted next to the private
	// keys and served at the well-known URL for auditors.
	keyset, err := evidenceKeySet(signingKey, keyID, mldsaKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: keyset: %w", err)
	}
	keysetJSON, err := keyset.Marshal()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: marshal keyset: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "evidence-keyset.json"), keysetJSON, 0o644); err != nil { // #nosec G306 -- public keys, world-readable by design (well-known URL serves them)
		return nil, nil, nil, fmt.Errorf("evidence: persist keyset: %w", err)
	}
	store, err := evidence.NewStore(filepath.Join(dataDir, "evidence"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: store: %w", err)
	}
	builder, err := evidence.NewBuilder(evidence.BuilderDeps{
		Scanner:        complianceSc,
		LicenseMgr:     licenseMgr,
		SigningKey:     signingKey,
		KeyID:          keyID,
		BuilderVersion: platformEvidenceVersion(),
		EventSource:    auditRing, // may be nil - manifest builds with source="unavailable"
		PQCSignKeys:    []pqcsign.SignKey{mldsaKey},
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evidence: new builder: %w", err)
	}
	api := evidence.NewAPIWithKeySet(builder, store, keyset)
	// Well-known public key handler. The auditor workflow is:
	// 1. Fetch /.well-known/aegisgate-evidence-pubkey.pem
	// 2. Decode the PEM to get the platform's evidence-signing public key
	// 3. Use VerifyWithKey (CLI or HTTP ?expected_key_id=) to verify manifests
	// against that canonical key, not the embedded one.
	wkh, whErr := evidence.WellKnownHandler(&signingKey.PublicKey)
	if whErr != nil {
		return nil, nil, nil, fmt.Errorf("evidence: well-known handler: %w", whErr)
	}
	// Phase 2: well-known keyset handler (both dual-sign legs).
	ksh := evidence.KeySetHandler(keyset)
	return api, wkh, ksh, nil
}

// loadOrCreateEvidenceKey loads the ECDSA P-256 signing key from
// disk, or generates and persists a fresh one if the file does not
// exist. The keyID is a stable fingerprint derived from the public
// key bytes (the same algorithm the CLI uses).
//
// Persistence format: 32-byte big-endian scalar (hex-encoded).
// We use hex rather than PEM for simplicity - this is not a
// public-format artifact, only the platform reads it.
//
// For multi-host deployments, mount the same dataDir on every host
// so the signing key is shared (or accept per-host keys, which means
// manifests verify only on the host that signed them - v0.2 work).
func loadOrCreateEvidenceKey(path string) (*ecdsa.PrivateKey, string, error) {
	// G304 (CodeQL): sanitize the path. The path is
	// a server-controlled config value (from --data-dir
	// or the default ./var directory), not user input,
	// but CodeQL's taint analysis still flags it. The
	// safeFilePath call satisfies the linter and
	// rejects path-traversal patterns defensively.
	cleanPath, err := safeFilePath(path)
	if err != nil {
		return nil, "", err
	}
	path = cleanPath
	if data, err := os.ReadFile(filepath.Clean(path)); err == nil {
		hexStr := string(data)
		dBytes, err := hex.DecodeString(hexStr)
		if err != nil {
			return nil, "", fmt.Errorf("malformed signing key file %s: %w", path, err)
		}
		if len(dBytes) != 32 {
			return nil, "", fmt.Errorf("malformed signing key file %s: expected 32 bytes, got %d", path, len(dBytes))
		}
		//nolint:staticcheck // SA1019: see migration note in builder.go
		priv := new(ecdsa.PrivateKey)
		priv.Curve = elliptic.P256()
		//nolint:staticcheck // SA1019: priv.D deprecated as of Go 1.26
		priv.D = new(big.Int).SetBytes(dBytes)
		//nolint:staticcheck // SA1019: priv.PublicKey.X/Y deprecated as of Go 1.26
		priv.PublicKey.X, priv.PublicKey.Y = priv.PublicKey.Curve.ScalarBaseMult(dBytes)
		return priv, evidenceKeyID(priv), nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate key: %w", err)
	}
	//nolint:staticcheck // SA1019: key.D.Bytes() is deprecated as of Go 1.26.
	// See the migration note in loadOrCreateEvidenceKey above.
	dBytes := key.D.Bytes()
	hexStr := hex.EncodeToString(dBytes)
	if err := os.WriteFile(filepath.Clean(path), []byte(hexStr), 0o600); err != nil {
		return nil, "", fmt.Errorf("persist key: %w", err)
	}
	return key, evidenceKeyID(key), nil
}

// evidenceKeyID returns a short, stable fingerprint of the signing key.
// Format: "platform-<first12hex>" - the first 6 bytes of SHA-256 over
// the SEC 1 public key encoding. Stable across restarts (same key =
// same keyID) so manifests remain verifiable after a restart.
func evidenceKeyID(key *ecdsa.PrivateKey) string {
	//nolint:staticcheck // SA1019: elliptic.Marshal deprecated since Go 1.21.
	pubBytes := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
	h := sha256.Sum256(pubBytes)
	return "platform-" + hex.EncodeToString(h[:6])
}

// platformEvidenceVersion returns the version string for manifests
// produced by the live platform binary.
func platformEvidenceVersion() string {
	if version == "" {
		return "v3.3.0-platform"
	}
	return version
}
