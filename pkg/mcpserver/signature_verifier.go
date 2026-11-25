// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - ECDSA P-256 Signature Verification (Guard 0)
// =========================================================================
//
// Ported from standalone aegisgate-mcp/auth.go. Provides cryptographic
// request signing and verification using ECDSA P-256 (NIST P-256).
//
// Design:
//   - Clients sign the canonical JSON of their request (with KeyID and
//     Signature fields zeroed) using their ECDSA P-256 private key.
//   - The signature is hex-encoded and sent in the Signature field.
//   - The KeyID identifies which trusted public key the server should use.
//   - The server verifies the signature against the canonical form.
//
// Threat model:
//   - Prevents request tampering in transit (MITM cannot modify signed body)
//   - Prevents forgery (attacker cannot produce valid signature without key)
//   - Non-repudiation: signed requests are cryptographically attributable
//
// Interoperability:
//   - Unsigned requests (no KeyID/Signature) pass through unchecked.
//     Authentication and authorization are handled by other guards.
//   - This allows mixed environments (some clients sign, some don't).
//   - When RequireSignatures is true, unsigned requests are rejected.
//
// =========================================================================

package mcpserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// ErrUnsignedRequest is returned when strict mode is active and the request
// carries no signature. Sentinel so guards can classify without matching text.
var ErrUnsignedRequest = errors.New("unsigned request rejected")

// p256Curve returns the P-256 curve. Centralised so that if we migrate
// to crypto/ecdh entirely we only change one place.
var p256Curve = elliptic.P256()

// SignatureVerifier verifies MCP message signatures using ECDSA P-256.
type SignatureVerifier struct {
	mu            sync.RWMutex
	trustedKeys   map[string][]byte // keyID → SEC 1 uncompressed public key bytes
	enabled       bool
	requireSigned bool // if true, reject unsigned requests
	totalChecked  int64
	totalVerified int64
	totalRejected int64
	totalUnsigned int64
}

// NewSignatureVerifier creates a new signature verifier, enabled by default.
func NewSignatureVerifier() *SignatureVerifier {
	return &SignatureVerifier{
		trustedKeys:   make(map[string][]byte),
		enabled:       true,
		requireSigned: false, // opt-in strict mode
	}
}

// AddTrustedKey adds a trusted public key for signature verification.
// pubKeySEC1 should be the SEC 1 uncompressed encoding (0x04 || X || Y)
// as produced by elliptic.Marshal for P-256.
func (v *SignatureVerifier) AddTrustedKey(keyID string, pubKeySEC1 []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.trustedKeys[keyID] = pubKeySEC1
}

// RemoveTrustedKey removes a trusted key.
func (v *SignatureVerifier) RemoveTrustedKey(keyID string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.trustedKeys, keyID)
}

// SetRequireSigned enables strict mode: all requests must carry a valid
// signature from a trusted key. Unsigned requests will be rejected.
func (v *SignatureVerifier) SetRequireSigned(require bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.requireSigned = require
}

// RequireSigned returns whether strict mode is active.
func (v *SignatureVerifier) RequireSigned() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.requireSigned
}

// Enabled returns whether signature verification is active.
func (v *SignatureVerifier) Enabled() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.enabled
}

// SetEnabled enables or disables signature verification.
func (v *SignatureVerifier) SetEnabled(enabled bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.enabled = enabled
}

// TrustedKeyCount returns the number of trusted keys.
func (v *SignatureVerifier) TrustedKeyCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.trustedKeys)
}

// SignatureVerifierStats holds runtime statistics.
type SignatureVerifierStats struct {
	Enabled       bool  `json:"enabled"`
	RequireSigned bool  `json:"require_signed"`
	TrustedKeys   int   `json:"trusted_keys"`
	TotalChecked  int64 `json:"total_checked"`
	TotalVerified int64 `json:"total_verified"`
	TotalRejected int64 `json:"total_rejected"`
	TotalUnsigned int64 `json:"total_unsigned"`
}

// Stats returns a snapshot of signature verification statistics.
func (v *SignatureVerifier) Stats() SignatureVerifierStats {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return SignatureVerifierStats{
		Enabled:       v.enabled,
		RequireSigned: v.requireSigned,
		TrustedKeys:   len(v.trustedKeys),
		TotalChecked:  v.totalChecked,
		TotalVerified: v.totalVerified,
		TotalRejected: v.totalRejected,
		TotalUnsigned: v.totalUnsigned,
	}
}

// VerifyRequest verifies the ECDSA P-256 signature on an MCP request.
// The signature covers the canonical JSON of the request with the
// Signature and KeyID fields zeroed out. This prevents tampering with
// the request body after signing.
//
// Behaviour:
//   - If verification is disabled, returns nil immediately.
//   - If no KeyID/Signature is present:
//   - If RequireSigned is true, returns an error (unsigned rejected).
//   - Otherwise, returns nil (interop with unsigned clients).
//   - If KeyID is unknown, returns an error.
//   - If signature is invalid or malformed, returns an error.
//   - If signature is valid, returns nil.
func (v *SignatureVerifier) VerifyRequest(req *mcp.JSONRPCRequest, connAddr net.Addr) error {
	if v == nil {
		return nil
	}
	if !v.Enabled() {
		return nil
	}

	v.mu.Lock()
	v.totalChecked++
	v.mu.Unlock()

	if req.KeyID == "" || req.Signature == "" {
		// No signature present
		v.mu.Lock()
		v.totalUnsigned++
		requireSigned := v.requireSigned
		v.mu.Unlock()

		if requireSigned {
			slog.Warn("unsigned request rejected (strict mode)",
				"method", req.Method, "connAddr", connAddr)
			return fmt.Errorf("%w: signature required", ErrUnsignedRequest)
		}
		// Skip verification — auth/access control handled elsewhere
		return nil
	}

	v.mu.RLock()
	pubKeyBytes, ok := v.trustedKeys[req.KeyID]
	v.mu.RUnlock()
	if !ok {
		v.mu.Lock()
		v.totalRejected++
		v.mu.Unlock()
		slog.Warn("signature verification failed: unknown key",
			"keyId", req.KeyID, "connAddr", connAddr)
		return fmt.Errorf("unknown signing key: %s", req.KeyID)
	}

	pubKey, err := publicKeyFromSEC1(pubKeyBytes)
	if err != nil {
		v.mu.Lock()
		v.totalRejected++
		v.mu.Unlock()
		return fmt.Errorf("invalid trusted key %s: %w", req.KeyID, err)
	}

	sigBytes, err := hex.DecodeString(req.Signature)
	if err != nil {
		v.mu.Lock()
		v.totalRejected++
		v.mu.Unlock()
		slog.Warn("signature verification failed: invalid hex",
			"keyId", req.KeyID, "connAddr", connAddr)
		return fmt.Errorf("invalid signature encoding: %w", err)
	}

	canonical, err := canonicalRequestForSigning(req)
	if err != nil {
		v.mu.Lock()
		v.totalRejected++
		v.mu.Unlock()
		return fmt.Errorf("canonicalize request: %w", err)
	}
	hash := sha256.Sum256(canonical)

	if !ecdsa.VerifyASN1(pubKey, hash[:], sigBytes) {
		v.mu.Lock()
		v.totalRejected++
		v.mu.Unlock()
		slog.Warn("signature verification failed: invalid signature",
			"keyId", req.KeyID, "connAddr", connAddr,
			"method", req.Method)
		return fmt.Errorf("signature verification failed for key %s", req.KeyID)
	}

	v.mu.Lock()
	v.totalVerified++
	v.mu.Unlock()

	slog.Info("signature verified",
		"keyId", req.KeyID, "method", req.Method, "connAddr", connAddr)
	return nil
}

// ============================================================
// Signing helpers (ECDSA P-256)
// ============================================================

// publicKeyFromSEC1 decodes an SEC 1 uncompressed ECDSA public key
// (the format produced by elliptic.Marshal for P-256). Returns the
// *ecdsa.PublicKey or an error if the bytes are malformed.
func publicKeyFromSEC1(sec1 []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.Unmarshal(p256Curve, sec1)
	if x == nil {
		return nil, fmt.Errorf("invalid SEC 1 bytes for P-256")
	}
	return &ecdsa.PublicKey{Curve: p256Curve, X: x, Y: y}, nil
}

// canonicalRequestForSigning produces a canonical JSON representation
// of the request with the Signature and KeyID fields zeroed out. This
// is the byte sequence that the client must sign and the server must
// verify. The canonical form ensures that semantically identical
// requests produce identical signatures regardless of key ordering
// or whitespace in the original JSON.
func canonicalRequestForSigning(req *mcp.JSONRPCRequest) ([]byte, error) {
	// Make a shallow copy with signature fields zeroed
	signed := *req
	signed.KeyID = ""
	signed.Signature = ""

	// Marshal with sorted keys for canonical form
	data, err := json.Marshal(signed)
	if err != nil {
		return nil, err
	}

	// Re-marshal through a generic decode/encode to normalize
	// any nested key ordering in Params
	var generic interface{}
	if err := json.Unmarshal(data, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}

// SignRequest signs a JSONRPCRequest with an ECDSA P-256 private key.
// This is the client-side helper that produces the KeyID and Signature
// fields. The server uses VerifyRequest to check them.
//
// keyID identifies the key pair to the server (must match a trusted key).
// privKey is the ECDSA P-256 private key.
//
// The signature covers canonicalRequestForSigning(req) hashed with
// SHA-256, and is encoded as ASN.1 DER (the format ecdsa.VerifyASN1
// expects). The Signature field on the request is set to the hex-
// encoded signature, and KeyID is set to keyID.
func SignRequest(req *mcp.JSONRPCRequest, keyID string, privKey *ecdsa.PrivateKey) error {
	if keyID == "" {
		return fmt.Errorf("keyID is required")
	}
	if privKey == nil {
		return fmt.Errorf("private key is required")
	}
	if privKey.Curve != p256Curve {
		return fmt.Errorf("private key must be P-256, got %s", privKey.Curve.Params().Name)
	}

	// Zero signature fields before canonicalizing
	req.KeyID = ""
	req.Signature = ""

	canonical, err := canonicalRequestForSigning(req)
	if err != nil {
		return fmt.Errorf("canonicalize: %w", err)
	}
	hash := sha256.Sum256(canonical)

	sig, err := ecdsa.SignASN1(rand.Reader, privKey, hash[:])
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}

	req.KeyID = keyID
	req.Signature = hex.EncodeToString(sig)
	return nil
}

// stringAddr is a simple net.Addr implementation that wraps a string.
// Used for passing client addresses to VerifyRequest for logging.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }
