// SPDX-License-Identifier: Apache-2.0
// Signature verifier tests — ECDSA P-256 signing and verification.
// Ported from standalone aegisgate-mcp/signature_test.go, adapted for Platform.

package mcpserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// generateTestKey generates an ECDSA P-256 key pair for testing.
func generateTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return key
}

// publicKeyToSEC1 encodes a P-256 public key as SEC 1 uncompressed bytes.
func publicKeyToSEC1(pub *ecdsa.PublicKey) []byte {
	return elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
}

// --- SignatureVerifier basics ---

func TestSignatureVerifier_AddTrustedKey(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("key-1", pubBytes)
	if v.TrustedKeyCount() != 1 {
		t.Errorf("TrustedKeyCount = %d, want 1", v.TrustedKeyCount())
	}
}

func TestSignatureVerifier_RemoveTrustedKey(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("key-1", pubBytes)
	v.RemoveTrustedKey("key-1")
	if v.TrustedKeyCount() != 0 {
		t.Errorf("TrustedKeyCount = %d, want 0 after removal", v.TrustedKeyCount())
	}
}

func TestSignatureVerifier_EnabledDefault(t *testing.T) {
	v := NewSignatureVerifier()
	if !v.Enabled() {
		t.Error("should be enabled by default")
	}
}

func TestSignatureVerifier_SetEnabled(t *testing.T) {
	v := NewSignatureVerifier()
	v.SetEnabled(false)
	if v.Enabled() {
		t.Error("should be disabled after SetEnabled(false)")
	}
	v.SetEnabled(true)
	if !v.Enabled() {
		t.Error("should be enabled after SetEnabled(true)")
	}
}

func TestSignatureVerifier_RequireSignedDefault(t *testing.T) {
	v := NewSignatureVerifier()
	if v.RequireSigned() {
		t.Error("requireSigned should be false by default")
	}
}

func TestSignatureVerifier_SetRequireSigned(t *testing.T) {
	v := NewSignatureVerifier()
	v.SetRequireSigned(true)
	if !v.RequireSigned() {
		t.Error("requireSigned should be true after SetRequireSigned(true)")
	}
}

// --- VerifyRequest: valid signatures ---

func TestSignatureVerifier_VerifyValidSignature(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("test-key", pubBytes)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "tools/call",
		Params:  []byte(`{"name":"get_uptime"}`),
		ID:      1,
	}

	if err := SignRequest(req, "test-key", privKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	if err := v.VerifyRequest(req, addr); err != nil {
		t.Errorf("VerifyRequest failed: %v", err)
	}
}

func TestSignatureVerifier_VerifyValidSignatureWithNilAddr(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("test-key", pubBytes)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
	}

	if err := SignRequest(req, "test-key", privKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	if err := v.VerifyRequest(req, nil); err != nil {
		t.Errorf("VerifyRequest with nil addr failed: %v", err)
	}
}

// --- VerifyRequest: invalid signatures ---

func TestSignatureVerifier_VerifyInvalidSignature_TamperedParams(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("test-key", pubBytes)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "tools/call",
		Params:  []byte(`{"name":"get_uptime"}`),
		ID:      1,
	}

	SignRequest(req, "test-key", privKey)

	// Tamper with the request after signing
	req.Params = []byte(`{"name":"shell_command"}`)

	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	err := v.VerifyRequest(req, addr)
	if err == nil {
		t.Error("VerifyRequest should fail for tampered request")
	}
}

func TestSignatureVerifier_VerifyInvalidSignature_TamperedMethod(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("test-key", pubBytes)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
	}

	SignRequest(req, "test-key", privKey)

	// Tamper with method after signing
	req.Method = "tools/call"

	err := v.VerifyRequest(req, nil)
	if err == nil {
		t.Error("VerifyRequest should fail for tampered method")
	}
}

func TestSignatureVerifier_UnknownKeyID(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
	}
	SignRequest(req, "unknown-key", privKey)

	err := v.VerifyRequest(req, nil)
	if err == nil {
		t.Error("should fail for unknown key ID")
	}
	if !strings.Contains(err.Error(), "unknown signing key") {
		t.Errorf("error should mention 'unknown signing key': %s", err.Error())
	}
}

func TestSignatureVerifier_NoSignature_AllowedByDefault(t *testing.T) {
	v := NewSignatureVerifier()
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
		// No KeyID, no Signature
	}
	if err := v.VerifyRequest(req, nil); err != nil {
		t.Errorf("should pass for unsigned request (default): %v", err)
	}
}

func TestSignatureVerifier_NoSignature_RejectedInStrictMode(t *testing.T) {
	v := NewSignatureVerifier()
	v.SetRequireSigned(true)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
	}
	err := v.VerifyRequest(req, nil)
	if err == nil {
		t.Error("should fail for unsigned request in strict mode")
	}
	if !strings.Contains(err.Error(), "unsigned request") {
		t.Errorf("error should mention 'unsigned request': %s", err.Error())
	}
}

func TestSignatureVerifier_Disabled(t *testing.T) {
	v := NewSignatureVerifier()
	v.SetEnabled(false)

	req := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "ping",
		ID:        1,
		KeyID:     "some-key",
		Signature: "deadbeef",
	}
	if err := v.VerifyRequest(req, nil); err != nil {
		t.Errorf("disabled verifier should not check: %v", err)
	}
}

func TestSignatureVerifier_InvalidHexSignature(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("test-key", pubBytes)

	req := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "ping",
		ID:        1,
		KeyID:     "test-key",
		Signature: "not-valid-hex!!!",
	}
	err := v.VerifyRequest(req, nil)
	if err == nil {
		t.Error("should fail for invalid hex signature")
	}
	if !strings.Contains(err.Error(), "invalid signature encoding") {
		t.Errorf("error should mention encoding: %s", err.Error())
	}
}

func TestSignatureVerifier_InvalidTrustedKey(t *testing.T) {
	v := NewSignatureVerifier()
	v.AddTrustedKey("bad-key", []byte{0x01, 0x02, 0x03})

	req := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "ping",
		ID:        1,
		KeyID:     "bad-key",
		Signature: "00",
	}
	err := v.VerifyRequest(req, nil)
	if err == nil {
		t.Error("should fail for invalid trusted key")
	}
	if !strings.Contains(err.Error(), "invalid trusted key") {
		t.Errorf("error should mention invalid trusted key: %s", err.Error())
	}
}

func TestSignatureVerifier_NilReceiver(t *testing.T) {
	var v *SignatureVerifier
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "ping",
		ID:      1,
	}
	if err := v.VerifyRequest(req, nil); err != nil {
		t.Errorf("nil receiver should not error: %v", err)
	}
}

// --- SignRequest ---

func TestSignRequest_EmptyKeyID(t *testing.T) {
	privKey := generateTestKey(t)
	req := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1}
	err := SignRequest(req, "", privKey)
	if err == nil {
		t.Error("should fail for empty keyID")
	}
}

func TestSignRequest_NilPrivateKey(t *testing.T) {
	req := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1}
	err := SignRequest(req, "key-1", nil)
	if err == nil {
		t.Error("should fail for nil private key")
	}
}

func TestSignRequest_WrongCurve(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P-384: %v", err)
	}
	req := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1}
	err = SignRequest(req, "key-1", privKey)
	if err == nil {
		t.Error("should fail for non-P-256 key")
	}
}

func TestSignRequest_SetsFields(t *testing.T) {
	privKey := generateTestKey(t)
	req := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1}
	if err := SignRequest(req, "my-key", privKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if req.KeyID != "my-key" {
		t.Errorf("KeyID = %s, want 'my-key'", req.KeyID)
	}
	if req.Signature == "" {
		t.Error("Signature should be set")
	}
	if _, err := hex.DecodeString(req.Signature); err != nil {
		t.Errorf("Signature is not valid hex: %v", err)
	}
}

// --- publicKeyFromSEC1 ---

func TestPublicKeyFromSEC1_Valid(t *testing.T) {
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	pub, err := publicKeyFromSEC1(pubBytes)
	if err != nil {
		t.Fatalf("publicKeyFromSEC1: %v", err)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("curve = %v, want P-256", pub.Curve)
	}
}

func TestPublicKeyFromSEC1_Invalid(t *testing.T) {
	_, err := publicKeyFromSEC1([]byte{0x00, 0x01})
	if err == nil {
		t.Error("should fail for invalid SEC 1 bytes")
	}
}

// --- canonicalRequestForSigning ---

func TestCanonicalRequestForSigning_ZeroesSignatureFields(t *testing.T) {
	req1 := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "ping",
		ID:        1,
		KeyID:     "key-1",
		Signature: "abc",
	}
	req2 := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "ping",
		ID:        1,
		KeyID:     "different-key",
		Signature: "different-sig",
	}

	c1, _ := canonicalRequestForSigning(req1)
	c2, _ := canonicalRequestForSigning(req2)

	if string(c1) != string(c2) {
		t.Errorf("canonical forms differ:\n  c1=%s\n  c2=%s", c1, c2)
	}
}

func TestCanonicalRequestForSigning_PreservesParams(t *testing.T) {
	req := &mcp.JSONRPCRequest{
		JSONRPC:   mcp.JSONRPCVersion,
		Method:    "tools/call",
		Params:    []byte(`{"name":"get_uptime","arguments":{"device":"pump01"}}`),
		ID:        42,
		KeyID:     "key-1",
		Signature: "somesig",
	}
	canon, err := canonicalRequestForSigning(req)
	if err != nil {
		t.Fatalf("canonicalRequestForSigning: %v", err)
	}
	if !strings.Contains(string(canon), "get_uptime") {
		t.Errorf("canonical form should preserve params: %s", canon)
	}
	if !strings.Contains(string(canon), "pump01") {
		t.Errorf("canonical form should preserve nested params: %s", canon)
	}
	// Should not contain signature fields
	if strings.Contains(string(canon), "somesig") {
		t.Errorf("canonical form should not contain signature: %s", canon)
	}
}

// --- Stats ---

func TestSignatureVerifier_Stats(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("stats-key", pubBytes)

	// Unsigned request (passes)
	v.VerifyRequest(&mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1,
	}, nil)

	// Signed request (passes)
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion, Method: "tools/call", ID: 2,
		Params: []byte(`{"name":"test"}`),
	}
	SignRequest(req, "stats-key", privKey)
	v.VerifyRequest(req, nil)

	// Unknown key (fails)
	badReq := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 3,
	}
	SignRequest(badReq, "nonexistent", privKey)
	v.VerifyRequest(badReq, nil)

	stats := v.Stats()
	if stats.TotalChecked != 3 {
		t.Errorf("TotalChecked = %d, want 3", stats.TotalChecked)
	}
	if stats.TotalVerified != 1 {
		t.Errorf("TotalVerified = %d, want 1", stats.TotalVerified)
	}
	if stats.TotalRejected != 1 {
		t.Errorf("TotalRejected = %d, want 1", stats.TotalRejected)
	}
	if stats.TotalUnsigned != 1 {
		t.Errorf("TotalUnsigned = %d, want 1", stats.TotalUnsigned)
	}
	if stats.TrustedKeys != 1 {
		t.Errorf("TrustedKeys = %d, want 1", stats.TrustedKeys)
	}
	if !stats.Enabled {
		t.Error("should be enabled")
	}
}

// --- Round trip ---

func TestSignAndVerify_RoundTrip(t *testing.T) {
	v := NewSignatureVerifier()
	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)
	v.AddTrustedKey("roundtrip-key", pubBytes)

	for i := 1; i <= 10; i++ {
		req := &mcp.JSONRPCRequest{
			JSONRPC: mcp.JSONRPCVersion,
			Method:  "tools/call",
			Params:  []byte(fmt.Sprintf(`{"name":"tool_%d","arguments":{"arg":"value_%d"}}`, i, i)),
			ID:      i,
		}
		if err := SignRequest(req, "roundtrip-key", privKey); err != nil {
			t.Fatalf("SignRequest %d: %v", i, err)
		}
		if err := v.VerifyRequest(req, nil); err != nil {
			t.Errorf("VerifyRequest %d: %v", i, err)
		}
	}

	stats := v.Stats()
	if stats.TotalVerified != 10 {
		t.Errorf("TotalVerified = %d, want 10", stats.TotalVerified)
	}
}

func TestSignAndVerify_MultipleKeys(t *testing.T) {
	v := NewSignatureVerifier()

	// Add two trusted keys
	priv1 := generateTestKey(t)
	priv2 := generateTestKey(t)
	v.AddTrustedKey("key-alpha", publicKeyToSEC1(&priv1.PublicKey))
	v.AddTrustedKey("key-beta", publicKeyToSEC1(&priv2.PublicKey))

	// Sign with key-alpha
	req1 := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 1}
	SignRequest(req1, "key-alpha", priv1)
	if err := v.VerifyRequest(req1, nil); err != nil {
		t.Errorf("Verify with key-alpha: %v", err)
	}

	// Sign with key-beta
	req2 := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 2}
	SignRequest(req2, "key-beta", priv2)
	if err := v.VerifyRequest(req2, nil); err != nil {
		t.Errorf("Verify with key-beta: %v", err)
	}

	// Cross-sign: sign with priv1 but claim key-beta
	req3 := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, Method: "ping", ID: 3}
	SignRequest(req3, "key-alpha", priv1)
	req3.KeyID = "key-beta" // swap key ID after signing
	err := v.VerifyRequest(req3, nil)
	if err == nil {
		t.Error("cross-sign should fail (key-alpha sig with key-beta ID)")
	}
}

// --- stringAddr ---

func TestStringAddr(t *testing.T) {
	a := stringAddr("192.168.1.1:12345")
	if a.Network() != "tcp" {
		t.Errorf("Network() = %s, want tcp", a.Network())
	}
	if a.String() != "192.168.1.1:12345" {
		t.Errorf("String() = %s, want 192.168.1.1:12345", a.String())
	}
}

// === GuardrailMiddleware Integration Tests ===

func TestGuardrailMiddleware_SignatureVerification_DisabledByDefault(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	if guard.signatureVerifier != nil {
		t.Error("signature verifier should be nil when SignatureVerification is false")
	}
}

func TestGuardrailMiddleware_SignatureVerification_Enabled(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:               true,
		PlatformTier:          tier.TierCommunity,
		SignatureVerification: true,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	if guard.signatureVerifier == nil {
		t.Fatal("signature verifier should be initialized")
	}
	if !guard.signatureVerifier.Enabled() {
		t.Error("verifier should be enabled")
	}
	if guard.signatureVerifier.RequireSigned() {
		t.Error("requireSigned should be false by default")
	}
}

func TestGuardrailMiddleware_SignatureVerification_RequireSignatures(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:               true,
		PlatformTier:          tier.TierCommunity,
		SignatureVerification: true,
		RequireSignatures:     true,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	if guard.signatureVerifier == nil {
		t.Fatal("signature verifier should be initialized")
	}
	if !guard.signatureVerifier.RequireSigned() {
		t.Error("requireSigned should be true")
	}
}

func TestGuardrailMiddleware_SignatureStats(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:               true,
		PlatformTier:          tier.TierCommunity,
		SignatureVerification: true,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	stats := guard.SignatureVerifierStats()
	if stats == nil {
		t.Fatal("stats should not be nil")
	}
	if !stats.Enabled {
		t.Error("should be enabled in stats")
	}
}

func TestGuardrailMiddleware_SignatureStats_NilWhenDisabled(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
		// SignatureVerification not set
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	stats := guard.SignatureVerifierStats()
	if stats != nil {
		t.Error("stats should be nil when signature verification is not configured")
	}
}

func TestGuardrailMiddleware_AddTrustedSigningKey(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:               true,
		PlatformTier:          tier.TierCommunity,
		SignatureVerification: true,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)

	if !guard.AddTrustedSigningKey("test-key", pubBytes) {
		t.Error("AddTrustedSigningKey should return true when verifier is enabled")
	}

	stats := guard.SignatureVerifierStats()
	if stats.TrustedKeys != 1 {
		t.Errorf("TrustedKeys = %d, want 1", stats.TrustedKeys)
	}
}

func TestGuardrailMiddleware_AddTrustedSigningKey_FailWhenDisabled(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	privKey := generateTestKey(t)
	pubBytes := publicKeyToSEC1(&privKey.PublicKey)

	if guard.AddTrustedSigningKey("test-key", pubBytes) {
		t.Error("AddTrustedSigningKey should return false when verifier is not configured")
	}
}

func TestGuardrailMiddleware_SetSignatureVerifier(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	// Initially nil
	if guard.signatureVerifier != nil {
		t.Fatal("should start nil")
	}

	// Set a verifier
	sv := NewSignatureVerifier()
	guard.SetSignatureVerifier(sv)

	if guard.signatureVerifier != sv {
		t.Error("signatureVerifier should be the one we set")
	}

	// Stats should now work
	stats := guard.SignatureVerifierStats()
	if stats == nil {
		t.Fatal("stats should not be nil after SetSignatureVerifier")
	}
}

func TestGuardrailMiddleware_SignatureStatsInGuardrailStats(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:               true,
		PlatformTier:          tier.TierCommunity,
		SignatureVerification: true,
	}
	guard := NewGuardrailMiddleware(cfg, "test-server")

	privKey := generateTestKey(t)
	guard.AddTrustedSigningKey("stats-key", publicKeyToSEC1(&privKey.PublicKey))

	stats := guard.Stats()
	if !stats.SigVerificationEnabled {
		t.Error("SigVerificationEnabled should be true in GuardrailStats")
	}
	if stats.SigTrustedKeys != 1 {
		t.Errorf("SigTrustedKeys = %d, want 1", stats.SigTrustedKeys)
	}
}
