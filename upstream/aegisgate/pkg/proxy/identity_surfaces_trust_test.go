// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — trust-gated identity surfaces tests
// =========================================================================
//
// Identity-surface closure (founder GO 2026-12-12): the two secondary
// identity surfaces that previously used the bare RemoteAddr-only
// getClientIP — ExtractConversationID's IP fallback (multi-turn session
// keying) and MLMiddleware's logAnomalies — now resolve through the
// fail-closed trusted-proxy gate (Proxy.clientIP / clientIPFromTrusted).
//
// Three assertions per surface:
//
//   1. TRUSTED LB: with Options.TrustedProxies configured and the
//      direct peer inside it, the surface keys on the REAL client
//      (chained-XFF rightmost-untrusted-hop), not the LB address.
//   2. FAIL-CLOSED DEFAULT: with TrustedProxies unconfigured, the
//      surface falls back to the TCP RemoteAddr (the LB address behind
//      an unconfigured LB — safe, never attacker-controlled).
//   3. SPOOFABILITY: a forged X-Forwarded-For from a direct
//      (unconfigured / untrusted) connection is NOT honored.
//
// The MLMiddleware half lives in ml_identity_trust_test.go (aegisgate_ml
// build tag, same package).
// =========================================================================

package proxy

import (
	"strings"
	"testing"
)

// TestConversationID_TrustedLBKeysRealClient: behind a configured
// trusted LB, the session identity's IP fallback is the REAL client
// extracted from XFF — multi-turn sessions no longer collapse every
// LB-fronted client into one "10.x|ua" session.
func TestConversationID_TrustedLBKeysRealClient(t *testing.T) {
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})

	// No conversation/request/auth headers → IP fallback.
	r := ipReq("10.1.2.3", "203.0.113.7", "")
	r.Header.Del("User-Agent")

	if got := p.conversationID(r); got != "203.0.113.7|unknown" {
		t.Errorf("conversationID = %q, want real client 203.0.113.7|unknown behind trusted LB", got)
	}

	// Multi-hop chain: rightmost untrusted hop is the client.
	r2 := ipReq("10.1.2.3", "203.0.113.7, 10.9.9.9", "")
	r2.Header.Del("User-Agent")
	if got := p.conversationID(r2); got != "203.0.113.7|unknown" {
		t.Errorf("conversationID = %q, want chained-XFF client 203.0.113.7|unknown", got)
	}

	// Header precedence is unchanged: an explicit conversation ID still
	// wins over every identity fallback.
	r3 := ipReq("10.1.2.3", "203.0.113.7", "")
	r3.Header.Set("X-Conversation-ID", "sess-123")
	if got := p.conversationID(r3); got != "sess-123" {
		t.Errorf("conversationID = %q, want explicit header sess-123", got)
	}
}

// TestConversationID_FailClosedDefault: unconfigured trust list → the
// IP fallback is the RemoteAddr only; forged headers never honored.
func TestConversationID_FailClosedDefault(t *testing.T) {
	p := New(&Options{Upstream: "http://127.0.0.1:1"})

	r := ipReq("198.51.100.9", "1.2.3.4, 5.6.7.8", "9.9.9.9")
	r.Header.Del("User-Agent")
	if got := p.conversationID(r); got != "198.51.100.9|unknown" {
		t.Errorf("conversationID = %q, want RemoteAddr 198.51.100.9|unknown (fail-closed)", got)
	}

	// The exported no-trust-context entry point stays fail-closed too.
	if got := ExtractConversationID(r); got != "198.51.100.9|unknown" {
		t.Errorf("ExtractConversationID = %q, want RemoteAddr 198.51.100.9|unknown (fail-closed)", got)
	}
}

// TestConversationID_SpoofedXFFNotHonored: even WITH trust configured,
// a direct connection from outside the trusted list cannot forge an
// identity on either entry point — the pinned spoofability regression.
func TestConversationID_SpoofedXFFNotHonored(t *testing.T) {
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})

	for name, got := range map[string]string{
		"proxy method":  p.conversationID(ipReq("203.0.113.50", "10.5.5.5", "10.6.6.6")),
		"bare exported": ExtractConversationID(ipReq("203.0.113.51", "10.5.5.5", "10.6.6.6")),
	} {
		if !strings.HasPrefix(got, "203.0.113.5") {
			t.Errorf("%s: conversationID = %q, want RemoteAddr-based key (forged XFF ignored)", name, got)
		}
		if strings.Contains(got, "10.5.5.5") || strings.Contains(got, "10.6.6.6") {
			t.Errorf("%s: conversationID = %q leaks forged forwarded value", name, got)
		}
	}
}
