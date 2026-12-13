// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — XFF fully-trusted-chain counter tests
// =========================================================================
//
// XFF observability (founder GO 2026-12-12, follow-up to 11ad0f77).
//
// When the chained-XFF walk resolves via the ALL-TRUSTED fallback —
// every hop in the chain matched Options.TrustedProxies, so the
// LEFTMOST (proxy-supplied) entry was honored — Proxy.xffFullyTrustedChains
// increments. That resolution is CORRECT for a fully-vouched internal
// chain, but a counter that only ever rises means the operator's
// trusted_proxies list is wider than their actual trust topology.
//
// Three assertions:
//
//   1. ALL-TRUSTED chain: leftmost taken AND the counter increments.
//   2. NORMAL mixed chain (trusted hops + an untrusted client hop):
//      rightmost-untrusted-hop taken, counter does NOT increment.
//   3. UNTRUSTED/DIRECT peers (and the fail-closed default) NEVER
//      increment — a forged all-trusted-looking chain from outside
//      the trust boundary is ignored entirely.
//
// Plus the stats-surface exposure (GetStats()["xff_fully_trusted_chains"]).
// =========================================================================

//go:build !integration
// +build !integration

package proxy

import (
	"testing"
)

// TestXFFFullyTrustedCounter_AllTrustedChainIncrements: a chain whose
// every entry is trusted resolves to the leftmost entry (the origin the
// chain records) and increments the counter once per resolution.
func TestXFFFullyTrustedCounter_AllTrustedChainIncrements(t *testing.T) {
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})

	// Single-hop all-trusted chain.
	r := ipReq("10.1.2.3", "10.9.9.9", "")
	if got := p.clientIP(r); got != "10.9.9.9" {
		t.Errorf("clientIP = %q, want leftmost all-trusted entry 10.9.9.9", got)
	}

	// Multi-hop all-trusted chain: leftmost is the recorded origin.
	r2 := ipReq("10.1.2.3", "10.2.3.4, 10.3.4.5, 10.9.9.9", "")
	if got := p.clientIP(r2); got != "10.2.3.4" {
		t.Errorf("clientIP = %q, want leftmost all-trusted entry 10.2.3.4", got)
	}

	if got := p.xffFullyTrustedChains.Load(); got != 2 {
		t.Errorf("xffFullyTrustedChains = %d, want 2 (one per all-trusted resolution)", got)
	}
}

// TestXFFFullyTrustedCounter_MixedChainDoesNotIncrement: the normal
// LB topology — trusted proxies fronting an untrusted client hop —
// takes the rightmost-untrusted-hop exit, never the fallback.
func TestXFFFullyTrustedCounter_MixedChainDoesNotIncrement(t *testing.T) {
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})

	// Real client between trusted hops.
	r := ipReq("10.1.2.3", "203.0.113.7, 10.9.9.9", "")
	if got := p.clientIP(r); got != "203.0.113.7" {
		t.Errorf("clientIP = %q, want rightmost untrusted hop 203.0.113.7", got)
	}

	// X-Real-IP from a trusted front: honored, but not the fallback.
	r2 := ipReq("10.1.2.3", "", "203.0.113.99")
	if got := p.clientIP(r2); got != "203.0.113.99" {
		t.Errorf("clientIP = %q, want X-Real-IP 203.0.113.99", got)
	}

	if got := p.xffFullyTrustedChains.Load(); got != 0 {
		t.Errorf("xffFullyTrustedChains = %d, want 0 (no all-trusted resolution)", got)
	}
}

// TestXFFFullyTrustedCounter_UntrustedDirectNeverIncrements: a direct
// peer outside the trust boundary cannot manufacture a counter hit —
// its forged all-trusted-looking chain is ignored entirely — and the
// fail-closed default (unconfigured trust list) never honors forwarded
// headers at all.
func TestXFFFullyTrustedCounter_UntrustedDirectNeverIncrements(t *testing.T) {
	// Untrusted direct peer, all-trusted-looking forged chain.
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})
	r := ipReq("203.0.113.50", "10.5.5.5, 10.6.6.6", "")
	if got := p.clientIP(r); got != "203.0.113.50" {
		t.Errorf("clientIP = %q, want RemoteAddr 203.0.113.50 (forged chain ignored)", got)
	}

	// Malformed entry mid-chain from a trusted peer: fail-closed exit,
	// not the fallback.
	r2 := ipReq("10.1.2.3", "10.5.5.5, not-an-ip", "")
	if got := p.clientIP(r2); got != "10.1.2.3" {
		t.Errorf("clientIP = %q, want RemoteAddr 10.1.2.3 (malformed chain fails closed)", got)
	}

	// Fail-closed default: unconfigured trust list never honors XFF.
	pDefault := New(&Options{Upstream: "http://127.0.0.1:1"})
	r3 := ipReq("198.51.100.9", "10.5.5.5, 10.6.6.6", "")
	if got := pDefault.clientIP(r3); got != "198.51.100.9" {
		t.Errorf("clientIP = %q, want RemoteAddr 198.51.100.9 (fail-closed default)", got)
	}

	if got := p.xffFullyTrustedChains.Load(); got != 0 {
		t.Errorf("xffFullyTrustedChains = %d, want 0 (untrusted/direct never increments)", got)
	}
	if got := pDefault.xffFullyTrustedChains.Load(); got != 0 {
		t.Errorf("default proxy xffFullyTrustedChains = %d, want 0", got)
	}
}

// TestXFFFullyTrustedCounter_StatsSurfaceExposure: the counter is
// operator-visible on the proxy stats surface under the field name
// xff_fully_trusted_chains.
func TestXFFFullyTrustedCounter_StatsSurfaceExposure(t *testing.T) {
	p := New(&Options{
		Upstream:       "http://127.0.0.1:1",
		TrustedProxies: []string{"10.0.0.0/8"},
	})

	p.clientIP(ipReq("10.1.2.3", "10.9.9.9", ""))              // all-trusted: 1
	p.clientIP(ipReq("10.1.2.3", "203.0.113.7, 10.9.9.9", "")) // mixed: no hit

	stats := p.GetStats()
	got, ok := stats["xff_fully_trusted_chains"]
	if !ok {
		t.Fatal("GetStats() has no xff_fully_trusted_chains field")
	}
	if count, ok := got.(int64); !ok || count != 1 {
		t.Errorf("stats[xff_fully_trusted_chains] = %v (type %T), want int64 1", got, got)
	}
}
