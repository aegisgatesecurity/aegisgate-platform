// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — fail-closed trusted-proxy client-IP extraction
// =========================================================================
//
// P0 flag closure (XFF SPOOFABILITY, founder GO 2026-12-12).
//
// getClientIP previously honored X-Forwarded-For / X-Real-IP
// UNCONDITIONALLY, so ANY direct client could forge a false source
// identity — a free false-identity primitive for the per-source
// behavioral counters (and every other identity-keyed surface in the
// proxy). The design doc's remediation is "trusted proxies only"
// (BEHAVIORAL-DETECTION-DESIGN §2.1: "spoofable client-IP headers only
// honored from trusted proxies").
//
// FAIL-CLOSED DEFAULT: TrustedProxies defaults to EMPTY, which means
// NO forwarded header is ever honored — identity is the TCP RemoteAddr
// only (not spoofable without compromising the network path).
// Deployments behind an LB/CDN that need XFF-derived identity MUST now
// configure Options.TrustedProxies (CIDRs or single IPs).
//
// When the direct TCP peer matches a trusted entry, X-Forwarded-For is
// resolved with the standard chained-XFF algorithm: walk the chain
// right-to-left, skip addresses owned by trusted proxies, stop at the
// first untrusted address — that is the client the outermost trusted
// hop received the request from. X-Real-IP is honored under the same
// trust gate (XFF takes precedence).
//
// Malformed XFF entries or an all-trusted chain fall back to
// RemoteAddr — never to an attacker-influenced value.
// =========================================================================

package proxy

import (
	"net"
	"net/http"
	"strings"
)

// trustedProxyList is the parsed set of trusted proxy CIDRs.
type trustedProxyList []*net.IPNet

// parseTrustedProxies converts config entries (CIDR or bare IP) into
// networks. Bare IPs become /32 (v4) or /128 (v6). Invalid entries are
// skipped fail-closed: an unparseable spec never widens trust.
func parseTrustedProxies(specs []string) trustedProxyList {
	if len(specs) == 0 {
		return nil
	}
	var out trustedProxyList
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if !strings.Contains(spec, "/") {
			if ip := net.ParseIP(spec); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if _, ipnet, err := net.ParseCIDR(spec); err == nil {
			out = append(out, ipnet)
		}
	}
	return out
}

// contains reports whether ip falls inside any trusted network.
func (tp trustedProxyList) contains(ip net.IP) bool {
	for _, n := range tp {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// remoteAddrIP extracts the host of r.RemoteAddr (the only identity the
// peer cannot forge).
func remoteAddrIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// clientIPFromTrusted resolves the request source identity under the
// trusted-proxy gate. tp empty (the default) → RemoteAddr only.
func clientIPFromTrusted(r *http.Request, tp trustedProxyList) string {
	ip, _ := clientIPFromTrustedResolved(r, tp)
	return ip
}

// clientIPFromTrustedResolved is clientIPFromTrusted with an
// observability return: fullyTrustedChain is true when the chained-XFF
// walk resolved via the ALL-TRUSTED fallback — every hop in the chain
// matched the configured trusted list, so the LEFTMOST (proxy-supplied)
// entry was taken. That is correct semantics for a fully-vouched chain
// (the origin the chain records, per RFC forwarding convention), but a
// request that NEVER takes any other exit means the operator's
// trusted_proxies list is wider than their actual trust topology — the
// XFF fully-trusted-chain counter (Proxy.xffFullyTrustedChains, stats
// field xff_fully_trusted_chains) makes that drift operator-visible.
func clientIPFromTrustedResolved(r *http.Request, tp trustedProxyList) (ip string, fullyTrustedChain bool) {
	if len(tp) == 0 {
		return remoteAddrIP(r), false
	}

	peer := remoteAddrIP(r)
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !tp.contains(peerIP) {
		// Direct peer is not a configured proxy: ignore every
		// forwarded header (they are attacker-controlled here).
		return peer, false
	}

	// Peer is trusted: apply the chained-XFF algorithm.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		entries := strings.Split(xff, ",")
		// Rightmost-untrusted-hop: walk right-to-left, skip
		// trusted addresses, stop at the first untrusted one.
		allTrusted := true
		for i := len(entries) - 1; i >= 0; i-- {
			entry := strings.TrimSpace(entries[i])
			ip := net.ParseIP(entry)
			if ip == nil {
				// Malformed entry: fail closed to RemoteAddr —
				// never trust a value we cannot parse.
				return peer, false
			}
			if tp.contains(ip) {
				continue
			}
			allTrusted = false
			return entry, false
		}
		if allTrusted && len(entries) > 0 {
			// Every hop is a trusted proxy (e.g. internal health
			// checks fronted by the LB). The leftmost entry is the
			// origin the chain records; it is still proxy-supplied,
			// but every hop vouches for it.
			leftmost := strings.TrimSpace(entries[0])
			if net.ParseIP(leftmost) != nil {
				return leftmost, true
			}
		}
		// Empty after trimming: fall through.
	}

	// X-Real-IP under the same trust gate (nginx-style front).
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil {
			return xri, false
		}
	}

	return peer, false
}
