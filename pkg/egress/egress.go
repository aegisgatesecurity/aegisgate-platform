// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Egress Destination Policy
// =========================================================================
//
// Enforces destination-based egress control for AI agent tool calls.
// Blocks requests to known exfiltration infrastructure and detects
// exfil-shaped patterns in outbound payloads.
//
// Two layers:
//   1. Destination deny list — known exfil endpoints (pastebins, webhook
//      catchers, transfer services, IMDS, raw IPs, .onion domains).
//   2. Content pattern detection — base64 blobs, DNS-exfil patterns,
//      high-entropy strings in outbound args.
//
// Enforcement: block + audit. No "warn" mode for egress — either data
// goes or it doesn't.
//
// =========================================================================

package egress

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// EgressPolicy defines what destinations and patterns are blocked.
type EgressPolicy struct {
	mu         sync.RWMutex
	denyList   map[string]bool // hostname → blocked
	allowList  map[string]bool // hostname → explicitly allowed (overrides deny)
	blockRawIP bool            // block raw IP addresses (no DNS)
	blockOnion bool            // block .onion domains
	// Content pattern thresholds
	maxBase64BlobLen int // max allowed base64 blob length before flagging
	maxSubdomainLen  int // max single subdomain label length (DNS exfil indicator)
}

// EgressResult holds the result of an egress policy check.
type EgressResult struct {
	Allowed     bool
	Blocked     bool
	Reason      string
	Destination string
	Flags       []string
}

// EgressStats holds metrics for the egress policy engine.
type EgressStats struct {
	TotalChecked   int64 `json:"total_checked"`
	TotalBlocked   int64 `json:"total_blocked"`
	DestBlocked    int64 `json:"dest_blocked"`
	PatternBlocked int64 `json:"pattern_blocked"`
}

// DefaultDenyList contains known exfiltration endpoints.
var DefaultDenyList = []string{
	"pastebin.com",
	"hastebin.com",
	"transfer.sh",
	"0x0.st",
	"webhook.site",
	"requestbin.com",
	"hookbin.com",
	"pipedream.com",
	"toptal.com", // toptal.com/developers/postbin
	"bin.gotosc",
	"file.io",
	"0bin.net",
	"zerobin.net",
	"privatebin.net",
	"dpaste.org",
	"dpaste.com",
	"paste.debian.net",
	"paste.ubuntu.com",
	"ix.io",
	"sprunge.us",
	"bpaste.net",
	"paste2.org",
	"paste.ee",
	"slexy.org",
	"snipplr.com",
	"rentry.co",
	"rentry.org",
	"catbox.moe",
	"ufile.io",
	"send-anywhere.com",
	"wetransfer.com",
	"gofile.io",
	"tmpfiles.org",
	"temp.sh",
	"discord.com", // discord webhook exfil
	"discordapp.com",
}

// DefaultPolicy returns an egress policy with sensible defaults.
func DefaultPolicy() *EgressPolicy {
	p := &EgressPolicy{
		denyList:         make(map[string]bool),
		allowList:        make(map[string]bool),
		blockRawIP:       true,
		blockOnion:       true,
		maxBase64BlobLen: 200,
		maxSubdomainLen:  63, // DNS max label length; exfil uses very long labels
	}
	for _, h := range DefaultDenyList {
		p.denyList[h] = true
	}
	return p
}

// AddDeny adds a hostname to the deny list.
func (p *EgressPolicy) AddDeny(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denyList[normalizeHost(host)] = true
}

// AddAllow adds a hostname to the allow list (overrides deny).
func (p *EgressPolicy) AddAllow(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allowList[normalizeHost(host)] = true
}

// RemoveDeny removes a hostname from the deny list.
func (p *EgressPolicy) RemoveDeny(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.denyList, normalizeHost(host))
}

// EgressChecker checks tool calls against the egress policy.
type EgressChecker struct {
	policy *EgressPolicy
	stats  EgressStats
	dyn    dynamicDeny
}

// NewEgressChecker creates a checker from the given policy.
func NewEgressChecker(policy *EgressPolicy) *EgressChecker {
	if policy == nil {
		policy = DefaultPolicy()
	}
	return &EgressChecker{policy: policy}
}

// CheckDestination evaluates whether a destination URL is allowed.
func (e *EgressChecker) CheckDestination(destURL string) EgressResult {
	atomic.AddInt64(&e.stats.TotalChecked, 1)

	result := EgressResult{
		Destination: destURL,
		Allowed:     true,
	}

	// Parse the URL
	parsed, err := url.Parse(destURL)
	if err != nil {
		// Can't parse — block by default (fail-closed)
		result.Allowed = false
		result.Blocked = true
		result.Reason = "malformed URL"
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	// P0 fix (audit 2026-11-29): a non-HTTP(S) scheme (file://, gopher://,
	// data:, unix://...) previously sailed through the host checks —
	// file:///etc/passwd parses with an EMPTY host, so no deny entry
	// matched. Egress is HTTP(S)-only; everything else is blocked.
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		result.Allowed = false
		result.Blocked = true
		result.Reason = fmt.Sprintf("egress scheme %q blocked (only http/https allowed)", parsed.Scheme)
		result.Flags = append(result.Flags, "scheme")
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	host := normalizeHost(parsed.Hostname())

	// Check allow list first (overrides deny)
	e.policy.mu.RLock()
	if e.policy.allowList[host] {
		e.policy.mu.RUnlock()
		return result // allowed
	}

	// Check deny list — exact match or domain suffix (P0 fix, audit
	// 2026-11-29: previously EXACT-hostname only, so denying "evil.com"
	// left cdn.evil.com wide open; the sandbox documented subdomain
	// blocking but never implemented it).
	if d, blocked := e.matchDenyList(host); blocked {
		e.policy.mu.RUnlock()
		result.Allowed = false
		result.Blocked = true
		result.Reason = fmt.Sprintf("destination %s matches egress deny entry %s", host, d)
		result.Flags = append(result.Flags, "deny_list")
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	// Check for IMDS metadata endpoint (must be before raw IP check)
	if host == "169.254.169.254" || host == "fd00:ec2::254" {
		e.policy.mu.RUnlock()
		result.Allowed = false
		result.Blocked = true
		result.Reason = "IMDS metadata endpoint blocked"
		result.Flags = append(result.Flags, "imds")
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	// Check for raw IP address
	if e.policy.blockRawIP && isRawIP(host) {
		e.policy.mu.RUnlock()
		result.Allowed = false
		result.Blocked = true
		result.Reason = fmt.Sprintf("raw IP destination %s blocked (no DNS resolution)", host)
		result.Flags = append(result.Flags, "raw_ip")
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	// Check for .onion domain
	if e.policy.blockOnion && strings.HasSuffix(host, ".onion") {
		e.policy.mu.RUnlock()
		result.Allowed = false
		result.Blocked = true
		result.Reason = fmt.Sprintf("onion destination %s blocked", host)
		result.Flags = append(result.Flags, "onion")
		atomic.AddInt64(&e.stats.TotalBlocked, 1)
		atomic.AddInt64(&e.stats.DestBlocked, 1)
		return result
	}

	e.policy.mu.RUnlock()
	return result
}

// CheckContent evaluates outbound content for exfiltration patterns.
func (e *EgressChecker) CheckContent(content string) EgressResult {
	atomic.AddInt64(&e.stats.TotalChecked, 1)

	result := EgressResult{
		Allowed: true,
	}

	if len(content) == 0 {
		return result
	}

	// Check for large base64 blobs
	if e.policy.maxBase64BlobLen > 0 {
		if blob := findLargeBase64(content, e.policy.maxBase64BlobLen); blob != "" {
			result.Allowed = false
			result.Blocked = true
			result.Reason = fmt.Sprintf("large base64 blob detected (%d chars, max %d)", len(blob), e.policy.maxBase64BlobLen)
			result.Flags = append(result.Flags, "base64_blob")
			atomic.AddInt64(&e.stats.TotalBlocked, 1)
			atomic.AddInt64(&e.stats.PatternBlocked, 1)
			return result
		}
	}

	// Check for DNS exfil patterns (very long subdomain labels)
	if e.policy.maxSubdomainLen > 0 {
		if flag := checkDNSExfil(content, e.policy.maxSubdomainLen); flag != "" {
			result.Allowed = false
			result.Blocked = true
			result.Reason = fmt.Sprintf("DNS exfil pattern: %s", flag)
			result.Flags = append(result.Flags, "dns_exfil")
			atomic.AddInt64(&e.stats.TotalBlocked, 1)
			atomic.AddInt64(&e.stats.PatternBlocked, 1)
			return result
		}
	}

	return result
}

// Check performs both destination and content checks.
// destURL is the target URL (if known). content is the outbound payload.
func (e *EgressChecker) Check(destURL string, content string) EgressResult {
	// Check destination first
	if destURL != "" {
		destResult := e.CheckDestination(destURL)
		if destResult.Blocked {
			return destResult
		}
	}

	// Then check content patterns
	if content != "" {
		contentResult := e.CheckContent(content)
		if contentResult.Blocked {
			contentResult.Destination = destURL
			return contentResult
		}
	}

	return EgressResult{Allowed: true, Destination: destURL}
}

// Stats returns a snapshot of egress checker metrics.
func (e *EgressChecker) Stats() EgressStats {
	return EgressStats{
		TotalChecked:   atomic.LoadInt64(&e.stats.TotalChecked),
		TotalBlocked:   atomic.LoadInt64(&e.stats.TotalBlocked),
		DestBlocked:    atomic.LoadInt64(&e.stats.DestBlocked),
		PatternBlocked: atomic.LoadInt64(&e.stats.PatternBlocked),
	}
}

// --- Helpers ---

// normalizeHost lowercases and strips port from a hostname.

// Dynamic deny entries (ARTEX infrastructure IOCs, founder-approved
// 2026-11-30): fed from the ingested signed IOC bundle at bootstrap.
// Detection/monitor-tier — matches are recorded as findings; the
// checker never silently drops on dynamic entries alone.
type dynamicDeny struct {
	mu      sync.RWMutex
	ips     map[string]bool
	domains map[string]bool
}

// RegisterDynamicDeny installs infrastructure indicators from the
// ingested IOC store (exact IP match; domain-suffix match, same
// semantics as the static policy deny list).
func (e *EgressChecker) RegisterDynamicDeny(ips []string, domains []string) {
	e.dyn.mu.Lock()
	defer e.dyn.mu.Unlock()
	if e.dyn.ips == nil {
		e.dyn.ips = map[string]bool{}
	}
	if e.dyn.domains == nil {
		e.dyn.domains = map[string]bool{}
	}
	for _, ip := range ips {
		e.dyn.ips[normalizeHost(ip)] = true
	}
	for _, d := range domains {
		e.dyn.domains[normalizeHost(d)] = true
	}
}

func (e *EgressChecker) matchDynamicDeny(host string) (string, bool) {
	e.dyn.mu.RLock()
	defer e.dyn.mu.RUnlock()
	if e.dyn.ips[host] {
		return host, true
	}
	h := host
	for h != "" {
		if e.dyn.domains[h] {
			return h, true
		}
		dot := strings.Index(h, ".")
		if dot < 0 {
			return "", false
		}
		h = h[dot+1:]
	}
	return "", false
}

// matchDenyList reports the deny entry matching host, if any. A deny
// entry matches on exact hostname or any subdomain ("evil.com" matches
// "cdn.evil.com" but NOT "notevil.com"). Callers must hold policy.mu.RLock.
func (e *EgressChecker) matchDenyList(host string) (string, bool) {
	if m, hit := e.matchDynamicDeny(host); hit {
		return m + " (dynamic ioc)", true
	}
	if e.policy.denyList[host] {
		return host, true
	}
	// Walk parent labels: a.b.evil.com -> b.evil.com -> evil.com
	for host != "" {
		dot := strings.Index(host, ".")
		if dot < 0 {
			return "", false
		}
		host = host[dot+1:]
		if host != "" && e.policy.denyList[host] {
			return host, true
		}
	}
	return "", false
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	// Strip port if present
	if idx := strings.LastIndex(host, ":"); idx > 0 && !strings.Contains(host[idx:], "]") {
		host = host[:idx]
	}
	// Strip brackets from IPv6
	host = strings.Trim(host, "[]")
	return host
}

// isRawIP checks if a host is a raw IP address (IPv4 or IPv6).
func isRawIP(host string) bool {
	// Simple check: if it's all digits and dots (IPv4) or contains colons (IPv6)
	if strings.Contains(host, ":") {
		return true // IPv6
	}
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		for _, p := range parts {
			if p == "" {
				return false
			}
			for _, c := range p {
				if c < '0' || c > '9' {
					return false
				}
			}
		}
		return true
	}
	return false
}

// findLargeBase64 searches content for base64-encoded blobs longer than maxLen.
// isValidBase64Any reports whether blob decodes under any of the common
// base64 alphabets (std / URL-safe / raw variants, padded or not).
// P0 fix (audit 2026-11-29): previously StdEncoding-only.
func isValidBase64Any(blob string) bool {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		if _, err := enc.DecodeString(blob); err == nil {
			return true
		}
	}
	return false
}

func findLargeBase64(content string, maxLen int) string {
	// Look for sequences of base64 chars (A-Z, a-z, 0-9, +, /, =) longer than maxLen
	var current strings.Builder
	for _, c := range content {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
			current.WriteRune(c)
		} else {
			if current.Len() > maxLen {
				blob := current.String()
				// Verify it's valid base64 — accept ALL common alphabets.
				// P0 fix (audit 2026-11-29): StdEncoding-only validation
				// let URL-safe (-/_) and unpadded exfil through untouched.
				if isValidBase64Any(blob) {
					return blob
				}
			}
			current.Reset()
		}
	}
	if current.Len() > maxLen {
		blob := current.String()
		if isValidBase64Any(blob) {
			return blob
		}
	}
	return ""
}

// checkDNSExfil checks for DNS exfiltration patterns in content.
// Looks for very long subdomain labels that could encode exfiltrated data.
func checkDNSExfil(content string, maxLabelLen int) string {
	// Look for patterns like: <long-hex-string>.<domain>
	// These are typical of DNS exfil where data is encoded in subdomain labels

	// Find potential domain-like strings
	words := strings.Fields(content)
	for _, w := range words {
		// Check if it looks like a domain (contains at least one dot)
		if !strings.Contains(w, ".") {
			continue
		}
		// Strip protocol prefix
		w = strings.TrimPrefix(w, "http://")
		w = strings.TrimPrefix(w, "https://")
		// Strip path
		if idx := strings.Index(w, "/"); idx > 0 {
			w = w[:idx]
		}

		labels := strings.Split(w, ".")
		for _, label := range labels {
			if len(label) > maxLabelLen {
				return fmt.Sprintf("subdomain label %d chars (max %d)", len(label), maxLabelLen)
			}
			// Check for hex-encoded exfil (all hex chars, >30 chars)
			if len(label) > 30 && isAllHex(label) {
				return fmt.Sprintf("hex-encoded subdomain label (%d chars)", len(label))
			}
		}
	}
	return ""
}

// isAllHex checks if a string contains only hex characters.
func isAllHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}
