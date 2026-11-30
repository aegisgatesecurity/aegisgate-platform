package ratelimit

import (
	"context"
	"net/http/httptest"
	"testing"
)

// P0 pin (audit 2026-11-29): a client-IP header from a PUBLIC (untrusted)
// peer must be IGNORED — previously any client could set CF-Connecting-IP
// per request for an unlimited supply of fresh rate-limit identities.
func TestSpoofedHeadersIgnoredFromPublicPeer(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.7:55555" // public peer — NOT our proxy
	req.Header.Set("CF-Connecting-IP", "198.51.100.1")
	req.Header.Set("True-Client-IP", "198.51.100.2")
	req.Header.Set("X-Real-IP", "198.51.100.3")

	if got := GetRealClientIP(req); got != "203.0.113.7" {
		t.Fatalf("spoofed headers from public peer must be ignored; got %q, want peer 203.0.113.7", got)
	}
}

func TestTrustedProxyHeadersHonored(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.99:44321" // our LB
	req.Header.Set("CF-Connecting-IP", "203.0.113.50")
	if got := GetRealClientIP(req); got != "203.0.113.50" {
		t.Fatalf("trusted proxy CF header must be honored; got %q", got)
	}
}

// P0 pin: the bucket map is capped — new keys are refused (fail-closed for
// NEW identities, existing clients unaffected) once full after an idle sweep.
func TestBucketMapCapped(t *testing.T) {
	l := NewLimiter()
	l.config.MaxBuckets = 5
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		l.Allow(ctx, "client-"+string(rune('a'+i)))
	}
	if n := len(l.buckets); n > 5 {
		t.Fatalf("bucket map exceeded cap: %d > 5", n)
	}
}
