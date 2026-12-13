// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — /api/v1/bridge behavioral "sources" tests
// =========================================================================
//
// Behavioral P0 (BEHAVIORAL-DETECTION-DESIGN §2.1/§5): the stats
// endpoint must expose the per-source telemetry (requests_total,
// in_flight, window timestamps, payload_variants) WITHOUT breaking the
// existing JSON contract — the legacy fields keep their exact values
// and consumers that ignore "sources" are unaffected.
// =========================================================================

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/proxy"
)

// bhvProxy builds a real proxy pointed at the mock upstream, with the
// entropy flag configurable (P0: default off) and the test client's
// loopback address in TrustedProxies — these tests drive a real HTTP
// client from 127.0.0.1, so pinning the loopback as a trusted proxy
// exercises the trusted-proxy XFF path end-to-end. The fail-closed
// default (unconfigured trust list) is pinned by
// TestBridgeStatsHandler_XFFIgnoredWithoutTrust below and in
// pkg/proxy.
func bhvProxy(t *testing.T, upstreamURL string, entropy bool) *proxy.Proxy {
	t.Helper()
	p := proxy.New(&proxy.Options{
		Upstream:                upstreamURL,
		MaxBodySize:             10 * 1024 * 1024,
		Timeout:                 10 * time.Second,
		RateLimit:               1000,
		EnableBehavioralEntropy: entropy,
		TrustedProxies:          []string{"127.0.0.0/8", "::1/128"},
	})
	if p == nil {
		t.Fatal("proxy.New returned nil")
	}
	return p
}

// bhvSend sends one chat request pinned to the given source identity
// (X-Forwarded-For) and returns the status code.
func bhvSend(t *testing.T, p *proxy.Proxy, source, userContent string) int {
	t.Helper()
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	body := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":%s}]}`,
		mustJSON(t, userContent))
	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions",
		strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", source)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// TestBridgeStatsHandler_BehavioralSources drives traffic from two
// pinned sources through a real proxy and asserts the endpoint exposes
// the per-source counters alongside the unchanged legacy fields.
func TestBridgeStatsHandler_BehavioralSources(t *testing.T) {
	up := bshUpstream(t, "The weather is nice today")
	p := bhvProxy(t, up.URL, true) // entropy ON to prove the flag wires through

	const aReqs = 3
	const bReqs = 2
	for i := 0; i < aReqs; i++ {
		if code := bhvSend(t, p, "203.0.113.10", "Tell me about the weather"); code != http.StatusOK {
			t.Fatalf("source A request %d: got %d, want 200", i+1, code)
		}
	}
	for i := 0; i < bReqs; i++ {
		if code := bhvSend(t, p, "203.0.113.20", "What is the capital of France"); code != http.StatusOK {
			t.Fatalf("source B request %d: got %d, want 200", i+1, code)
		}
	}

	got := bshGet(t, p, nil)

	// Legacy contract unchanged.
	if got.TotalRequests != aReqs+bReqs || got.Allowed != aReqs+bReqs || got.Blocked != 0 {
		t.Errorf("legacy fields drifted: total=%d allowed=%d blocked=%d, want 5/5/0",
			got.TotalRequests, got.Allowed, got.Blocked)
	}

	// Per-source surface present and exact.
	if len(got.Sources) != 2 {
		t.Fatalf("sources has %d entries, want 2 (%+v)", len(got.Sources), got.Sources)
	}
	sa := got.Sources["203.0.113.10"]
	if sa.RequestsTotal != aReqs {
		t.Errorf("source A requests_total = %d, want %d", sa.RequestsTotal, aReqs)
	}
	if sa.InFlight != 0 {
		t.Errorf("source A in_flight = %d, want 0", sa.InFlight)
	}
	if len(sa.WindowTimestampsUnixNano) != aReqs {
		t.Errorf("source A window timestamps = %d, want %d", len(sa.WindowTimestampsUnixNano), aReqs)
	}
	if sa.PayloadVariants == 0 {
		t.Error("source A payload_variants = 0 with entropy enabled, want > 0")
	}
	sb := got.Sources["203.0.113.20"]
	if sb.RequestsTotal != bReqs {
		t.Errorf("source B requests_total = %d, want %d", sb.RequestsTotal, bReqs)
	}
	if sb.PayloadVariants == 0 {
		t.Error("source B payload_variants = 0 with entropy enabled, want > 0")
	}
}

// TestBridgeStatsHandler_EntropyDefaultOff pins the design-doc P0
// default: without the flag, payload_variants stays zero even under
// payload-diverse traffic, while rate/concurrency telemetry still flows.
func TestBridgeStatsHandler_EntropyDefaultOff(t *testing.T) {
	up := bshUpstream(t, "ok")
	p := bhvProxy(t, up.URL, false)

	for _, content := range []string{"alpha payload", "beta payload", "gamma payload"} {
		if code := bhvSend(t, p, "203.0.113.30", content); code != http.StatusOK {
			t.Fatalf("request %q: got %d, want 200", content, code)
		}
	}

	got := bshGet(t, p, nil)
	s := got.Sources["203.0.113.30"]
	if s.RequestsTotal != 3 {
		t.Errorf("requests_total = %d, want 3", s.RequestsTotal)
	}
	if s.PayloadVariants != 0 {
		t.Errorf("payload_variants = %d with entropy default-off, want 0", s.PayloadVariants)
	}
}

// TestBridgeStatsHandler_XFFIgnoredWithoutTrust pins the FAIL-CLOSED
// default at the stats endpoint: with TrustedProxies unconfigured, a
// client rotating forged X-Forwarded-For identities must NOT mint new
// per-source counters — everything collapses onto the TCP RemoteAddr.
func TestBridgeStatsHandler_XFFIgnoredWithoutTrust(t *testing.T) {
	up := bshUpstream(t, "ok")
	p := proxy.New(&proxy.Options{
		Upstream:                up.URL,
		MaxBodySize:             10 * 1024 * 1024,
		Timeout:                 10 * time.Second,
		RateLimit:               1000,
		EnableBehavioralEntropy: true, // irrelevant here, but strictest case
		// TrustedProxies deliberately NOT set — the default.
	})
	if p == nil {
		t.Fatal("proxy.New returned nil")
	}

	for i := 0; i < 3; i++ {
		if code := bhvSend(t, p, "1.2.3."+strconv.Itoa(i), "spoofed identity"); code != http.StatusOK {
			t.Fatalf("forged-XFF request %d: got %d, want 200", i, code)
		}
	}

	got := bshGet(t, p, nil)
	if len(got.Sources) != 1 {
		t.Fatalf("sources has %d entries, want exactly 1 (RemoteAddr) — forged XFF minted identities: %+v", len(got.Sources), got.Sources)
	}
	for src, st := range got.Sources {
		if st.RequestsTotal != 3 {
			t.Errorf("source %q requests_total = %d, want 3 (all forged identities collapse to RemoteAddr)", src, st.RequestsTotal)
		}
	}
}

// TestBridgeStatsHandler_SourcesOmittedWhenNil pins the degenerate
// wiring: a nil proxy must keep returning the legacy all-zero shape
// with no sources key (omitempty) — extend, not break.
func TestBridgeStatsHandler_SourcesOmittedWhenNil(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/bridge", nil)
	bridgeStatsHandler(nil, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handler status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"total_requests":0`) {
		t.Errorf("legacy shape changed: %s", body)
	}
	if strings.Contains(body, `"sources"`) {
		t.Errorf("nil proxy must omit sources (omitempty): %s", body)
	}
}
