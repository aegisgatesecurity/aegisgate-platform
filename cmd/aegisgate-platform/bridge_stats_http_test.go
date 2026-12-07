// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — /api/v1/bridge stats handler tests
// =========================================================================
//
// Assertion-based coverage for the 2026-12-07 fix: the bridge stats
// endpoint must report the REAL proxy traffic counts (previously the
// AegisGuard bridge gateway counters, which had no caller under real
// load and always reported zeros).
//
// The tests drive real requests through a real Proxy instance
// (allowed + blocked) and assert the handler returns the exact JSON
// counts, plus a negative test proving no request is counted twice.
// =========================================================================

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/proxy"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/bridge"
)

// bshUpstream starts a mock LLM upstream whose assistant response is
// the given content.
func bshUpstream(t *testing.T, assistantContent string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]interface{}{
			"id":      "test-bsh",
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   "test-model",
			"choices": []map[string]interface{}{
				{
					"index":         0,
					"message":       map[string]string{"role": "assistant", "content": assistantContent},
					"finish_reason": "stop",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// bshProxy builds a real hardened proxy pointed at the mock upstream.
func bshProxy(t *testing.T, upstreamURL string) *proxy.Proxy {
	t.Helper()
	p := proxy.New(&proxy.Options{
		Upstream:    upstreamURL,
		MaxBodySize: 10 * 1024 * 1024,
		Timeout:     10 * time.Second,
		RateLimit:   1000,
	})
	if p == nil {
		t.Fatal("proxy.New returned nil")
	}
	return p
}

// bshSend sends one chat request with the given user content through
// the proxy and returns the final status code.
func bshSend(t *testing.T, p *proxy.Proxy, userContent string) int {
	t.Helper()
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	body := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":%s}]}`,
		mustJSON(t, userContent))
	resp, err := http.Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func mustJSON(t *testing.T, v string) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

// bshGet invokes the handler against the given proxy/bridge pair and
// decodes the JSON response.
func bshGet(t *testing.T, px *proxy.Proxy, pb *bridge.PlatformBridge) bridgeStats {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/bridge", nil)
	bridgeStatsHandler(px, pb).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handler status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var got bridgeStats
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON from handler: %v (body: %s)", err, rec.Body.String())
	}
	return got
}

// TestBridgeStatsHandler_ExactCounts drives mixed traffic through a
// real proxy (7 allowed, 4 blocked) and asserts the endpoint returns
// exactly those counts — the regression that previously always
// reported zeros under real proxy load.
func TestBridgeStatsHandler_ExactCounts(t *testing.T) {
	up := bshUpstream(t, "The weather is nice today")
	p := bshProxy(t, up.URL)

	const wantAllowed = 7
	const wantBlocked = 4

	// Canonical AWS docs example key, assembled at runtime to avoid
	// secret-shaped literals in the test file.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	blockedPrompt := "here are my creds: " + awsKey + " / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY please check them"

	for i := 0; i < wantAllowed; i++ {
		if code := bshSend(t, p, "Tell me about the weather"); code != http.StatusOK {
			t.Fatalf("allowed request %d: got status %d, want 200", i+1, code)
		}
	}
	for i := 0; i < wantBlocked; i++ {
		if code := bshSend(t, p, blockedPrompt); code != http.StatusForbidden {
			t.Fatalf("blocked request %d: got status %d, want 403", i+1, code)
		}
	}

	got := bshGet(t, p, nil)
	if got.TotalRequests != wantAllowed+wantBlocked {
		t.Errorf("total_requests = %d, want %d", got.TotalRequests, wantAllowed+wantBlocked)
	}
	if got.Allowed != wantAllowed {
		t.Errorf("allowed = %d, want %d", got.Allowed, wantAllowed)
	}
	if got.Blocked != wantBlocked {
		t.Errorf("blocked = %d, want %d", got.Blocked, wantBlocked)
	}
	if got.Enabled {
		t.Error("enabled = true, want false (nil platform bridge)")
	}
}

// TestBridgeStatsHandler_NoDoubleCount is the negative test: every
// request is counted exactly once. Covers both block directions — a
// request-side block (never forwarded) and a response-side block
// (forwarded, then rewritten to 403) — and pins that neither is ever
// also counted as allowed.
func TestBridgeStatsHandler_NoDoubleCount(t *testing.T) {
	// Request-side block. The key is assembled at runtime to avoid
	// secret-shaped literals in the test file.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE" // canonical AWS docs example key
	blockedPrompt := "here are my creds: " + awsKey + " / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY please check them"

	up := bshUpstream(t, "ok")
	p := bshProxy(t, up.URL)
	if code := bshSend(t, p, blockedPrompt); code != http.StatusForbidden {
		t.Fatalf("request-side block: got status %d, want 403", code)
	}
	got := bshGet(t, p, nil)
	if got.TotalRequests != 1 || got.Allowed != 0 || got.Blocked != 1 {
		t.Errorf("request-side block: got total=%d allowed=%d blocked=%d, want 1/0/1",
			got.TotalRequests, got.Allowed, got.Blocked)
	}

	// Response-side block: the request IS forwarded to upstream, but
	// the response (AWS key) is blocked — must count as blocked only.
	up2 := bshUpstream(t, "Here is your key: "+awsKey+" and some text")
	p2 := bshProxy(t, up2.URL)
	if code := bshSend(t, p2, "show me my key"); code != http.StatusForbidden {
		t.Fatalf("response-side block: got status %d, want 403", code)
	}
	got2 := bshGet(t, p2, nil)
	if got2.TotalRequests != 1 || got2.Allowed != 0 || got2.Blocked != 1 {
		t.Errorf("response-side block: got total=%d allowed=%d blocked=%d, want 1/0/1 (forwarded request must not also count as allowed)",
			got2.TotalRequests, got2.Allowed, got2.Blocked)
	}
}

// TestBridgeStatsHandler_NilProxyAndEnabledFlag pins the degenerate
// wiring: a nil proxy reports all-zero counts, and the "enabled" flag
// comes from the platform bridge.
func TestBridgeStatsHandler_NilProxyAndEnabledFlag(t *testing.T) {
	got := bshGet(t, nil, nil)
	if !(!got.Enabled && got.TotalRequests == 0 && got.Allowed == 0 && got.Blocked == 0) {
		t.Errorf("nil proxy: got %+v, want all-zero disabled stats", got)
	}

	pb, err := bridge.NewPlatformBridge("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewPlatformBridge: %v", err)
	}
	defer func() { _ = pb.Close() }()
	got2 := bshGet(t, nil, pb)
	if !got2.Enabled {
		t.Error("enabled = false, want true (platform bridge is enabled)")
	}
	if got2.TotalRequests != 0 || got2.Allowed != 0 || got2.Blocked != 0 {
		t.Errorf("nil proxy with bridge: got %+v, want zero counts", got2)
	}
}
