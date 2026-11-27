// SPDX-License-Identifier: Apache-2.0
//
// Phase 4a closure verification: end-to-end test of the Lens signal
// path exactly as the extension emits it — through wireLensCorrelation
// (the real mux + auth wiring + observer bridge), with a payload
// byte-shaped like background.js forwardLensSignal output (16-hex
// domain hash, category, severity, rule_id, RFC3339 timestamp,
// direction, action), then asserting the correlation outcome and the
// /stats endpoint.

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	upstreammetrics "github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

// TestLensCorrelation_EndToEnd_ExtensionShapedSignal closes Phase 4a:
// an enforced proxy block flows through the real observer bridge into
// the correlation window, then an extension-shaped HTTP signal on the
// same domain arrives through the wired handler → block recommendation;
// /stats reflects the signal; unauthenticated POSTs are rejected.
func TestLensCorrelation_EndToEnd_ExtensionShapedSignal(t *testing.T) {
	const upstream = "http://api.test-upstream.example"

	// 1. Real wiring: mux + real auth middleware + observer bridge.
	mw, authHeader := authMiddlewareForAdminTests(t)
	mux := http.NewServeMux()
	receiver := wireLensCorrelation(mux, mw, upstream)
	if receiver == nil {
		t.Fatal("wireLensCorrelation returned nil receiver")
	}

	// The observer bridge hashes the upstream host; the Lens signal
	// must carry the same 16-hex hash to correlate.
	domainHash := lensDomainHash("api.test-upstream.example")

	// 2. Proxy side: fire an enforced block through the REAL metrics
	//    observer (exactly how the proxy feeds the window in prod).
	upstreammetrics.RecordSecurityBlock(upstreammetrics.ReasonSecrets)

	// 3. Extension-shaped signal: the exact field set aegisgate-lens
	//    background.js forwardLensSignal() emits.
	payload := map[string]interface{}{
		"hashed_domain": domainHash,
		"category":      "secrets",
		"severity":      "high",
		"rule_id":       "secret_aws_key_v1",
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
		"direction":     "request",
		"action":        "warned",
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/lens-signals", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", authHeader)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("signal via wiring: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var sigResult struct {
		RecommendBlock     bool `json:"RecommendBlock"`
		MatchingDetections []struct {
			HashedDomain string `json:"HashedDomain"`
		} `json:"MatchingDetections"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sigResult); err != nil {
		t.Fatalf("decode signal response: %v", err)
	}
	if !sigResult.RecommendBlock {
		t.Errorf("extension signal on a proxy-blocked domain must recommend block: %+v", sigResult)
	}
	if len(sigResult.MatchingDetections) < 1 {
		t.Errorf("expected >=1 matching proxy detection, got %d", len(sigResult.MatchingDetections))
	}

	// 4. /stats (same wiring, same auth) reflects the signal.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/lens-signals/stats", nil)
	req.Header.Set("Authorization", authHeader)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var stats struct {
		TotalSignals      int64 `json:"TotalSignals"`
		CorrelatedSignals int64 `json:"CorrelatedSignals"`
		BlockedSignals    int64 `json:"BlockedSignals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v (body: %s)", err, rec.Body.String())
	}
	if stats.TotalSignals < 1 {
		t.Errorf("stats TotalSignals = %d, want >= 1", stats.TotalSignals)
	}
	if stats.CorrelatedSignals < 1 {
		t.Errorf("stats CorrelatedSignals = %d, want >= 1", stats.CorrelatedSignals)
	}
	if stats.BlockedSignals < 1 {
		t.Errorf("stats BlockedSignals = %d, want >= 1", stats.BlockedSignals)
	}

	// 5. Unauthenticated requests are rejected — the endpoint is never
	//    an open ingestion surface.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/lens-signals", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Errorf("unauthenticated signal POST must not return 200 (got %d)", rec.Code)
	}
}
