// SPDX-License-Identifier: Apache-2.0
// Tests for the Lens correlation wiring (Phase 3 GAP R3).

package main

import (
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/lenscorrelation"
	upstreammetrics "github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

func TestLensDomainHash_Format(t *testing.T) {
	h := lensDomainHash("api.openai.com")
	if len(h) != 16 {
		t.Fatalf("hash must be 16 hex chars, got %d (%q)", len(h), h)
	}
	for _, c := range h {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("hash must be lowercase hex, got %q", h)
		}
	}
	if lensDomainHash("api.openai.com") != h {
		t.Error("hash must be deterministic")
	}
	if lensDomainHash("api.anthropic.com") == h {
		t.Error("different hosts must hash differently")
	}
}

func TestLensSignalSeverity_Mapping(t *testing.T) {
	cases := map[string]string{
		upstreammetrics.ReasonSecrets:      "critical",
		upstreammetrics.ReasonFederatedIOC: "critical",
		upstreammetrics.ReasonAtlas:        "high",
		upstreammetrics.ReasonToolChain:    "high",
		upstreammetrics.ReasonMultiTurn:    "high",
		upstreammetrics.ReasonMLThreatHigh: "high",
		upstreammetrics.ReasonPolicy:       "medium",
		upstreammetrics.ReasonRateLimit:    "high", // unknown → fail toward high
	}
	for reason, want := range cases {
		if got := lensSignalSeverity(reason); got != want {
			t.Errorf("severity(%q) = %q, want %q", reason, got, want)
		}
	}
}

func TestLensObserverBridge_FeedsCorrelationWindow(t *testing.T) {
	// Simulate the cmd wiring observer logic end-to-end:
	// register the observer, fire a security block, verify the
	// detection lands in the correlation window.
	receiver := lenscorrelation.NewSignalReceiver()
	domainHash := lensDomainHash("api.test-upstream.example")
	upstreammetrics.RegisterSecurityBlockObserver(nil) // reset
	upstreammetrics.RegisterSecurityBlockObserver(func(reason string) {
		receiver.RecordProxyDetection(lenscorrelation.ProxyDetection{
			HashedDomain: domainHash,
			Category:     reason,
			Severity:     lensSignalSeverity(reason),
			RuleID:       reason,
			Timestamp:    time.Now(),
			Direction:    "request",
		})
	})
	defer upstreammetrics.RegisterSecurityBlockObserver(nil)
	upstreammetrics.RecordSecurityBlock(upstreammetrics.ReasonSecrets)

	if got := receiver.GetDetectionCount(); got != 1 {
		t.Fatalf("detection count = %d, want 1", got)
	}

	// A Lens signal on the same domain must correlate and recommend a
	// block (critical on the proxy side).
	result := receiver.ProcessSignal(lenscorrelation.LensSignal{
		HashedDomain: domainHash,
		Category:     "secrets",
		Severity:     "high",
		RuleID:       "secret_aws_key",
	})
	if !result.RecommendBlock {
		t.Errorf("critical proxy detection must recommend block: %+v", result)
	}
	if len(result.MatchingDetections) != 1 {
		t.Errorf("expected 1 matching detection, got %d", len(result.MatchingDetections))
	}
}
