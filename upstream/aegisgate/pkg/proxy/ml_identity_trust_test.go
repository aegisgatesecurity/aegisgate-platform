// SPDX-License-Identifier: Apache-2.0
//go:build aegisgate_ml
// +build aegisgate_ml

// =========================================================================
// AegisGate Platform — MLMiddleware identity trust-gate tests
// =========================================================================
//
// Identity-surface closure (founder GO 2026-12-12): MLMiddleware's
// logAnomalies previously keyed the logged "Client:" identity on the
// bare RemoteAddr-only getClientIP. It now resolves through the same
// fail-closed trusted-proxy gate as Proxy.clientIP (the middleware
// carries the owning proxy's parsed TrustedProxies list, wired in
// ml_integration.go).
//
// Assertions (mirroring identity_surfaces_trust_test.go):
//   1. TRUSTED LB: anomaly logs record the REAL client, not the LB.
//   2. FAIL-CLOSED DEFAULT: unconfigured → RemoteAddr only.
//   3. SPOOFABILITY: forged XFF from a direct connection is ignored.
// =========================================================================

package proxy

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate/pkg/ml"
)

// captureMLLog swaps the package logger for one writing into a buffer
// and restores it on test completion.
func captureMLLog(t *testing.T) *strings.Builder {
	t.Helper()
	var buf strings.Builder
	orig := logger
	logger = slog.New(slog.NewTextHandler(&buf, nil))
	t.Cleanup(func() { logger = orig })
	return &buf
}

// mlAnomalyResult builds a minimal non-empty anomaly result.
func mlAnomalyResult() *MLAnomalyResult {
	return &MLAnomalyResult{
		Anomalies: []ml.Anomaly{{
			Type:     ml.AnomalyType("entropy_anomaly"),
			Severity: ml.Severity(3),
			Score:    3.5,
		}},
	}
}

// TestMLLogAnomalies_TrustedLBRecordsRealClient: with the LB inside
// TrustedProxies, the anomaly log's Client field is the real client
// extracted from the chained XFF — not the LB address.
func TestMLLogAnomalies_TrustedLBRecordsRealClient(t *testing.T) {
	m, err := NewMLMiddleware(DefaultMLMiddlewareConfig())
	if err != nil {
		t.Fatalf("NewMLMiddleware: %v", err)
	}
	m.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})

	buf := captureMLLog(t)
	m.logAnomalies(ipReq("10.1.2.3", "203.0.113.7", ""), mlAnomalyResult())

	if !strings.Contains(buf.String(), "Client: 203.0.113.7") {
		t.Errorf("anomaly log = %q, want Client: 203.0.113.7 (real client behind trusted LB)", buf.String())
	}
	if strings.Contains(buf.String(), "Client: 10.1.2.3") {
		t.Errorf("anomaly log = %q, unexpectedly keyed on the LB address", buf.String())
	}
}

// TestMLLogAnomalies_FailClosedDefault: unconfigured trust list → the
// logged identity is the TCP RemoteAddr only; forged headers ignored.
func TestMLLogAnomalies_FailClosedDefault(t *testing.T) {
	m, err := NewMLMiddleware(DefaultMLMiddlewareConfig())
	if err != nil {
		t.Fatalf("NewMLMiddleware: %v", err)
	}
	// m.trustedProxies deliberately left nil (the default).

	buf := captureMLLog(t)
	m.logAnomalies(ipReq("198.51.100.9", "1.2.3.4, 5.6.7.8", "9.9.9.9"), mlAnomalyResult())

	if !strings.Contains(buf.String(), "Client: 198.51.100.9") {
		t.Errorf("anomaly log = %q, want Client: 198.51.100.9 (RemoteAddr, fail-closed)", buf.String())
	}
}

// TestMLLogAnomalies_SpoofedXFFNotHonored: even with trust configured,
// a direct connection outside the list cannot forge the logged identity.
func TestMLLogAnomalies_SpoofedXFFNotHonored(t *testing.T) {
	m, err := NewMLMiddleware(DefaultMLMiddlewareConfig())
	if err != nil {
		t.Fatalf("NewMLMiddleware: %v", err)
	}
	m.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})

	buf := captureMLLog(t)
	m.logAnomalies(ipReq("203.0.113.50", "10.5.5.5", "10.6.6.6"), mlAnomalyResult())

	out := buf.String()
	if !strings.Contains(out, "Client: 203.0.113.50") {
		t.Errorf("anomaly log = %q, want Client: 203.0.113.50 (forged XFF ignored)", out)
	}
	if strings.Contains(out, "10.5.5.5") || strings.Contains(out, "10.6.6.6") {
		t.Errorf("anomaly log = %q leaks forged forwarded value", out)
	}
}

// TestMLMiddleware_TrustListWiredFromProxy proves the wiring: a
// ProxyWithML built with Options.TrustedProxies propagates the parsed
// list into its MLMiddleware, so the anomaly-log identity gate works
// without any extra caller action.
func TestMLMiddleware_TrustListWiredFromProxy(t *testing.T) {
	p, err := NewProxyWithMLOptions(
		&Options{
			Upstream:       "http://127.0.0.1:3000",
			TrustedProxies: []string{"10.0.0.0/8"},
		},
		&MLOptions{EnableMLDetection: true},
	)
	if err != nil {
		t.Fatalf("NewProxyWithMLOptions: %v", err)
	}
	if p.MLMiddleware == nil {
		t.Fatal("expected MLMiddleware to be initialized")
	}

	buf := captureMLLog(t)
	p.MLMiddleware.logAnomalies(ipReq("10.1.2.3", "203.0.113.7", ""), mlAnomalyResult())

	if !strings.Contains(buf.String(), "Client: 203.0.113.7") {
		t.Errorf("anomaly log = %q, want Client: 203.0.113.7 via wired trust list", buf.String())
	}
}
