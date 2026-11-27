// SPDX-License-Identifier: Apache-2.0
// Lens Signal Correlation wiring (Phase 3 GAP R3, 2026-11-26).
// =========================================================================
//
// Wires the ported pkg/lenscorrelation receiver into the Platform:
//   - POST /api/v1/lens-signals        — Lens browser-extension signals
//                                        (CORS-enabled for the extension;
//                                        auth-required)
//   - GET  /api/v1/lens-signals/healthz — health + window counts
//   - GET  /api/v1/lens-signals/stats   — receiver statistics
//
// Proxy-side detections feed the correlation window via the metrics
// security-block observer: every enforced proxy block (L1 secrets, ATLAS,
// tool chain, multi-turn, federated IOC, …) is recorded as a
// ProxyDetection keyed by the hashed upstream host, using the same
// 16-hex-char SHA-256 domain hash format Lens uses.
// =========================================================================

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/lenscorrelation"
	upstreammetrics "github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

// lensSignalSeverity maps a proxy block reason to the severity used for
// correlation with Lens signals.
func lensSignalSeverity(reason string) string {
	switch reason {
	case upstreammetrics.ReasonSecrets, upstreammetrics.ReasonFederatedIOC:
		// L1 critical data / peer-corroborated threat — highest.
		return "critical"
	case upstreammetrics.ReasonAtlas, upstreammetrics.ReasonToolChain,
		upstreammetrics.ReasonMultiTurn, upstreammetrics.ReasonMLThreat,
		upstreammetrics.ReasonMLThreatHigh:
		return "high"
	case upstreammetrics.ReasonPolicy:
		return "medium"
	default:
		return "high"
	}
}

// lensDomainHash hashes a host into the 16-hex-char SHA-256 domain hash
// format shared by Lens and Rampart.
func lensDomainHash(host string) string {
	sum := sha256.Sum256([]byte(host))
	return hex.EncodeToString(sum[:])[:16]
}

// wireLensCorrelation constructs the Lens signal receiver, mounts its
// HTTP endpoints on the dashboard mux, and bridges enforced proxy blocks
// into the correlation window via the metrics block observer.
func wireLensCorrelation(mux *http.ServeMux, authMW *auth.Middleware, upstreamURL string) *lenscorrelation.SignalReceiver {
	receiver := lenscorrelation.NewSignalReceiver()

	// Phase 4a tuning: correlation window (default 5m). Env override:
	// AEGISGATE_LENS_CORRELATION_WINDOW_SECONDS.
	if v := strings.TrimSpace(os.Getenv("AEGISGATE_LENS_CORRELATION_WINDOW_SECONDS")); v != "" {
		var secs int
		if _, err := fmt.Sscanf(v, "%d", &secs); err == nil && secs >= 10 && secs <= 3600 {
			receiver.SetWindowDuration(time.Duration(secs) * time.Second)
			log.Printf("[LENS] correlation window set to %ds", secs)
		} else {
			log.Printf("[LENS] ignoring invalid AEGISGATE_LENS_CORRELATION_WINDOW_SECONDS=%q (want 10..3600)", v)
		}
	}

	mux.HandleFunc("/api/v1/lens-signals", authMW.RequireAuth(receiver.HandleSignal))
	mux.HandleFunc("/api/v1/lens-signals/healthz", authMW.RequireAuth(receiver.HandleHealthz))
	mux.HandleFunc("/api/v1/lens-signals/stats", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receiver.GetStats())
	}))

	// Feed enforced proxy blocks into the correlation window.
	host := upstreamURL
	if u, err := url.Parse(upstreamURL); err == nil && u.Host != "" {
		host = u.Host
	}
	domainHash := lensDomainHash(host)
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

	log.Printf("[LENS] Lens signal correlation enabled at /api/v1/lens-signals (upstream host hash %s)", domainHash)
	return receiver
}
