// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — /api/v1/bridge stats handler
// =========================================================================
//
// FIX (2026-12-07): the /api/v1/bridge endpoint previously reported
// platformBridge.GetStats() — the AegisGuard bridge gateway counters,
// which are ONLY incremented inside Gateway.RouteLLMCall. Nothing in
// the platform calls RouteLLMCall on the proxy request path, so under
// real proxy load the endpoint always returned
// {"total_requests":0,"allowed":0,"blocked":0} (verified live: 68
// requests through the proxy, bridge stayed 0) and the dashboard
// metric tiles showed zeros next to real traffic.
//
// The counters now come from the authoritative proxy enforcement path:
//
//   total_requests — Proxy.requestCount, incremented once per proxied
//                     request at ServeHTTP entry (pre-existing counter,
//                     reused — no parallel count that could drift)
//   blocked        — Proxy.blockedCount, incremented ONLY in
//                     Proxy.recordBlock, the single enforcement choke
//                     point every security 403 passes through
//   allowed        — Proxy.allowedCount, incremented ONLY in
//                     Proxy.modifyResponse, the single response choke
//                     point, on every non-blocked forwarded response
//
// Each request is therefore counted exactly once per outcome. The
// "enabled" flag remains the platform bridge state.
// =========================================================================

package main

import (
	"net/http"

	"github.com/aegisgatesecurity/aegisgate/pkg/proxy"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/bridge"
)

// bridgeStats is the JSON contract of GET /api/v1/bridge.
//
// Behavioral P0 (2026-12-12, design doc §2.1/§5): "sources" extends the
// contract with per-source telemetry — request-rate window timestamps,
// in-flight concurrency, and (flag-gated, default off) payload-variant
// counts. Existing fields are unchanged; consumers that ignore "sources"
// keep working (extend, not break).
type bridgeStats struct {
	Enabled       bool                                 `json:"enabled"`
	TotalRequests int64                                `json:"total_requests"`
	Allowed       int64                                `json:"allowed"`
	Blocked       int64                                `json:"blocked"`
	Sources       map[string]proxy.SourceBehaviorStats `json:"sources,omitempty"`
}

// bridgeStatsHandler builds the /api/v1/bridge handler. Counters are
// sourced from the proxy enforcement path (see file header); the
// platform bridge only contributes the "enabled" flag.
func bridgeStatsHandler(px *proxy.Proxy, pb *bridge.PlatformBridge) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		enabled := false
		if pb != nil {
			enabled = pb.IsEnabled()
		}

		if px == nil {
			writeJSON(w, bridgeStats{Enabled: enabled})
			return
		}

		s := px.GetStatsStruct()
		writeJSON(w, bridgeStats{
			Enabled:       enabled,
			TotalRequests: s.RequestsTotal,
			Allowed:       s.RequestsAllowed,
			Blocked:       s.RequestsBlocked,
			Sources:       s.Sources,
		})
	}
}
