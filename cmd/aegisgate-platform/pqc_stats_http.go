// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — /api/v1/pqc/stats handler (P7 telemetry)
// =========================================================================
//
// PQ-verify-ratio signals, wired the same way as the /api/v1/bridge
// counters (bridge_stats_http.go): authoritative counts incremented at
// the single choke point on the request path, served as JSON for the
// dashboard (tile in ui/frontend/js/dashboard.js) and operators.
//
//   lens_mldsa_reports / lens_classical_reports — Lens feature-detect
//     result, reported by the extension on every IOC pull via the
//     X-Aegisgate-Lens-Mldsa header ("1" = the browser verified with
//     WebCrypto ML-DSA, "0" = ECDSA fallback). The ratio is the signal
//     the design doc (§4.2) watches reach ~100% before dropping the
//     ECDSA leg of the entitlement attestation.
//
// Counters are package-level atomics: the Lens IOC handler runs on
// dashboard-mux goroutines with no shared struct to hang them on.

package main

import (
	"net/http"
	"sync/atomic"
)

// lensPQCStats holds the Lens PQ-verify-ratio counters.
type lensPQCStats struct {
	MLDSAReports     atomic.Int64
	ClassicalReports atomic.Int64
}

// stats is the process-wide counter set (dashboard + Lens IOC wiring
// share the same instance).
var lensPQCStatCounters lensPQCStats

// recordLensMldsaReport counts one Lens feature-detect report. Values
// other than "1"/"0" (absent header, malformed) are ignored — the ratio
// must only count real reports.
func recordLensMldsaReport(v string) {
	switch v {
	case "1":
		lensPQCStatCounters.MLDSAReports.Add(1)
	case "0":
		lensPQCStatCounters.ClassicalReports.Add(1)
	}
}

// pqcStats is the JSON contract of GET /api/v1/pqc/stats.
type pqcStats struct {
	LensMLDSAReports     int64   `json:"lens_mldsa_reports"`
	LensClassicalReports int64   `json:"lens_classical_reports"`
	LensMLDSARatio       float64 `json:"lens_mldsa_ratio"`
}

// pqcStatsHandler builds the /api/v1/pqc/stats handler.
func pqcStatsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		m := lensPQCStatCounters.MLDSAReports.Load()
		c := lensPQCStatCounters.ClassicalReports.Load()
		ratio := 0.0
		if total := m + c; total > 0 {
			ratio = float64(m) / float64(total)
		}
		writeJSONResponse(w, http.StatusOK, pqcStats{
			LensMLDSAReports:     m,
			LensClassicalReports: c,
			LensMLDSARatio:       ratio,
		})
	}
}
