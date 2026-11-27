// SPDX-License-Identifier: Apache-2.0
// Anonymized Metrics wiring (Phase 3 GAP R5, 2026-11-26).
// =========================================================================
//
// Privacy-preserving, OPT-IN product telemetry, ported from Rampart.
// Disabled by default; when enabled it batches anonymized detection
// metrics (no prompt text, no PII, hashed domains, hour-rounded
// timestamps). Platform deviation from Rampart (air-gap discipline):
// the endpoint defaults to EMPTY — nothing is ever sent unless
// AEGISGATE_METRICS_ENDPOINT is explicitly configured.
//
//   AEGISGATE_METRICS_ENABLED   = true|1|yes   (opt-in)
//   AEGISGATE_METRICS_ENDPOINT   = https://...  (required to send)
//
// Fed from the metrics security-block observer registry: enforced
// blocks are recorded as blocked=true; monitor-mode would-be blocks
// (Phase 3 GAP R2) as blocked=false.
// =========================================================================

package main

import (
	"log"
	"os"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/anonmetrics"
	upstreammetrics "github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

// anonMetricsEnabled parses AEGISGATE_METRICS_ENABLED.
func anonMetricsEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AEGISGATE_METRICS_ENABLED")))
	return v == "true" || v == "1" || v == "yes"
}

// wireAnonymizedMetrics constructs the collector and registers it on the
// security-block observer registry. Returns nil when disabled.
func wireAnonymizedMetrics() *anonmetrics.Collector {
	if !anonMetricsEnabled() {
		return nil
	}

	endpoint := strings.TrimSpace(os.Getenv("AEGISGATE_METRICS_ENDPOINT"))
	collector := anonmetrics.NewCollector(true, endpoint, version)

	upstreammetrics.RegisterSecurityBlockObserver(func(reason string) {
		collector.RecordDetection("upstream", reason, lensSignalSeverity(reason), true)
	})

	if endpoint == "" {
		log.Printf("[METRICS] anonymized metrics ENABLED but AEGISGATE_METRICS_ENDPOINT is empty — collecting locally, nothing will be sent (air-gap default)")
	} else {
		log.Printf("[METRICS] anonymized metrics ENABLED, endpoint configured")
	}
	return collector
}
