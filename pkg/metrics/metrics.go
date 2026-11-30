// Prometheus metrics for AegisGate Platform.
// All metric definitions use canonical label names from labels.go
// and cardinality-safe value sanitization from cardinality.go.
//
// # Metric Design Principles
//
//  1. Bounded cardinality: Every label uses a sanitizer or fixed enumeration
//     to prevent metrics explosion in production.
//  2. Consistent naming: All metrics prefixed with "aegisgate_", following
//     Prometheus naming conventions.
//  3. Appropriate types: Counters for totals, histograms for distributions,
//     gauges for current state.
//  4. Label consistency: Same label name means the same thing across all metrics.
package metrics

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/push"
)

// Metric name constants following Prometheus naming conventions.
// All metrics are prefixed with "aegisgate_" to avoid collision.
const (
	MetricHTTPRequestsTotal   = "aegisgate_http_requests_total"
	MetricHTTPRequestDuration = "aegisgate_http_request_duration_seconds"
	MetricActiveConnections   = "aegisgate_active_connections"
	MetricRateLimitHits       = "aegisgate_rate_limit_hits_total"
	MetricSecurityScansTotal  = "aegisgate_security_scans_total"
	MetricSecurityBlocksTotal = "aegisgate_security_blocks_total"
	MetricMCPConnections      = "aegisgate_mcp_connections"
	MetricMCPRequestsTotal    = "aegisgate_mcp_requests_total"
	MetricTierRequests        = "aegisgate_tier_requests_total"
	MetricAuditEventsTotal    = "aegisgate_audit_events_total"
	MetricBuildInfo           = "aegisgate_build_info"
)

var (
	// HTTP request metrics — the highest volume metrics in the system.
	// Endpoint labels are sanitized via SanitizeEndpoint() to prevent cardinality explosion
	// from REST API resource IDs and query parameters.
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: MetricHTTPRequestsTotal,
			Help: "Total number of HTTP requests processed, partitioned by method, endpoint, and status class.",
		},
		[]string{LabelMethod, LabelEndpoint, LabelStatus},
	)

	httpRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    MetricHTTPRequestDuration,
			Help:    "HTTP request latency in seconds, partitioned by method and sanitized endpoint.",
			Buckets: DefaultHTTPBuckets,
		},
		[]string{LabelMethod, LabelEndpoint},
	)

	// Active connections gauge — tracks current connections by service component.
	activeConnections = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: MetricActiveConnections,
			Help: "Number of currently active connections, partitioned by service component.",
		},
		[]string{LabelService},
	)

	// Rate limiting metrics — tracks throttle events by service and client bucket.
	rateLimitHits = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: MetricRateLimitHits,
			Help: "Total number of rate limit hits, partitioned by service and sanitized client identifier.",
		},
		[]string{LabelService, LabelClient},
	)

	// Security scan metrics — tracks security scan invocations by type and result.
	securityScansTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: MetricSecurityScansTotal,
			Help: "Total security scans performed, partitioned by scan type and result.",
		},
		[]string{LabelScanType, LabelResult},
	)

	// Security block metrics — tracks blocked requests by reason.
	// securityBlocksTotal is registered in upstream/aegisgate/pkg/metrics/metrics.go
	// because the proxy (which calls RecordSecurityBlock) imports that package.
	// This variable is kept for reference but not used.
	// securityBlocksTotal = prometheus.NewCounterVec(...)

	// MCP connection gauge — current number of active MCP sessions.
	mcpConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: MetricMCPConnections,
			Help: "Number of active MCP (Model Context Protocol) connections.",
		},
	)

	// MCP request metrics — tracks tool invocations by name and result.
	// Tool names are sanitized via SanitizeToolName() to prevent cardinality explosion
	// from dynamically-named MCP tools.
	mcpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: MetricMCPRequestsTotal,
			Help: "Total MCP tool invocations, partitioned by sanitized tool name and result.",
		},
		[]string{LabelTool, LabelResult},
	)

	// Tier usage metrics — tracks requests by license tier.
	tierRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: MetricTierRequests,
			Help: "Total requests partitioned by platform tier (community, developer, professional, enterprise).",
		},
		[]string{LabelTier},
	)

	// Audit event counter — unpartitioned counter for total audit log entries.
	auditEventsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: MetricAuditEventsTotal,
			Help: "Total audit events logged across all components.",
		},
	)

	// Build info gauge — set once at startup with version, Go version, and platform.
	buildInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: MetricBuildInfo,
			Help: "Build and runtime information. Value is always 1; labels provide the details.",
		},
		[]string{LabelVersion, LabelGoVersion, LabelPlatform, LabelCommit},
	)
)

func init() {
	// Register all platform metrics with the default Prometheus registry.
	prometheus.MustRegister(
		httpRequestsTotal,
		httpRequestDuration,
		activeConnections,
		rateLimitHits,
		securityScansTotal,
		// securityBlocksTotal registered in upstream package (used by proxy)
		mcpConnections,
		mcpRequestsTotal,
		tierRequests,
		auditEventsTotal,
		buildInfo,
	)
}

// --------------------------------------------------------------------------
// Recording functions
// --------------------------------------------------------------------------

// RecordHTTPRequest records an HTTP request with cardinality-safe labels.
// Endpoint is sanitized to collapse high-cardinality path segments (UUIDs,
// numeric IDs, etc.). Status is recorded as a class ("2xx", "4xx") rather
// than a raw code to bound cardinality.
func RecordHTTPRequest(method, endpoint string, status int, duration time.Duration) {
	httpRequestsTotal.WithLabelValues(
		method,
		SanitizeEndpoint(endpoint),
		StatusClass(status),
	).Inc()
	httpRequestDuration.WithLabelValues(
		method,
		SanitizeEndpoint(endpoint),
	).Observe(duration.Seconds())
}

// SetActiveConnections sets the active connections gauge to an absolute value.
// Use this for snapshot-style reporting; prefer Inc/Dec for incremental updates.
func SetActiveConnections(service string, count int) {
	activeConnections.WithLabelValues(service).Set(float64(count))
}

// IncActiveConnections increments the active connections gauge for a service.
// Pair with DecActiveConnections in a defer pattern for accurate tracking.
func IncActiveConnections(service string) {
	activeConnections.WithLabelValues(service).Inc()
}

// DecActiveConnections decrements the active connections gauge for a service.
func DecActiveConnections(service string) {
	activeConnections.WithLabelValues(service).Dec()
}

// RecordRateLimitHit records a rate limit hit with sanitized client identifier.
// The client parameter is bucketed via SanitizeClientID() to prevent
// cardinality explosion from per-IP metrics.
func RecordRateLimitHit(service, client string) {
	rateLimitHits.WithLabelValues(service, SanitizeClientID(client)).Inc()
}

// RecordSecurityScan records a security scan invocation.
// scanType should use one of the Scan* constants (ScanVuln, ScanSecret, etc.).
func RecordSecurityScan(scanType, result string) {
	// P0 fix (audit 2026-11-29): validate against the known Scan*/Result*
	// constants so a corrupted caller can't create unbounded metric
	// series; unknown values collapse to "unknown".
	if !validScanType(scanType) {
		scanType = "unknown"
	}
	if !validResult(result) {
		result = "unknown"
	}
	securityScansTotal.WithLabelValues(scanType, result).Inc()
}

// validScanType reports whether s is one of the Scan* label constants.
func validScanType(s string) bool {
	switch s {
	case ScanVuln, ScanSecret, ScanDependency, ScanSBOM, ScanConfig, ScanRuntime:
		return true
	}
	return false
}

// validResult reports whether s is one of the Result* label constants.
func validResult(s string) bool {
	switch s {
	case ResultSuccess, ResultFailure, ResultBlocked, ResultError, ResultTimeout, ResultRateLimited:
		return true
	}
	return false
}

// RecordSecurityBlock is a no-op stub.
// The actual implementation is in upstream/aegisgate/pkg/metrics/metrics.go
// because the proxy (which calls this function) imports that package.
// This stub exists for API compatibility.
func RecordSecurityBlock(reason string) {
	// No-op: upstream package handles actual metrics recording
}

// SetMCPConnections sets the MCP connection count gauge to an absolute value.
func SetMCPConnections(count int) {
	mcpConnections.Set(float64(count))
}

// RecordMCPRequest records an MCP tool invocation.
// Tool names should be sanitized via SanitizeToolName() before calling.
func RecordMCPRequest(tool, result string) {
	// P0 fix (audit 2026-11-29): tool/result were previously used as
	// raw label values — a malicious or chatty tool name is a
	// cardinality bomb against the Prometheus registry. Sanitize.
	mcpRequestsTotal.WithLabelValues(SanitizeToolName(tool, nil), SanitizeClientID(result)).Inc()
}

// RecordTierRequest records a request attributed to a specific tier.
// Use the Tier* constants for the tier parameter.
func RecordTierRequest(tier string) {
	switch tier {
	case TierCommunity, TierProfessional, TierEnterprise:
		tierRequests.WithLabelValues(tier).Inc()
	default:
		// P0 fix (audit 2026-11-29): unknown tier labels are a
		// cardinality hazard; collapse instead of creating series.
		tierRequests.WithLabelValues("unknown").Inc()
	}
}

// RecordAuditEvent increments the total audit event counter.
func RecordAuditEvent() {
	auditEventsTotal.Inc()
}

// SetBuildInfo sets the build information gauge. Call once at startup.
// This creates a time series with value 1 for each unique (version, goversion, platform)
// combination, enabling discovery of deployment configurations via PromQL.
func SetBuildInfo(version, goversion, platform, commit string) {
	buildInfo.WithLabelValues(version, goversion, platform, commit).Set(1)
}

// --------------------------------------------------------------------------
// HTTP handlers
// --------------------------------------------------------------------------

// Handler returns the standard Prometheus metrics HTTP handler for the default registry.
// Mount this on /metrics to expose metrics for scraping.
func Handler() http.Handler {
	return promhttp.Handler()
}

// PushMetrics pushes all registered metrics to a Prometheus Pushgateway.
// This is optional and typically used for short-lived batch jobs that cannot
// be scraped. For long-running services, prefer pull-based scraping via Handler().
func PushMetrics(pushgatewayURL, job string) error {
	pusher := push.New(pushgatewayURL, job).
		Collector(httpRequestsTotal).
		Collector(httpRequestDuration).
		Collector(activeConnections)
	return pusher.Push()
}

// MetricsEndpoint returns the standard Prometheus endpoint path ("/metrics").
func MetricsEndpoint() string {
	return "/metrics"
}
