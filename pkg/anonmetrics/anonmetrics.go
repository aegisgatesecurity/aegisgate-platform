// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Anonymized Metrics Collection
// =========================================================================
//
// Provenance: github.com/aegisgatesecurity/aegisgate-rampart/internal/
// metrics/anonymized.go (ported 2026-11-26 — Phase 3 GAP R5).
//
// Privacy-preserving telemetry. Opt-in only. No prompt text, no PII
// values, no URLs, no user identifiers.
//
// Design principles (from Lens):
//   1. No data transmitted by default (opt-in only)
//   2. Domain hashed (SHA-256, 16 hex chars, can't reverse)
//   3. Timestamp rounded to hour (can't correlate events)
//   4. Only false positives tagged when user-confirmed
//   5. Metadata sanitized (no IPs, no sessions, no fingerprints)
//
// PLATFORM DIFFERENCE FROM RAMPART (air-gap discipline): the endpoint
// defaults to EMPTY — no-op — rather than a public URL. Operators must
// explicitly set AEGISGATE_METRICS_ENDPOINT (or pass an endpoint) for
// anything to be sent. Air-gapped deployments stay air-gapped by
// default.
// =========================================================================

package anonmetrics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// BatchSize is the number of metrics to batch before sending.
	BatchSize = 10

	// BatchTimeout is the maximum time to wait before sending a partial batch.
	BatchTimeout = 5 * time.Minute

	// HTTPTimeout for metric uploads.
	HTTPTimeout = 10 * time.Second

	// DomainHashLength (16 hex chars = 64 bits).
	DomainHashLength = 16
)

// AnonymizedMetric represents a single privacy-preserving metric.
type AnonymizedMetric struct {
	// Platform version (e.g., "5.3.0")
	Version string `json:"platform_version"`

	// Platform (e.g., "linux-amd64")
	Platform string `json:"platform"`

	// Hashed domain (SHA-256 truncated to 16 hex chars)
	DomainHash string `json:"domain_hash"`

	// Detection category (e.g., "secrets", "atlas")
	Category string `json:"category"`

	// Severity (low, medium, high, critical)
	Severity string `json:"severity"`

	// Whether the request was blocked
	Blocked bool `json:"blocked"`

	// Timestamp rounded to hour (prevents correlation)
	Hour time.Time `json:"hour"`

	// False positive flag (only set for user-confirmed FPs)
	FalsePositive bool `json:"false_positive,omitempty"`

	// User action taken (only for false positives)
	UserAction string `json:"user_action,omitempty"`
}

// Collector collects and sends anonymized metrics.
type Collector struct {
	mu          sync.Mutex
	enabled     bool
	endpoint    string
	version     string
	client      *http.Client
	queue       []AnonymizedMetric
	batchTimer  *time.Timer
	domainCache map[string]string
	ctx         context.Context
	cancel      context.CancelFunc

	// For testing
	sendFunc func([]AnonymizedMetric) error
}

// NewCollector creates a new anonymized metrics collector. With an empty
// endpoint nothing is ever sent (air-gap-safe default); metrics still
// queue and flush to the test function if configured.
func NewCollector(enabled bool, endpoint, version string) *Collector {
	ctx, cancel := context.WithCancel(context.Background())

	c := &Collector{
		enabled:     enabled,
		endpoint:    endpoint,
		version:     version,
		domainCache: make(map[string]string),
		ctx:         ctx,
		cancel:      cancel,
		client: &http.Client{
			Timeout: HTTPTimeout,
		},
		queue: make([]AnonymizedMetric, 0, BatchSize),
	}

	c.batchTimer = time.AfterFunc(BatchTimeout, c.sendBatch)
	return c
}

// RecordDetection records a detection event (anonymized).
func (c *Collector) RecordDetection(host, category, severity string, blocked bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.enabled {
		return
	}

	c.queue = append(c.queue, AnonymizedMetric{
		Version:    c.version,
		Platform:   getPlatform(),
		DomainHash: c.hashDomain(host),
		Category:   category,
		Severity:   severity,
		Blocked:    blocked,
		Hour:       time.Now().Truncate(time.Hour),
	})

	if len(c.queue) >= BatchSize {
		c.sendBatchLocked()
	}
}

// RecordFalsePositive records a user-confirmed false positive.
func (c *Collector) RecordFalsePositive(host, category, severity, action string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.enabled {
		return
	}

	c.queue = append(c.queue, AnonymizedMetric{
		Version:       c.version,
		Platform:      getPlatform(),
		DomainHash:    c.hashDomain(host),
		Category:      category,
		Severity:      severity,
		Blocked:       false,
		Hour:          time.Now().Truncate(time.Hour),
		FalsePositive: true,
		UserAction:    action,
	})

	if len(c.queue) >= BatchSize {
		c.sendBatchLocked()
	}
}

// hashDomain computes SHA-256 hash of a domain, truncated to 16 hex chars.
func (c *Collector) hashDomain(domain string) string {
	if hash, ok := c.domainCache[domain]; ok {
		return hash
	}
	normalized := NormalizeDomain(domain)
	h := sha256.Sum256([]byte(normalized))
	hash := hex.EncodeToString(h[:])[:DomainHashLength]
	c.domainCache[domain] = hash
	return hash
}

// HashDomain exposes domain hashing (used by wiring tests).
func (c *Collector) HashDomain(domain string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hashDomain(domain)
}

// NormalizeDomain normalizes a domain for hashing: lowercase, strip port,
// strip leading "www.".
func NormalizeDomain(domain string) string {
	domain = strings.ToLower(domain)
	if idx := strings.IndexByte(domain, ':'); idx != -1 {
		domain = domain[:idx]
	}
	domain = strings.TrimPrefix(domain, "www.")
	return domain
}

// sendBatch sends the current batch of metrics.
func (c *Collector) sendBatch() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendBatchLocked()
}

// sendBatchLocked sends the batch (caller must hold lock).
func (c *Collector) sendBatchLocked() {
	if len(c.queue) == 0 {
		return
	}

	batch := make([]AnonymizedMetric, len(c.queue))
	copy(batch, c.queue)
	c.queue = c.queue[:0]

	c.batchTimer.Reset(BatchTimeout)

	if c.sendFunc != nil {
		_ = c.sendFunc(batch)
		return
	}

	if c.endpoint == "" {
		// Air-gap default: no endpoint configured — drop the batch.
		// (Privacy-preserving by construction: nothing to send, nothing
		// sent.)
		return
	}

	go c.sendToEndpoint(batch)
}

// sendToEndpoint posts the batch. Failures drop the batch (no retries —
// preserves privacy and never blocks the request path).
func (c *Collector) sendToEndpoint(batch []AnonymizedMetric) {
	data, err := json.Marshal(batch)
	if err != nil {
		return
	}

	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.endpoint, bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AegisGate-Platform/"+c.version)

	resp, err := c.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	// Status not checked: preserve privacy even if the server rejects.
}

// Flush sends any pending metrics and stops the collector.
func (c *Collector) Flush() {
	c.sendBatch()
	c.cancel()
}

// Close flushes and closes the collector.
func (c *Collector) Close() error {
	c.Flush()
	return nil
}

// SetEnabled enables or disables metrics collection.
func (c *Collector) SetEnabled(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enabled = enabled
}

// IsEnabled returns whether metrics collection is enabled.
func (c *Collector) IsEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enabled
}

// GetQueueLength returns the current queue length (for testing).
func (c *Collector) GetQueueLength() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.queue)
}

// SetSendFunc sets a test send function (intercepts batches).
func (c *Collector) SetSendFunc(fn func([]AnonymizedMetric) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendFunc = fn
}

func getPlatform() string {
	return fmt.Sprintf("%s-%s", runtime.GOOS, runtime.GOARCH)
}
