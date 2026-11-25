// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Per-Tool Rate Limiter
//
// Token bucket rate limiter for per-tool-per-session rate limiting.
// Ported from standalone aegisgate-mcp guardrails.go checkToolRateLimit().
//
// Unlike the per-client rate limiter (Guard 5, fixed-window counter), this
// uses a token bucket algorithm that allows short bursts up to capacity
// while maintaining the average rate over time. This is important for
// tools that may legitimately need a burst of calls (e.g., batch file
// reads) but should not sustain high rates indefinitely.
//
// Features ported from standalone:
//   - Per-tool RPM overrides (ToolRateOverrides config map)
//   - Per-tool-per-session token buckets
//   - MaxCallsPerToolPerSession limit (separate from overall session tool count)
//   - Burst allowance (bucket capacity = RPM)
//   - Continuous token refill (tokens per second = RPM / 60)
//
// Integration: Called from GuardrailHandler after Guard 2 (session tool
// count) and before Guard 2b (tool authorization). Acts as Guard 2c.

package mcpserver

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/metrics"
)

// --------------------------------------------------------------------------
// Error codes (additional to guardrails.go)
// --------------------------------------------------------------------------

const (
	ErrPerToolSessionLimit = "per_tool_session_limit_reached"
	ErrPerToolRateLimit    = "per_tool_rate_limit_exceeded"
)

// Sentinel errors let callers classify a denial with errors.Is instead of
// matching on message text. The string constants above remain the wire
// error codes returned to MCP clients.
var (
	ErrPerToolSessionLimitErr = errors.New(ErrPerToolSessionLimit)
	ErrPerToolRateLimitErr    = errors.New(ErrPerToolRateLimit)
)

// --------------------------------------------------------------------------
// Token Bucket
// --------------------------------------------------------------------------

// toolTokenBucket is a token bucket for per-tool rate limiting.
// Unlike a fixed-window counter, the token bucket allows short bursts
// up to the capacity while maintaining the average rate over time.
// Tokens refill at a rate of RPM tokens per minute.
type toolTokenBucket struct {
	tokens         int64
	capacity       int64
	lastRefillTime time.Time
}

// allow attempts to consume one token from the bucket.
// Returns true if a token was available (request allowed), false otherwise.
// Tokens are refilled based on elapsed time since the last refill.
func (b *toolTokenBucket) allow(rpm int, now time.Time) bool {
	// Refill tokens based on elapsed time.
	// Refill rate: RPM tokens per 60 seconds.
	// tokensToAdd = elapsed_seconds * RPM / 60
	elapsed := now.Sub(b.lastRefillTime)
	if elapsed > 0 {
		refillRate := float64(rpm) / 60.0 // tokens per second
		tokensToAdd := int64(elapsed.Seconds() * refillRate)
		if tokensToAdd > 0 {
			b.tokens += tokensToAdd
			if b.tokens > b.capacity {
				b.tokens = b.capacity
			}
			b.lastRefillTime = now
		}
	}

	// Check if a token is available
	if b.tokens > 0 {
		b.tokens--
		return true
	}
	return false
}

// --------------------------------------------------------------------------
// Per-Tool Rate Limiter
// --------------------------------------------------------------------------

// ToolRateLimiter manages per-tool-per-session token buckets and per-tool
// call counts. It is thread-safe and designed to be called from the
// guardrail middleware on every tools/call request.
type ToolRateLimiter struct {
	mu sync.Mutex

	// Per-tool-per-session token buckets:
	// map[sessionID]map[toolName]*toolTokenBucket
	buckets map[string]map[string]*toolTokenBucket

	// Per-tool-per-session call counts:
	// map[sessionID]map[toolName]*int64
	callCounts map[string]map[string]*int64

	// Per-tool RPM overrides. Tools not in this map use the global RPM.
	// Keys are tool names, values are RPM limits.
	// Example: {"exec": 5, "read_file": 120}
	toolRateOverrides map[string]int

	// MaxCallsPerToolPerSession limits calls to a single tool per session.
	// 0 = unlimited.
	maxCallsPerToolPerSession int

	// Global default RPM (used when no override exists for a tool)
	defaultRPM int

	logger *slog.Logger

	// Metrics
	totalChecked        int64
	totalRateLimited    int64
	totalSessionLimited int64
}

// NewToolRateLimiter creates a new per-tool rate limiter.
//
// Parameters:
//   - defaultRPM: global default requests-per-minute (used when no override)
//   - toolRateOverrides: per-tool RPM overrides (nil = use default for all)
//   - maxCallsPerToolPerSession: max calls per tool per session (0 = unlimited)
func NewToolRateLimiter(defaultRPM int, toolRateOverrides map[string]int, maxCallsPerToolPerSession int) *ToolRateLimiter {
	trl := &ToolRateLimiter{
		buckets:                   make(map[string]map[string]*toolTokenBucket),
		callCounts:                make(map[string]map[string]*int64),
		toolRateOverrides:         toolRateOverrides,
		maxCallsPerToolPerSession: maxCallsPerToolPerSession,
		defaultRPM:                defaultRPM,
		logger:                    slog.Default().With("component", "tool-rate-limiter"),
	}
	return trl
}

// Check evaluates whether a tool call should be allowed based on:
// 1. Per-tool rate limit (token bucket with per-tool RPM override or default)
// 2. Per-tool-per-session call count limit (MaxCallsPerToolPerSession)
//
// Returns nil if the call is allowed, or an error describing why it was denied.
func (trl *ToolRateLimiter) Check(sessionID, toolName string) error {
	if trl == nil {
		return nil
	}

	trl.mu.Lock()
	defer trl.mu.Unlock()

	atomic.AddInt64(&trl.totalChecked, 1)
	now := time.Now()

	// --- Per-tool-per-session call count limit ---
	// Evaluated FIRST and independently of RPM. An RPM of 0 means "no rate
	// limit" — it does NOT mean "no cap". Returning early on rpm <= 0 before
	// this check would silently disable MaxCallsPerToolPerSession for every
	// tool without an explicit RPM, i.e. the highest-volume tools.
	//
	// The counter tracks attempts, not successes, so repeated denied calls
	// cannot be used to keep a tool's budget available.
	if trl.maxCallsPerToolPerSession > 0 {
		count := trl.getOrCreateCallCount(sessionID, toolName)
		currentCount := atomic.AddInt64(count, 1)
		if currentCount > int64(trl.maxCallsPerToolPerSession) {
			atomic.AddInt64(&trl.totalSessionLimited, 1)
			err := fmt.Errorf("%w: per-tool session limit exceeded for %s (%d/%d calls, session %s)",
				ErrPerToolSessionLimitErr, toolName, currentCount, trl.maxCallsPerToolPerSession, sessionID)
			trl.logger.Warn("per-tool session limit exceeded",
				"session_id", sessionID,
				"tool", toolName,
				"count", currentCount,
				"limit", trl.maxCallsPerToolPerSession)
			logging.Record(logging.Event{
				Type:       "tool_rate_limit",
				Severity:   logging.SeverityMedium,
				Message:    "per-tool session limit exceeded",
				User:       sessionID,
				ThreatType: ErrPerToolSessionLimit,
			})
			return err
		}
	}

	// Determine RPM for this tool (override or default)
	rpm := trl.defaultRPM
	if toolRPM, ok := trl.toolRateOverrides[toolName]; ok && toolRPM > 0 {
		rpm = toolRPM
	}

	// If RPM is 0 or negative, the token bucket is disabled for this tool
	// (the session cap above has already been applied).
	if rpm <= 0 {
		return nil
	}

	// --- Per-tool token bucket rate limit ---
	sessionBuckets, ok := trl.buckets[sessionID]
	if !ok {
		sessionBuckets = make(map[string]*toolTokenBucket)
		trl.buckets[sessionID] = sessionBuckets
	}

	bucket, ok := sessionBuckets[toolName]
	if !ok {
		// Initialize bucket with full capacity and consume first token
		capacity := int64(rpm)
		sessionBuckets[toolName] = &toolTokenBucket{
			tokens:         capacity - 1, // consume one token on creation
			capacity:       capacity,
			lastRefillTime: now,
		}
		return nil
	}

	if !bucket.allow(rpm, now) {
		atomic.AddInt64(&trl.totalRateLimited, 1)
		tool := metrics.SanitizeToolName(toolName, nil)
		metrics.RecordRateLimitHit(metrics.ServiceMCP, tool)
		err := fmt.Errorf("%w: per-tool rate limit exceeded for %s (%d RPM, session %s)",
			ErrPerToolRateLimitErr, toolName, rpm, sessionID)
		trl.logger.Warn("per-tool rate limit exceeded",
			"session_id", sessionID,
			"tool", toolName,
			"rpm", rpm)
		logging.Record(logging.Event{
			Type:       "tool_rate_limit",
			Severity:   logging.SeverityMedium,
			Message:    "per-tool rate limit exceeded",
			User:       sessionID,
			ThreatType: ErrPerToolRateLimit,
		})
		return err
	}

	return nil
}

// getOrCreateCallCount returns the per-tool call counter for a session.
// Must be called under trl.mu.Lock().
func (trl *ToolRateLimiter) getOrCreateCallCount(sessionID, toolName string) *int64 {
	sessionCounts, ok := trl.callCounts[sessionID]
	if !ok {
		sessionCounts = make(map[string]*int64)
		trl.callCounts[sessionID] = sessionCounts
	}
	if c, ok := sessionCounts[toolName]; ok {
		return c
	}
	var c int64
	sessionCounts[toolName] = &c
	return &c
}

// CleanupSession removes all rate limit state for a session.
// Called when a session is destroyed.
func (trl *ToolRateLimiter) CleanupSession(sessionID string) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	delete(trl.buckets, sessionID)
	delete(trl.callCounts, sessionID)
}

// CleanupStale removes tool buckets and call counts that haven't been
// used in the given duration. Call periodically (e.g., every 5 minutes).
func (trl *ToolRateLimiter) CleanupStale(maxIdle time.Duration) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	now := time.Now()

	for sessionID, sessionBuckets := range trl.buckets {
		for toolName, bucket := range sessionBuckets {
			if now.Sub(bucket.lastRefillTime) > maxIdle {
				delete(sessionBuckets, toolName)
			}
		}
		if len(sessionBuckets) == 0 {
			delete(trl.buckets, sessionID)
		}
	}

	// Note: call counts are not time-based, they're per-session.
	// They're cleaned up via CleanupSession when sessions are destroyed.
}

// SetToolRateOverride sets or updates a per-tool RPM override.
func (trl *ToolRateLimiter) SetToolRateOverride(toolName string, rpm int) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	if trl.toolRateOverrides == nil {
		trl.toolRateOverrides = make(map[string]int)
	}
	trl.toolRateOverrides[toolName] = rpm
}

// RemoveToolRateOverride removes a per-tool RPM override, causing the
// tool to fall back to the default RPM.
func (trl *ToolRateLimiter) RemoveToolRateOverride(toolName string) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	delete(trl.toolRateOverrides, toolName)
}

// SetDefaultRPM updates the default RPM for tools without overrides.
func (trl *ToolRateLimiter) SetDefaultRPM(rpm int) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	trl.defaultRPM = rpm
}

// SetMaxCallsPerToolPerSession updates the per-tool-per-session call limit.
func (trl *ToolRateLimiter) SetMaxCallsPerToolPerSession(max int) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	trl.maxCallsPerToolPerSession = max
}

// Stats returns current rate limiter statistics.
type ToolRateLimiterStats struct {
	TotalChecked        int64 `json:"total_checked"`
	TotalRateLimited    int64 `json:"total_rate_limited"`
	TotalSessionLimited int64 `json:"total_session_limited"`
	TrackedSessions     int   `json:"tracked_sessions"`
	TrackedTools        int   `json:"tracked_tools"`
}

// Stats returns a snapshot of the rate limiter state.
func (trl *ToolRateLimiter) Stats() ToolRateLimiterStats {
	trl.mu.Lock()
	defer trl.mu.Unlock()

	toolCount := 0
	for _, sessionBuckets := range trl.buckets {
		toolCount += len(sessionBuckets)
	}

	return ToolRateLimiterStats{
		TotalChecked:        atomic.LoadInt64(&trl.totalChecked),
		TotalRateLimited:    atomic.LoadInt64(&trl.totalRateLimited),
		TotalSessionLimited: atomic.LoadInt64(&trl.totalSessionLimited),
		TrackedSessions:     len(trl.buckets),
		TrackedTools:        toolCount,
	}
}
