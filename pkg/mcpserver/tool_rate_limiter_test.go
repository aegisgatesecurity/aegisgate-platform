// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Tool Rate Limiter Tests
//
// Tests for the per-tool token bucket rate limiter and its integration
// into the guardrail middleware chain.

package mcpserver

import (
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// === Token Bucket Tests ===

func TestTokenBucket_AllowFirstCall(t *testing.T) {
	bucket := &toolTokenBucket{
		tokens:         10,
		capacity:       10,
		lastRefillTime: time.Now(),
	}
	if !bucket.allow(60, time.Now()) {
		t.Error("first call should be allowed (tokens available)")
	}
}

func TestTokenBucket_DenyWhenEmpty(t *testing.T) {
	bucket := &toolTokenBucket{
		tokens:         0,
		capacity:       10,
		lastRefillTime: time.Now(),
	}
	if bucket.allow(60, time.Now()) {
		t.Error("should be denied when no tokens available")
	}
}

func TestTokenBucket_RefillOverTime(t *testing.T) {
	bucket := &toolTokenBucket{
		tokens:         0,
		capacity:       60,
		lastRefillTime: time.Now().Add(-65 * time.Second), // 65 seconds ago
	}
	// After 65 seconds at 60 RPM (1 token/sec), should have refilled ~65 tokens
	// (capped at capacity=60)
	if !bucket.allow(60, time.Now()) {
		t.Error("should be allowed after refill")
	}
}

func TestTokenBucket_CapCappedAtCapacity(t *testing.T) {
	bucket := &toolTokenBucket{
		tokens:         59,
		capacity:       60,
		lastRefillTime: time.Now().Add(-120 * time.Second), // 2 minutes ago
	}
	// Refill would add 120 tokens, but capacity is 60
	bucket.allow(60, time.Now())
	if bucket.tokens > 60 {
		t.Errorf("tokens should not exceed capacity: got %d", bucket.tokens)
	}
}

func TestTokenBucket_BurstThenRefill(t *testing.T) {
	rpm := 60
	capacity := int64(rpm)
	now := time.Now()
	bucket := &toolTokenBucket{
		tokens:         capacity,
		capacity:       capacity,
		lastRefillTime: now,
	}

	// Burst: consume all tokens
	for i := 0; i < rpm; i++ {
		if !bucket.allow(rpm, now) {
			t.Fatalf("call %d should be allowed during burst", i+1)
		}
	}

	// Next call should be denied (bucket empty)
	if bucket.allow(rpm, now) {
		t.Error("call after burst should be denied")
	}

	// After 2 seconds, should have refilled ~2 tokens (60/60 = 1 token/sec)
	later := now.Add(2 * time.Second)
	if !bucket.allow(rpm, later) {
		t.Error("should be allowed after refill")
	}
	if !bucket.allow(rpm, later) {
		t.Error("second call after refill should be allowed")
	}
	// Third call at the same time should be denied (only 2 tokens refilled)
	if bucket.allow(rpm, later) {
		t.Error("third call should be denied (only 2 tokens refilled)")
	}
}

// === ToolRateLimiter Tests ===

func TestToolRateLimiter_BasicAllow(t *testing.T) {
	trl := NewToolRateLimiter(60, nil, 0)
	err := trl.Check("session1", "read_file")
	if err != nil {
		t.Errorf("first call should be allowed: %v", err)
	}
}

func TestToolRateLimiter_RateLimitExceeded(t *testing.T) {
	// RPM=2 means capacity=2, so first 2 calls allowed, 3rd denied
	trl := NewToolRateLimiter(2, nil, 0)

	if err := trl.Check("s1", "tool_a"); err != nil {
		t.Errorf("call 1 should pass: %v", err)
	}
	if err := trl.Check("s1", "tool_a"); err != nil {
		t.Errorf("call 2 should pass: %v", err)
	}
	err := trl.Check("s1", "tool_a")
	if err == nil {
		t.Error("call 3 should be rate-limited")
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("error should mention rate limit: %s", err.Error())
	}
}

func TestToolRateLimiter_PerToolOverrides(t *testing.T) {
	overrides := map[string]int{
		"exec":      2,   // strict: only 2 RPM
		"read_file": 100, // generous: 100 RPM
	}
	trl := NewToolRateLimiter(60, overrides, 0)

	// exec: 2 calls allowed, 3rd denied
	trl.Check("s1", "exec")
	trl.Check("s1", "exec")
	err := trl.Check("s1", "exec")
	if err == nil {
		t.Error("exec call 3 should be rate-limited")
	}

	// read_file: many calls allowed (100 RPM)
	for i := 0; i < 50; i++ {
		if err := trl.Check("s1", "read_file"); err != nil {
			t.Errorf("read_file call %d should pass: %v", i+1, err)
		}
	}
}

func TestToolRateLimiter_PerSessionIsolation(t *testing.T) {
	trl := NewToolRateLimiter(2, nil, 0)

	// Session 1: exhaust the bucket
	trl.Check("s1", "tool_a")
	trl.Check("s1", "tool_a")
	err := trl.Check("s1", "tool_a")
	if err == nil {
		t.Error("session 1 should be rate-limited")
	}

	// Session 2: should still have full bucket
	err = trl.Check("s2", "tool_a")
	if err != nil {
		t.Errorf("session 2 should be allowed (isolated): %v", err)
	}
}

func TestToolRateLimiter_PerToolIsolation(t *testing.T) {
	trl := NewToolRateLimiter(2, nil, 0)

	// tool_a: exhaust the bucket
	trl.Check("s1", "tool_a")
	trl.Check("s1", "tool_a")
	err := trl.Check("s1", "tool_a")
	if err == nil {
		t.Error("tool_a should be rate-limited")
	}

	// tool_b: should still have full bucket (different tool)
	err = trl.Check("s1", "tool_b")
	if err != nil {
		t.Errorf("tool_b should be allowed (different tool): %v", err)
	}
}

func TestToolRateLimiter_MaxCallsPerToolPerSession(t *testing.T) {
	// MaxCallsPerToolPerSession=3, RPM=1000 (so rate limit doesn't trigger)
	trl := NewToolRateLimiter(1000, nil, 3)

	// 3 calls allowed
	for i := 0; i < 3; i++ {
		if err := trl.Check("s1", "exec"); err != nil {
			t.Errorf("call %d should pass: %v", i+1, err)
		}
	}

	// 4th call should be denied by session limit
	err := trl.Check("s1", "exec")
	if err == nil {
		t.Error("call 4 should be denied by per-tool session limit")
	}
	if !strings.Contains(err.Error(), "session limit") {
		t.Errorf("error should mention session limit: %s", err.Error())
	}

	// Different tool should still be allowed
	err = trl.Check("s1", "read_file")
	if err != nil {
		t.Errorf("different tool should be allowed: %v", err)
	}

	// Different session should still be allowed
	err = trl.Check("s2", "exec")
	if err != nil {
		t.Errorf("different session should be allowed: %v", err)
	}
}

func TestToolRateLimiter_RPMZero_Disabled(t *testing.T) {
	trl := NewToolRateLimiter(0, nil, 0)
	// RPM=0 means rate limiting disabled
	for i := 0; i < 100; i++ {
		if err := trl.Check("s1", "tool_a"); err != nil {
			t.Errorf("call %d should pass (RPM=0, disabled): %v", i+1, err)
		}
	}
}

func TestToolRateLimiter_NegativeRPM_Disabled(t *testing.T) {
	trl := NewToolRateLimiter(-1, nil, 0)
	for i := 0; i < 100; i++ {
		if err := trl.Check("s1", "tool_a"); err != nil {
			t.Errorf("call %d should pass (RPM<0, disabled): %v", i+1, err)
		}
	}
}

func TestToolRateLimiter_SetToolRateOverride(t *testing.T) {
	trl := NewToolRateLimiter(1000, nil, 0)

	// Initially high RPM, calls pass
	trl.Check("s1", "tool_a")
	trl.Check("s1", "tool_a")

	// Set strict override
	trl.SetToolRateOverride("tool_a", 2)

	// New session, new bucket with override
	trl.Check("s2", "tool_a")
	trl.Check("s2", "tool_a")
	err := trl.Check("s2", "tool_a")
	if err == nil {
		t.Error("call 3 should be rate-limited with override RPM=2")
	}
}

func TestToolRateLimiter_RemoveToolRateOverride(t *testing.T) {
	overrides := map[string]int{"tool_a": 2}
	trl := NewToolRateLimiter(1000, overrides, 0)

	// tool_a limited to 2 RPM
	trl.Check("s1", "tool_a")
	trl.Check("s1", "tool_a")
	err := trl.Check("s1", "tool_a")
	if err == nil {
		t.Error("should be rate-limited with override")
	}

	// Remove override — but existing bucket still has 0 tokens
	// New session will get default RPM
	trl.RemoveToolRateOverride("tool_a")
	err = trl.Check("s2", "tool_a")
	if err != nil {
		t.Errorf("new session should pass after override removed: %v", err)
	}
}

func TestToolRateLimiter_CleanupSession(t *testing.T) {
	trl := NewToolRateLimiter(2, nil, 3)

	// Create some state
	trl.Check("s1", "tool_a")
	trl.Check("s1", "tool_a")

	// Cleanup
	trl.CleanupSession("s1")

	// After cleanup, session should get fresh bucket
	err := trl.Check("s1", "tool_a")
	if err != nil {
		t.Errorf("should be allowed after cleanup: %v", err)
	}
}

func TestToolRateLimiter_Stats(t *testing.T) {
	trl := NewToolRateLimiter(2, nil, 0) // no per-session limit, so token bucket is the limiter

	// Make some calls
	trl.Check("s1", "tool_a") // pass (bucket: 2→1)
	trl.Check("s1", "tool_a") // pass (bucket: 1→0)
	trl.Check("s1", "tool_a") // rate-limited (bucket empty)
	trl.Check("s1", "tool_b") // pass (different tool bucket)
	trl.Check("s2", "tool_a") // pass (different session)

	stats := trl.Stats()
	if stats.TotalChecked != 5 {
		t.Errorf("expected 5 total checked, got %d", stats.TotalChecked)
	}
	if stats.TotalRateLimited != 1 {
		t.Errorf("expected 1 rate-limited, got %d", stats.TotalRateLimited)
	}
	if stats.TrackedSessions != 2 {
		t.Errorf("expected 2 tracked sessions, got %d", stats.TrackedSessions)
	}
}

func TestToolRateLimiter_NilReceiver(t *testing.T) {
	var trl *ToolRateLimiter
	err := trl.Check("s1", "tool_a")
	if err != nil {
		t.Errorf("nil receiver should not error: %v", err)
	}
}

// === GuardrailMiddleware Integration Tests ===

func TestGuardrailMiddleware_ToolRateLimitIntegration(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:         true,
		PlatformTier:    tier.TierCommunity,
		LogViolations:   true,
		AuditViolations: true,
		ToolRateOverrides: map[string]int{
			"exec": 2, // strict: only 2 RPM for exec
		},
		MaxCallsPerToolPerSession: 0, // no per-tool session limit
	}

	guard := NewGuardrailMiddleware(cfg, "test-server")

	// Verify tool rate limiter is initialized
	if guard.toolRateLimiter == nil {
		t.Fatal("tool rate limiter should be initialized")
	}

	// Check stats reflect the limiter
	stats := guard.ToolRateLimiterStats()
	if stats == nil {
		t.Fatal("tool rate limiter stats should not be nil")
	}
}

func TestGuardrailMiddleware_ToolRateLimitStats(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:           true,
		PlatformTier:      tier.TierCommunity,
		ToolRateOverrides: map[string]int{"exec": 2},
	}
	guard := NewGuardrailMiddleware(cfg, "test")

	// Check that GuardrailStats includes tool rate limit fields
	stats := guard.Stats()
	if !stats.ToolRateLimitEnabled {
		t.Error("ToolRateLimitEnabled should be true")
	}
}

func TestGuardrailMiddleware_SessionDestroyCleanup(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:           true,
		PlatformTier:      tier.TierCommunity,
		ToolRateOverrides: map[string]int{"tool_a": 2},
	}
	guard := NewGuardrailMiddleware(cfg, "test")

	// Create some rate limit state
	guard.toolRateLimiter.Check("s1", "tool_a")
	guard.toolRateLimiter.Check("s1", "tool_a")

	// Destroy the session
	guard.OnSessionCreate("s1", "agent1", "127.0.0.1:12345")
	guard.OnSessionDestroy("s1")

	// After cleanup, new calls for s1 should get fresh buckets
	err := guard.toolRateLimiter.Check("s1", "tool_a")
	if err != nil {
		t.Errorf("should be allowed after session cleanup: %v", err)
	}
}

func TestGuardrailMiddleware_SetToolRateLimiter(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
	}
	guard := NewGuardrailMiddleware(cfg, "test")

	// Replace with custom rate limiter
	custom := NewToolRateLimiter(5, map[string]int{"exec": 1}, 10)
	guard.SetToolRateLimiter(custom)

	stats := guard.ToolRateLimiterStats()
	if stats == nil {
		t.Fatal("custom rate limiter stats should not be nil")
	}
}

func TestGuardrailMiddleware_DefaultNoOverrides(t *testing.T) {
	cfg := GuardrailConfig{
		Enabled:      true,
		PlatformTier: tier.TierCommunity,
		// No ToolRateOverrides, no MaxCallsPerToolPerSession
	}
	guard := NewGuardrailMiddleware(cfg, "test")

	if guard.toolRateLimiter == nil {
		t.Fatal("tool rate limiter should be initialized even without overrides")
	}

	// Should use tier RPM as default
	// Make a call — should pass
	err := guard.toolRateLimiter.Check("s1", "any_tool")
	if err != nil {
		t.Errorf("first call should pass: %v", err)
	}
}
