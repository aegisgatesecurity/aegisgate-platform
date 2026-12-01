package mcpserver

import (
	"testing"
	"time"
)

// Coverage 95% stretch: CleanupStale — aged tool buckets swept, empty
// session maps dropped, fresh buckets retained.
func TestToolRateLimiterCleanupStale(t *testing.T) {
	trl := NewToolRateLimiter(60, nil, 100)

	// Seed two sessions with aged buckets directly.
	trl.mu.Lock()
	trl.buckets["stale-sess"] = map[string]*toolTokenBucket{
		"old-tool": {lastRefillTime: time.Now().Add(-2 * time.Hour)},
	}
	trl.buckets["live-sess"] = map[string]*toolTokenBucket{
		"new-tool": {lastRefillTime: time.Now()},
	}
	trl.mu.Unlock()

	trl.CleanupStale(time.Hour) // behavior asserted via the map below

	trl.mu.Lock()
	defer trl.mu.Unlock()
	if _, ok := trl.buckets["stale-sess"]; ok {
		t.Fatal("stale session must be dropped entirely")
	}
	live, ok := trl.buckets["live-sess"]
	if !ok || len(live) != 1 {
		t.Fatalf("live session must be retained: %v", live)
	}
}

// updateResultString is a documented MVP no-op (blocking is primary
// mode; redaction is future work). Pin: calling it never panics and
// never changes the result.
func TestUpdateResultStringNoop(t *testing.T) {
	res := map[string]interface{}{"output": "original"}
	updateResultString(res, "REDACTED")
	if res["output"] != "original" {
		t.Fatal("MVP no-op must not alter results")
	}
}
