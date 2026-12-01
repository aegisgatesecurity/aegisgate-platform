package auth

import (
	"strings"
	"testing"
	"time"
)

// Coverage 95% stretch: proxy-service detector datacenter tracking
// and the distillation pattern detector's session-expiry sweep.
func TestProxyServiceDetectorDatacenterTracking(t *testing.T) {
	d := NewProxyServiceDetector()
	before := d.GetDatacenterIPCount()
	// An AWS-range IP (13.0.0.0/8) must be recorded exactly once.
	d.RecordDatacenterIP("13.248.1.1")
	after := d.GetDatacenterIPCount()
	if after <= before {
		t.Fatalf("datacenter IP not recorded: %d -> %d", before, after)
	}
	// Duplicate recording must not double-count (single map entry).
	d.RecordDatacenterIP("13.248.1.1")
	if d.GetDatacenterIPCount() != after {
		t.Fatalf("duplicate changed count: %d", d.GetDatacenterIPCount())
	}
	// A private/loopback IP is not a datacenter IP.
	d.RecordDatacenterIP("192.168.1.5")
	if d.GetDatacenterIPCount() != after {
		t.Fatal("private IP must not count as datacenter")
	}
}

func TestDistillationPatternDetectorCleanupExpired(t *testing.T) {
	d := NewDistillationPatternDetector()
	// Expired sessions (outside the detection window) are swept.
	// Seed a session with an aged lastSeen via the internal map —
	// the detector's public API drives sessions through Record;
	// here we pin the sweep behavior on the map directly.
	d.mu.Lock()
	d.sessions["ghost"] = &distillationSession{
		lastSeen: time.Now().Add(-d.window - time.Hour),
	}
	d.mu.Unlock()
	if removed := d.CleanupExpired(); removed != 1 {
		t.Fatalf("expired session not removed: %d", removed)
	}
	if removed := d.CleanupExpired(); removed != 0 {
		t.Fatalf("sweep must be idempotent: %d", removed)
	}
	_ = strings.Contains
}
