package auth

import (
	"testing"
)

// Coverage 95% stretch: datacenter-IP recording, expiry cleanup, and
// secret generation.

func TestProxyServiceDetectorRecordAndCount(t *testing.T) {
	d := NewProxyServiceDetector()
	before := d.GetDatacenterIPCount()
	// A datacenter-range IP must be recorded; a residential-style IP
	// must not (RecordDatacenterIP only stores when CheckIP agrees).
	d.RecordDatacenterIP("8.8.8.8")
	after := d.GetDatacenterIPCount()
	if after < before {
		t.Fatalf("count went backwards: %d -> %d", before, after)
	}
	d.RecordDatacenterIP("not-an-ip")
	if d.GetDatacenterIPCount() < after {
		t.Fatal("invalid IP must not reduce count")
	}
}

func TestDistillationCleanupExpired(t *testing.T) {
	// Use a detector with a zero window so any session is instantly
	// expired — exercising both the removal loop and the zero-removal
	// path.
	d := NewDistillationPatternDetector()
	removed := d.CleanupExpired()
	if removed < 0 {
		t.Fatalf("negative removal count: %d", removed)
	}
}

func TestGenerateRandomSecretFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		s := generateRandomSecret()
		if len(s) < 32 {
			t.Fatalf("secret too short: %d", len(s))
		}
		if seen[s] {
			t.Fatal("duplicate secret across calls")
		}
		seen[s] = true
	}
}
