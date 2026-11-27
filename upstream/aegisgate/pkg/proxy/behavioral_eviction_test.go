// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"testing"
	"time"
)

func TestBehavioralEviction_BoundsClientMap(t *testing.T) {
	m := newBehavioralMonitor()
	now := time.Now()
	m.mu.Lock()
	// seed 40 agents with staggered lastArrival; then 10 "newest"
	for i := 0; i < 40; i++ {
		cs := m.client(fmt.Sprintf("old-%d", i))
		cs.lastArrival = now.Add(-time.Duration(100-i) * time.Hour)
	}
	for i := 0; i < 10; i++ {
		cs := m.client(fmt.Sprintf("new-%d", i))
		cs.lastArrival = now
	}
	before := len(m.clients)
	m.evictLRUQuarter()
	after := len(m.clients)
	m.mu.Unlock()
	if after >= before {
		t.Fatalf("eviction did not shrink the map: %d -> %d", before, after)
	}
	// oldest agents must be gone, newest must survive. NOTE: Stats()
	// takes m.mu itself — check under the lock, then release BEFORE
	// calling Stats() (calling it while holding mu self-deadlocks;
	// fixed 2026-11-27 after the fuzz-phase timeout caught it).
	m.mu.Lock()
	if _, ok := m.clients["old-0"]; ok {
		m.mu.Unlock()
		t.Fatal("oldest agent must be evicted first")
	}
	if _, ok := m.clients["new-9"]; !ok {
		m.mu.Unlock()
		t.Fatal("newest agent must survive eviction")
	}
	m.mu.Unlock()
	st := m.Stats()
	if st.EvictedAgents == 0 {
		t.Fatal("eviction count must be recorded")
	}
}
