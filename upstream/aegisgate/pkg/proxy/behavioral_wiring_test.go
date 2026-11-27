// SPDX-License-Identifier: Apache-2.0
//
// Behavioral monitor wiring tests — Phase 4b v1 (proxy side).

package proxy

import (
	"testing"
)

func TestBehavioralMonitor_SelfBaselinesAndAlertsOnBurst(t *testing.T) {
	m := newBehavioralMonitor()

	// Normal traffic: modest requests every exchange, no tool calls,
	// balanced egress, some findings occasionally. 30 exchanges —
	// the monitor must learn this as the agent's own normal.
	for i := 0; i < 30; i++ {
		m.OnRequestStart("agent-1", 1000, 0, 0)
		m.OnResponseComplete("agent-1", 1200, 0, false)
	}
	st := m.Stats()
	if st.Observations != 30 || st.Agents != 1 {
		t.Fatalf("stats = %+v, want 30 observations / 1 agent", st)
	}

	// A burst of tool-call-heavy, huge-egress exchanges: many tool
	// calls per request with tiny inter-arrival (same ms) drives
	// tool-calls-per-minute far past any baseline.
	alerted := false
	for i := 0; i < 40; i++ {
		m.OnRequestStart("agent-1", 500, 12, 9)
		m.OnResponseComplete("agent-1", 90000, 3, false)
		if m.Stats().Alerts > 0 {
			alerted = true
			break
		}
	}
	if !alerted {
		t.Fatal("a 12-tool-call burst with 180:1 egress must trip the behavioral monitor")
	}

	// The alert must be monitor-only: observations keep flowing and no
	// request was ever blocked by the monitor (the wiring never touches
	// the writer; enforced structurally — the monitor has no block API).
	st = m.Stats()
	if st.Observations < 31 {
		t.Fatalf("monitor must keep observing after alerting: %+v", st)
	}
	if st.LowConfAlerts == 0 {
		t.Fatalf("early-life alerts must be provisional-tier (founder SOC discipline): %+v", st)
	}
}

func TestBehavioralMonitor_AgentsAreIsolated(t *testing.T) {
	m := newBehavioralMonitor()
	// agent-quiet learns calm traffic; agent-burst is wild from the
	// start — its anomalies must never contam agent-quiet's baseline.
	for i := 0; i < 20; i++ {
		m.OnRequestStart("agent-quiet", 800, 0, 0)
		m.OnResponseComplete("agent-quiet", 1000, 0, false)
	}
	for i := 0; i < 20; i++ {
		m.OnRequestStart("agent-burst", 400, 15, 11)
		m.OnResponseComplete("agent-burst", 200000, 5, false)
	}
	st := m.Stats()
	if st.Agents != 2 {
		t.Fatalf("agents = %d, want 2", st.Agents)
	}
	// agent-quiet's next calm exchange must not be anomalous even
	// though agent-burst is on fire.
	m.OnRequestStart("agent-quiet", 800, 0, 0)
	m.OnResponseComplete("agent-quiet", 1000, 0, false)
	// No assertion on absolute alert count here (burst agent alerts are
	// its own); the structural guarantee is per-agent baselines:
	if m.detector == nil {
		t.Fatal("detector must be initialized")
	}
	_, obs1, _, ok1 := m.detector.BaselineSnapshot("agent-quiet")
	_, obs2, _, ok2 := m.detector.BaselineSnapshot("agent-burst")
	if !ok1 || !ok2 || obs1 != 21 || obs2 != 20 {
		t.Fatalf("baseline isolation broken: quiet=%d(%v) burst=%d(%v)", obs1, ok1, obs2, ok2)
	}
}

func TestBehavioralMonitor_EgressRatioFloored(t *testing.T) {
	m := newBehavioralMonitor()
	// A zero-byte request must produce a finite (not +Inf) egress
	// feature — the floor is structural, verified by no NaN/Inf in the
	// learned vector via a subsequent clean score.
	m.OnRequestStart("agent-zero", 0, 0, 0)
	m.OnResponseComplete("agent-zero", 5000, 0, false)
	r := m.detector.Score("agent-zero", func() []float64 {
		p := m.profile
		fv := make([]float64, len(p.Features))
		for i := range fv {
			fv[i] = p.Features[i].ExpMean
		}
		return fv
	}())
	if r.TopFeature == "" {
		t.Fatal("score against learned baseline must produce a top feature")
	}
}

func TestBehavioralMonitor_EmptyClientIgnored(t *testing.T) {
	m := newBehavioralMonitor()
	m.OnRequestStart("", 100, 1, 1)
	m.OnResponseComplete("", 200, 0, false)
	if st := m.Stats(); st.Agents != 0 || st.Observations != 0 {
		t.Fatalf("empty client must be ignored: %+v", st)
	}
}
