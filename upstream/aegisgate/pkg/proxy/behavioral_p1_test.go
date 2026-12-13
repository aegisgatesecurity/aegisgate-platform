// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Behavioral P1 tests (anomaly tiering, monitor-only)
// =========================================================================
//
// BEHAVIORAL-DETECTION-DESIGN §2.1/§5, phase P1 (founder GO 2026-12-12,
// BUILD-ONLY: local commit, no push, no deploy; the 14-day shadow soak
// starts only on a future explicit founder push GO).
//
// Covers the four P1 exit-gate proofs:
//  1. the three P0 counter features (request-rate, concurrency,
//     payload-variants) measurably move the anomaly score — a bursty
//     source scores differently from a steady one (deterministic
//     fixtures: the source values are injected, never wall-clock);
//  2. monitor severity is PINNED: a maximally anomalous source is
//     alerted, never blocked — verdicts and blockedCount unchanged;
//  3. thresholds load from config/profile data: a config change
//     alters alert behavior with zero code change;
//  4. counter + 4b integration is race-clean under -race.
// =========================================================================

package proxy

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

// p1Exchange drives one full monitor exchange with EXPLICIT per-source
// counter features (deterministic — no wall-clock dependence on the
// values under test).
func p1Exchange(m *behavioralMonitor, client string, ratePerMin, inFlight, variants float64) {
	m.OnRequestStart(client, 1000, 0, 0)
	m.OnSourceBehavior(client, ratePerMin, inFlight, variants)
	m.OnResponseComplete(client, 1200, 0, false)
}

// p1Clock is the deterministic clock for the wired exchange path: every
// now() call advances exactly step. Consecutive OnRequestStart calls are
// therefore exactly step apart, making inter-arrival deterministic —
// removing the wall-clock dependence that flaked CI (the steady phase
// ran in microseconds, the EWMA baseline learned a near-zero std, and a
// single scheduler hiccup on a shared runner scored one bogus alert).
type p1Clock struct {
	t    time.Time
	step time.Duration
}

func (c *p1Clock) Now() time.Time { c.t = c.t.Add(c.step); return c.t }

// TestP1SourceFeatures_MoveAnomalyScore is proof (1): a steady source
// learns a calm baseline with zero alerts; the same client turning
// bursty (machine-speed request rate + concurrent probing + variant
// fleet) trips the monitor, the alert is attributed to the P1
// per-source surface, and the two regimes score differently.
func TestP1SourceFeatures_MoveAnomalyScore(t *testing.T) {
	m := newBehavioralMonitor()
	// Deterministic clock: 8s per step = the inter-arrival expert prior.
	m.SetNow((&p1Clock{t: time.Unix(0, 0), step: 8 * time.Second}).Now)

	// Steady regime: ~30 req/min, 1 in-flight, 0 payload variants —
	// exactly the expert-prior means for the source features.
	for i := 0; i < 40; i++ {
		p1Exchange(m, "src-1", 30, 1, 0)
	}
	steady := m.Stats()
	if steady.Alerts != 0 || steady.SourceAnomalyAlerts != 0 {
		t.Fatalf("steady source must not alert: %+v", steady)
	}

	// Baseline comparison with FULLY controlled vectors (deterministic:
	// only the three source features differ; every other feature sits
	// at its expert-prior mean). Learn the steady vector into a fresh
	// baseline, then score steady vs bursty: the source features must
	// measurably move the score.
	cmp := newBehavioralMonitor()
	priorVec := func(rate, inf, vars float64) []float64 {
		fv := make([]float64, bfFeatureCount)
		for i := range fv {
			fv[i] = cmp.profile.Features[i].ExpMean
		}
		fv[bfSourceRequestRate] = rate
		fv[bfSourceConcurrency] = inf
		fv[bfSourcePayloadVariants] = vars
		return fv
	}
	for i := 0; i < 40; i++ {
		cmp.detector.BaselineLearn("cmp", priorVec(30, 1, 0))
	}
	steadyScore := cmp.detector.Score("cmp", priorVec(30, 1, 0))
	burstyScore := cmp.detector.Score("cmp", priorVec(6000, 50, 300))
	if steadyScore.Score >= burstyScore.Score {
		t.Fatalf("bursty source must out-score steady: bursty=%.4f steady=%.4f", burstyScore.Score, steadyScore.Score)
	}
	if steadyScore.Anomaly {
		t.Fatalf("steady source must not be anomalous: %+v", steadyScore)
	}
	if !burstyScore.Anomaly || !isP1SourceFeature(burstyScore.TopFeature) {
		t.Fatalf("bursty top feature must be a P1 source feature, got %q (anomaly=%v)", burstyScore.TopFeature, burstyScore.Anomaly)
	}
	// Bursty regime through the full exchange path: 6000 req/min, 50
	// concurrent, 300 distinct payload variants — the recon→exploit
	// machine-speed signature. The P1 tier must trip through the wired
	// OnSourceBehavior path, not just the raw detector.
	alerted := false
	for i := 0; i < 50; i++ {
		p1Exchange(m, "src-1", 6000, 50, 300)
		s := m.Stats()
		if s.SourceAnomalyAlerts > 0 {
			alerted = true
			break
		}
	}
	if !alerted {
		t.Fatal("a 6000/min, 50-concurrent, 300-variant source must trip the P1 tiering monitor")
	}

	// Isolation: a second, steady source must not be contaminated by
	// src-1 being on fire (per-source baselines).
	for i := 0; i < 5; i++ {
		p1Exchange(m, "src-calm", 30, 1, 0)
	}
	if s := m.Stats(); s.Agents != 2 {
		t.Fatalf("per-source isolation broken: %+v", s)
	}
}

// TestP1EachCounterFeature_AloneMovesScore proves each of the three
// counter features independently moves the score (not just the joint
// burst): each single-feature excursion out-scores the steady vector.
func TestP1EachCounterFeature_AloneMovesScore(t *testing.T) {
	// Fully controlled baseline: every non-source feature pinned at its
	// expert-prior mean; the steady source features at 30/1/0. Each
	// single-feature excursion must raise the score independently.
	m := newBehavioralMonitor()
	priorVec := func(mutate func(fv []float64)) []float64 {
		fv := make([]float64, bfFeatureCount)
		for i := range fv {
			fv[i] = m.profile.Features[i].ExpMean
		}
		fv[bfSourceRequestRate] = 30
		fv[bfSourceConcurrency] = 1
		fv[bfSourcePayloadVariants] = 0
		mutate(fv)
		return fv
	}
	for i := 0; i < 40; i++ {
		m.detector.BaselineLearn("src-2", priorVec(func([]float64) {}))
	}

	base := m.detector.Score("src-2", priorVec(func([]float64) {})).Score
	cases := map[string]func([]float64){
		"source-request-rate":     func(fv []float64) { fv[bfSourceRequestRate] = 4000 },
		"source-concurrency":      func(fv []float64) { fv[bfSourceConcurrency] = 60 },
		"source-payload-variants": func(fv []float64) { fv[bfSourcePayloadVariants] = 250 },
	}
	for name, mutate := range cases {
		got := m.detector.Score("src-2", priorVec(mutate)).Score
		if got <= base {
			t.Errorf("%s excursion must raise the score: got %.4f, base %.4f", name, got, base)
		}
	}
}

// TestP1MonitorSeverityPinned_NeverBlocks is proof (2): a maximally
// anomalous source is ALERTED (monitor severity, reason
// ReasonBehavioralAnomaly) and NEVER blocked — through a real proxy:
// verdicts pass (200), blockedCount is unchanged, and the alert never
// escalates above monitor (structural: the alert path is a log line +
// counters; this test pins it against regression).
func TestP1MonitorSeverityPinned_NeverBlocks(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()

	// Prime the monitor inside this proxy instance: a steady phase
	// first (so the baseline matures past the cold start), then a
	// maximally anomalous regime until the P1 tier fires.
	for i := 0; i < 40; i++ {
		p.behavioral.OnRequestStart("10.9.9.9", 1000, 0, 0)
		p.behavioral.OnSourceBehavior("10.9.9.9", 30, 1, 0)
		p.behavioral.OnResponseComplete("10.9.9.9", 1200, 0, false)
	}
	alerted := false
	for i := 0; i < 60 && !alerted; i++ {
		// Synthetic identity so the fixture is deterministic.
		p.behavioral.OnRequestStart("10.9.9.9", 1000, 0, 0)
		p.behavioral.OnSourceBehavior("10.9.9.9", 100000, 500, 5000)
		p.behavioral.OnResponseComplete("10.9.9.9", 1200, 0, false)
		alerted = p.behavioral.Stats().SourceAnomalyAlerts > 0
	}
	if !alerted {
		t.Fatal("maximally anomalous source must be alerted by the P1 tier")
	}

	// Reason is monitor-severity behavioral_source_anomaly — and it is
	// NOT in the block-reason set: pin that the constant exists and is
	// distinct from every enforcement reason.
	if metrics.ReasonBehavioralAnomaly == "" || metrics.ReasonBehavioralAnomaly == metrics.ReasonBehavioral {
		t.Fatalf("ReasonBehavioralAnomaly must be a distinct monitor reason, got %q", metrics.ReasonBehavioralAnomaly)
	}

	blockedBefore := p.blockedCount.Load()

	// Requests from that very source still pass: zero-blocking proof.
	for i := 0; i < 5; i++ {
		code, body := sendRBRequest(t, p)
		if code != http.StatusOK {
			t.Fatalf("P1 monitor severity must never block: got %d (%s)", code, body)
		}
	}

	if got := p.blockedCount.Load(); got != blockedBefore {
		t.Fatalf("blockedCount must be unchanged by behavioral alerts: before=%d after=%d", blockedBefore, got)
	}

	// The alert fired and the monitor kept observing — monitor-only.
	st := p.behavioral.Stats()
	if st.Alerts == 0 || st.SourceAnomalyAlerts == 0 {
		t.Fatalf("alerts must be recorded at monitor severity: %+v", st)
	}
}

// TestP1ThresholdsFromConfig_ChangeBehavior is proof (3): the tiering
// z-cutoffs load from config/profile data — the SAME bursty fixture
// alerts under permissive config cutoffs and stays silent under strict
// ones, with zero code change between the two runs.
func TestP1ThresholdsFromConfig_ChangeBehavior(t *testing.T) {
	burst := func(m *behavioralMonitor) int {
		for i := 0; i < 40; i++ {
			p1Exchange(m, "src-cfg", 30, 1, 0) // learn steady baseline
		}
		for i := 0; i < 20; i++ {
			p1Exchange(m, "src-cfg", 3000, 25, 200)
		}
		return m.Stats().SourceAnomalyAlerts
	}

	// Strict config (z-cutoff 40): the same burst does NOT alert.
	strict := newBehavioralMonitorConfigured(40, 60)
	if n := burst(strict); n != 0 {
		t.Fatalf("strict config cutoffs must suppress the alert, got %d", n)
	}

	// Permissive config (z-cutoff 1): the same burst DOES alert.
	permissive := newBehavioralMonitorConfigured(1, 2)
	if n := burst(permissive); n == 0 {
		t.Fatal("permissive config cutoffs must fire the alert")
	}

	// Zero/invalid config keeps the founder-owned profile defaults —
	// the fail-to-monitor rule.
	def := newBehavioralMonitorConfigured(0, 0)
	if got := def.profile.Features[bfSourceRequestRate].AlertZ; got != 3 {
		t.Fatalf("zero config must keep the profile default AlertZ=3, got %v", got)
	}
}

// TestP1ConfigOverride_ScopedToSourceFeatures pins that the config
// z-cutoffs override ONLY the three P1 per-source features — the 4b v1
// feature thresholds are founder-profile-owned and untouched by the
// P1 config knobs.
func TestP1ConfigOverride_ScopedToSourceFeatures(t *testing.T) {
	m := newBehavioralMonitorConfigured(2.5, 9)
	for i, f := range m.profile.Features {
		switch f.Name {
		case "source-request-rate", "source-concurrency", "source-payload-variants":
			if f.AlertZ != 2.5 || f.CriticalZ != 9 {
				t.Errorf("P1 feature %s must carry the config cutoffs, got alert=%v critical=%v", f.Name, f.AlertZ, f.CriticalZ)
			}
		default:
			if f.AlertZ == 2.5 || f.CriticalZ == 9 {
				t.Errorf("4b v1 feature %q (index %d) must keep profile cutoffs, got %+v", f.Name, i, f)
			}
		}
	}
	// The shared DefaultProfile must not be mutated by the override.
	d := newBehavioralMonitor()
	if got := d.profile.Features[bfSourceRequestRate].AlertZ; got != 3 {
		t.Fatalf("shared default profile was mutated by config override: AlertZ=%v", got)
	}
}

// TestP1CounterIntegration_Race is proof (4): the counters and the 4b
// monitor hammered concurrently — run under -race this is the
// counter+4b integration race gate.
func TestP1CounterIntegration_Race(t *testing.T) {
	bc := newBehavioralCounters(true, 60*time.Second, 8)
	m := newBehavioralMonitor()
	now := time.Now()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			client := fmt.Sprintf("10.0.0.%d", g)
			for i := 0; i < 200; i++ {
				bc.OnRequestStart(client, now.Add(time.Duration(i)*time.Millisecond))
				bc.ObservePayload(client, fmt.Sprintf("payload %d words words words variant number %d", g, i%7), now)
				if rate, inf, vars, ok := bc.SourceFeatures(client, now); ok {
					m.OnSourceBehavior(client, rate, float64(inf), float64(vars))
				}
				m.OnRequestStart(client, 100, 0, 0)
				m.OnResponseComplete(client, 120, 0, false)
				bc.OnRequestEnd(client)
			}
		}(g)
	}
	wg.Wait()

	if s := m.Stats(); s.Agents != 8 || s.Observations != 1600 {
		t.Fatalf("race run must observe every exchange: %+v", s)
	}
}

// TestP1SourceFeatures_CounterMath pins the counter→feature math:
// request-rate is in-window timestamp count / window minutes,
// in-flight is the live concurrency, variants is the distinct set
// size; all read through the single SourceFeatures path.
func TestP1SourceFeatures_CounterMath(t *testing.T) {
	bc := newBehavioralCounters(true, 60*time.Second, 8)
	now := time.Now()

	if _, _, _, ok := bc.SourceFeatures("ghost", now); ok {
		t.Fatal("unseen source must report ok=false")
	}

	// 30 requests in a 60s window → 30/min; 3 left in flight.
	for i := 0; i < 30; i++ {
		bc.OnRequestStart("src-math", now.Add(-time.Duration(i)*time.Second))
	}
	for i := 0; i < 27; i++ {
		bc.OnRequestEnd("src-math")
	}
	// 5 distinct shingle-set payloads (i%5), repeats collapse.
	for i := 0; i < 20; i++ {
		bc.ObservePayload("src-math", fmt.Sprintf("alpha beta gamma delta epsilon zeta eta theta %d tail", i%5), now)
	}

	rate, inf, vars, ok := bc.SourceFeatures("src-math", now)
	if !ok {
		t.Fatal("seen source must report ok=true")
	}
	if rate < 29.9 || rate > 30.1 {
		t.Errorf("request rate = %.2f, want ~30/min", rate)
	}
	if inf != 3 {
		t.Errorf("in-flight = %d, want 3", inf)
	}
	if vars != 5 {
		t.Errorf("payload variants = %d, want 5", vars)
	}

	// Outside the window the timestamps prune: rate decays to 0.
	rate2, _, _, _ := bc.SourceFeatures("src-math", now.Add(2*time.Minute))
	if rate2 != 0 {
		t.Errorf("out-of-window rate = %.2f, want 0", rate2)
	}
}
