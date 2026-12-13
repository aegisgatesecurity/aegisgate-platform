// SPDX-License-Identifier: Apache-2.0
//
// Proxy-side behavioral wiring — Phase 4b v1 (design §8).
//
// Feeds the proxy surfaces of the behavioral profile (tool-call rate +
// distinct tools from the extractor, request tempo + burst factor,
// egress-bytes ratio, findings rate, cache-hit rate) into
// pkg/behavioral's self-baselining detector.
//
// v1 IS MONITOR-ONLY (ratified): anomalies are SOC-alert logs + stats
// counters — never request blocks and never ReasonBehavioral block
// records. Promotion to the R2 block gate happens only after the
// 14-day founder-gated shadow validation. Tool-denied-ratio (MCP
// audit surface) is filled with the expert prior mean (neutral)
// until the MCP-side wiring lands.

package proxy

import (
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	platformbehavioral "github.com/aegisgatesecurity/aegisgate-platform/pkg/behavioral"
	"github.com/aegisgatesecurity/aegisgate/pkg/metrics"
)

// behavioralFeatureOrder mirrors platformbehavioral.DefaultProfile order.
// Keep in sync with the profile (index constants make drift explicit).
const (
	bfToolCallsPerMinute = iota
	bfDistinctTools
	bfToolDeniedRatio
	bfEgressBytesRatio
	bfResponseFindingsRate
	bfRequestInterarrivalMean
	bfBurstFactor
	bfCacheHitRate
	bfFeatureCount
)

// behavioralClientState is the per-client accumulator + pending exchange.
type behavioralClientState struct {
	// EWMA-smoothed window features (raw, pre-vector)
	lastArrival   time.Time
	interarrivalS float64
	windowStart   time.Time
	windowCount   int
	peakPerMinute float64

	findingsEWMA float64 // findings per response (proxy-side surrogate)
	cacheHitEWMA float64 // 0..1
	exchanges    int

	pendingReqBytes     int
	pendingToolCalls    int
	pendingDistinctTool int
}

// behavioralMaxClients bounds the per-agent baseline map (each agent
// state is ~200 bytes; 50k agents ≈ 10 MB). Without a bound, a
// long-lived deployment serving unbounded distinct clients grows the
// map forever (founder-flagged defect, fixed 2026-11-27). When the cap
// is exceeded, the least-recently-seen quarter is evicted — evicted
// agents restart from the expert-profile cold start.
const behavioralMaxClients = 50_000

// behavioralMonitor glues proxy request telemetry to pkg/behavioral.
type behavioralMonitor struct {
	detector *platformbehavioral.Detector
	profile  *platformbehavioral.Profile

	mu      sync.Mutex
	clients map[string]*behavioralClientState

	observations  int
	alerts        int
	lowConfAlerts int
	evictedAgents int
}

func newBehavioralMonitor() *behavioralMonitor {
	profile := platformbehavioral.DefaultProfile()
	d, err := platformbehavioral.New(profile)
	if err != nil {
		// DefaultProfile is validated by its own tests; a failure here is
		// a programming error. Fail visible, never silent.
		panic(fmt.Sprintf("behavioral monitor: invalid default profile: %v", err))
	}
	return &behavioralMonitor{detector: d, profile: profile, clients: make(map[string]*behavioralClientState)}
}

func (m *behavioralMonitor) client(client string) *behavioralClientState {
	cs, ok := m.clients[client]
	if !ok {
		now := time.Now()
		cs = &behavioralClientState{windowStart: now, cacheHitEWMA: 0.3}
		m.clients[client] = cs
	}
	return cs
}

// OnRequestStart records arrival-side features (tempo, burst, request
// size, tool-call facts from the extractor) and stages the pending
// exchange. toolCalls/distinctTools are 0 when the request carries
// no tool calls.
func (m *behavioralMonitor) OnRequestStart(client string, reqBytes, toolCalls, distinctTools int) {
	if m == nil || client == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cs := m.client(client)
	now := time.Now()

	// Tempo: EWMA of inter-arrival seconds.
	if !cs.lastArrival.IsZero() {
		dt := now.Sub(cs.lastArrival).Seconds()
		if dt < 0 {
			dt = 0
		}
		if cs.interarrivalS == 0 {
			cs.interarrivalS = dt
		} else {
			cs.interarrivalS = 0.8*cs.interarrivalS + 0.2*dt
		}
	}
	cs.lastArrival = now

	// Burst factor: peak requests-per-minute over the current session.
	if now.Sub(cs.windowStart) >= time.Minute {
		cs.windowStart = now
		cs.windowCount = 0
	}
	cs.windowCount++
	rate := float64(cs.windowCount) / now.Sub(cs.windowStart).Minutes()
	if rate > cs.peakPerMinute {
		cs.peakPerMinute = rate
	}

	cs.pendingReqBytes = reqBytes
	cs.pendingToolCalls = toolCalls
	cs.pendingDistinctTool = distinctTools

	// Bounded-map guard: evict the LRU quarter when the cap is exceeded.
	if len(m.clients) > behavioralMaxClients {
		m.evictLRUQuarter()
	}
}

// evictLRUQuarter drops the 25% least-recently-seen agents. Called
// under m.mu. Evicted agents fall back to the expert cold-start
// profile on their next request — the honest cost of a bounded map.
func (m *behavioralMonitor) evictLRUQuarter() {
	type kv struct {
		id   string
		seen time.Time
	}
	all := make([]kv, 0, len(m.clients))
	for id, cs := range m.clients {
		all = append(all, kv{id, cs.lastArrival})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	n := len(all) / 4
	for _, e := range all[:n] {
		delete(m.clients, e.id)
	}
	m.evictedAgents += n
}

// OnResponseComplete closes the exchange: computes the feature vector,
// learns it into the baseline, scores it, and emits a monitor-only
// SOC alert on anomaly (never blocks; v1 is shadow).
func (m *behavioralMonitor) OnResponseComplete(client string, respBytes, findingCount int, cacheHit bool) {
	if m == nil || client == "" {
		return
	}
	m.mu.Lock()
	cs := m.client(client)

	// Egress ratio (floor the request size: a 0-byte request must not
	// produce an infinite ratio).
	reqB := float64(cs.pendingReqBytes)
	if reqB < 1 {
		reqB = 1
	}
	egressRatio := float64(respBytes) / reqB

	// Findings rate EWMA (per response; the profile semantic is per 1k
	// responses — scale here so the expert prior stays meaningful).
	cs.exchanges++
	f := 0.2*float64(findingCount) + 0.8*cs.findingsEWMA
	cs.findingsEWMA = f

	ch := 0.0
	if cacheHit {
		ch = 1.0
	}
	cs.cacheHitEWMA = 0.9*cs.cacheHitEWMA + 0.1*ch

	// Tool-call rate surrogate: tool calls observed in this request,
	// normalized to a per-minute figure using the EWMA inter-arrival
	// (a request stream with one tool call per 8s request ≈ 7.5/min).
	interval := cs.interarrivalS
	if interval <= 0 {
		interval = m.profile.Features[bfRequestInterarrivalMean].ExpMean
	}
	tcpm := float64(cs.pendingToolCalls) * 60.0 / interval

	// Build the vector. Neutral surfaces use the expert prior (no
	// anomaly signal from features we do not yet observe here).
	fv := make(platformbehavioral.FeatureVector, bfFeatureCount)
	for i := range fv {
		fv[i] = m.profile.Features[i].ExpMean
	}
	fv[bfToolCallsPerMinute] = tcpm
	fv[bfDistinctTools] = float64(cs.pendingDistinctTool)
	fv[bfEgressBytesRatio] = egressRatio
	fv[bfResponseFindingsRate] = cs.findingsEWMA
	fv[bfRequestInterarrivalMean] = interval
	fv[bfBurstFactor] = cs.peakPerMinute
	if cs.peakPerMinute > 0 {
		fv[bfBurstFactor] = cs.peakPerMinute
	}
	fv[bfCacheHitRate] = cs.cacheHitEWMA

	m.observations++

	// Learn, then score (learning first so the observation is part of the
	// baseline that judges it — same-session consistency).
	m.detector.BaselineLearn(client, fv)
	res := m.detector.Score(client, fv)

	// Reset the pending exchange.
	cs.pendingReqBytes, cs.pendingToolCalls, cs.pendingDistinctTool = 0, 0, 0

	alertsBefore := m.alerts
	if res.Anomaly {
		m.alerts++
		if res.Confidence == platformbehavioral.ConfidenceProvisional {
			m.lowConfAlerts++
		}
	}
	// Decide the alert INSIDE the lock: reading m.alerts after Unlock
	// raced concurrent exchanges (data race found by the behavioral P0
	// -race gate, 2026-12-12). Same semantics, no unsynchronized read.
	shouldAlert := res.Anomaly && m.alerts > alertsBefore
	m.mu.Unlock()

	// SOC alert (monitor-only; the block reason exists for the future
	// R2-gate promotion but v1 NEVER records it).
	if shouldAlert {
		slog.Warn("Behavioral anomaly detected (monitor-only)",
			"reason", metrics.ReasonBehavioral,
			"client", client,
			"score", fmt.Sprintf("%.3f", res.Score),
			"confidence", string(res.Confidence),
			"top_feature", res.TopFeature,
			"top_z", fmt.Sprintf("%.2f", res.TopZ),
			"critical", res.Critical,
		)
	}
}

// Stats returns monitor counters for the proxy stats surface.
type BehavioralStats struct {
	Agents        int `json:"agents"`
	Observations  int `json:"observations"`
	Alerts        int `json:"alerts"`
	LowConfAlerts int `json:"low_confidence_alerts"`
	EvictedAgents int `json:"evicted_agents"`
}

func (m *behavioralMonitor) Stats() BehavioralStats {
	if m == nil {
		return BehavioralStats{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return BehavioralStats{
		Agents:        len(m.clients),
		Observations:  m.observations,
		Alerts:        m.alerts,
		LowConfAlerts: m.lowConfAlerts,
		EvictedAgents: m.evictedAgents,
	}
}
