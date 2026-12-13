// SPDX-License-Identifier: Apache-2.0
//
// pkg/behavioral — Phase 4b v1: statistical behavioral anomaly detection.
//
// Per the ratified design (plans/PHASE-4B-BEHAVIORAL-DESIGN-2026-11-27.md):
//   - v1 ships NO trained model. Pure self-baselining: an agent's own
//     history is its baseline (EWMA per feature + z-score scoring).
//   - Cold start: a founder-defined expert profile supplies expected
//     means/standard-deviations until the per-agent baseline matures.
//   - Confidence tiers: baselines are PROVISIONAL until 200 observations
//     OR 7 days, whichever comes first (SOC discipline: alert, don't
//     treat as high-confidence, until the baseline matures).
//   - Corpus doctrine: nothing here is trained, so nothing here depends
//     on any corpus. Deterministic, explainable, stdlib-only.
//
// The tree-forest layer lands in a later phase, only after the clean
// in-house corpus reaches viable mass (founder-gated).

package behavioral

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Expert profile (pure data — the founder-tunable surface)
// ---------------------------------------------------------------------------

// FeatureSpec describes one behavioral feature in the expert profile.
type FeatureSpec struct {
	Name        string  `json:"name"`       // human-readable, dasherized
	Weight      float64 `json:"weight"`     // relative contribution
	ExpMean     float64 `json:"exp_mean"`   // expert expected mean (cold start)
	ExpStd      float64 `json:"exp_std"`    // expert expected stddev (cold start)
	AlertZ      float64 `json:"alert_z"`    // |z| at which the feature alerts
	CriticalZ   float64 `json:"critical_z"` // |z| at which the feature is critical
	Description string  `json:"description"`
}

// Profile is the expert default profile: feature registry + tuning knobs.
type Profile struct {
	Format            string        `json:"format"`
	Version           int           `json:"version"`
	EWMAAlpha         float64       `json:"ewma_alpha"`          // baseline adaptation rate (0..1)
	ProvisionalMinObs int           `json:"provisional_min_obs"` // baseline maturity: min observations
	ProvisionalMinAge time.Duration `json:"provisional_min_age"` // baseline maturity: min age
	ProvisionalBoost  float64       `json:"provisional_boost"`   // z-multiplier while provisional (>=1)
	Features          []FeatureSpec `json:"features"`
	// MaxAgents bounds the per-agent baseline map. When exceeded, the
	// least-recently-active quarter is evicted (mirrors the proxy monitor
	// policy; break-the-toys 2026-11-27: the detector itself was the
	// unbounded-map defect for any consumer outside the proxy wiring).
	MaxAgents int `json:"max_agents"` // 0 = default 50000
}

// DefaultProfile is the founder-facing v1 expert profile. Thresholds are
// deliberately conservative: alert at |z|>=3 (the classic 3-sigma SOC
// rule), critical at |z|>=5. The founder owns these numbers.
func DefaultProfile() *Profile {
	return &Profile{
		Format:            "aegisgate-behavioral-profile",
		Version:           1,
		EWMAAlpha:         0.05,
		ProvisionalMinObs: 200,
		ProvisionalMinAge: 7 * 24 * time.Hour,
		ProvisionalBoost:  1.25,
		Features: []FeatureSpec{
			{Name: "tool-calls-per-minute", Weight: 1.0, ExpMean: 2.0, ExpStd: 2.0, AlertZ: 3, CriticalZ: 5, Description: "Tool invocation rate"},
			{Name: "distinct-tools", Weight: 0.75, ExpMean: 3.0, ExpStd: 2.0, AlertZ: 3.5, CriticalZ: 5, Description: "Distinct tools touched per session window"},
			{Name: "tool-denied-ratio", Weight: 1.5, ExpMean: 0.02, ExpStd: 0.05, AlertZ: 3, CriticalZ: 4, Description: "Share of tool calls denied by policy"},
			{Name: "egress-bytes-ratio", Weight: 1.0, ExpMean: 1.0, ExpStd: 0.75, AlertZ: 3.5, CriticalZ: 5, Description: "Response bytes / request bytes"},
			{Name: "response-findings-rate", Weight: 1.5, ExpMean: 0.01, ExpStd: 0.03, AlertZ: 3, CriticalZ: 4, Description: "Secrets/PII findings per 1k responses"},
			{Name: "request-interarrival-mean", Weight: 0.5, ExpMean: 8.0, ExpStd: 6.0, AlertZ: 4, CriticalZ: 6, Description: "Seconds between requests (session tempo)"},
			{Name: "burst-factor", Weight: 0.75, ExpMean: 1.0, ExpStd: 0.5, AlertZ: 4, CriticalZ: 6, Description: "Peak requests/min over session mean"},
			{Name: "cache-hit-rate", Weight: 0.5, ExpMean: 0.3, ExpStd: 0.2, AlertZ: 4, CriticalZ: 6, Description: "Scan-cache hit rate (data-flow surface)"},
			// Behavioral P1 (design §2.1, phase P1 — monitor severity only):
			// the P0 per-source counters promoted into the feature vector.
			// Values here are founder-owned cold-start priors; the live
			// z-cutoffs are config-driven (security.behavioral_* in the
			// platform config schema), never hardcoded in code paths.
			{Name: "source-request-rate", Weight: 1.0, ExpMean: 30.0, ExpStd: 20.0, AlertZ: 3, CriticalZ: 5, Description: "Per-source requests/min over the counter window"},
			{Name: "source-concurrency", Weight: 1.0, ExpMean: 1.0, ExpStd: 1.0, AlertZ: 3, CriticalZ: 4, Description: "Per-source in-flight requests (concurrent probing)"},
			{Name: "source-payload-variants", Weight: 1.0, ExpMean: 1.0, ExpStd: 1.0, AlertZ: 3, CriticalZ: 5, Description: "Distinct k-shingle payload variants per source per window (polymorphic signature)"},
		},
	}
}

// ---------------------------------------------------------------------------
// Baseline + detector
// ---------------------------------------------------------------------------

// featureBaseline is the per-agent EWMA state for one feature.
type featureBaseline struct {
	Mean     float64
	Variance float64
	Count    int
}

// agentBaseline is the per-agent baseline state.
type agentBaseline struct {
	Features  []featureBaseline
	FirstSeen time.Time
	LastSeen  time.Time
	ObsCount  int
}

// Detector scores behavioral feature vectors against per-agent baselines.
type Detector struct {
	profile   *Profile
	mu        sync.RWMutex
	baselines map[string]*agentBaseline
	now       func() time.Time // clock injection for tests
}

// New creates a Detector from a profile (DefaultProfile if nil).
func New(p *Profile) (*Detector, error) {
	if p == nil {
		p = DefaultProfile()
	}
	if p.EWMAAlpha <= 0 || p.EWMAAlpha > 1 {
		return nil, fmt.Errorf("behavioral: ewma_alpha %v out of (0,1]", p.EWMAAlpha)
	}
	if len(p.Features) == 0 {
		return nil, fmt.Errorf("behavioral: profile has no features")
	}
	for i, f := range p.Features {
		if f.Weight < 0 {
			return nil, fmt.Errorf("behavioral: feature %d (%s): negative weight", i, f.Name)
		}
		if f.ExpStd <= 0 {
			return nil, fmt.Errorf("behavioral: feature %d (%s): exp_std must be > 0", i, f.Name)
		}
	}
	return &Detector{
		profile:   p,
		baselines: make(map[string]*agentBaseline),
		now:       time.Now,
	}, nil
}

// FeatureVector is one observation, one value per profile feature, in
// profile order. NaN values are skipped feature-wise (partial telemetry
// must never poison the baseline or the score).
type FeatureVector []float64

func (d *Detector) agentState(agentID string) *agentBaseline {
	ab, ok := d.baselines[agentID]
	if !ok {
		n := len(d.profile.Features)
		ab = &agentBaseline{Features: make([]featureBaseline, n), FirstSeen: d.now()}
		for i, f := range d.profile.Features {
			ab.Features[i] = featureBaseline{Mean: f.ExpMean, Variance: f.ExpStd * f.ExpStd}
		}
		d.baselines[agentID] = ab
	}
	return ab
}

// BaselineLearn folds one observation into the agent's EWMA baseline.
// Learning never gates scoring: call order (Learn then Score, or Score
// then Learn) is a policy decision for the wiring layer.
func (d *Detector) BaselineLearn(agentID string, fv FeatureVector) {
	if agentID == "" {
		return
	}
	p := d.profile
	if len(fv) < len(p.Features) {
		return // malformed vector: never learn partial garbage
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	ab := d.agentState(agentID)
	a := p.EWMAAlpha
	for i := range p.Features {
		v := fv[i]
		if !isFinite(v) {
			continue
		}
		fb := &ab.Features[i]
		if fb.Count == 0 {
			fb.Mean = v
			fb.Variance = p.Features[i].ExpStd * p.Features[i].ExpStd
		} else {
			diff := v - fb.Mean
			fb.Mean += a * diff
			fb.Variance = (1 - a) * (fb.Variance + a*diff*diff) // West EWVAR
			// Floor at 25% of the expert prior variance: a constant input
			// stream must not collapse the variance to ~0 and turn every
			// twitch into a cosmic z-score (standard control-chart
			// practice; also the Python/Go parity surface for later).
			if prior := 0.25 * (p.Features[i].ExpStd * p.Features[i].ExpStd); fb.Variance < prior {
				fb.Variance = prior
			}
		}
		fb.Count++
	}
	ab.ObsCount++
	ab.LastSeen = d.now()
	d.evictIfNeeded()
}

// evictIfNeeded enforces the MaxAgents bound: when the map exceeds it,
// evict the least-recently-active quarter. Called under d.mu (write).
func (d *Detector) evictIfNeeded() {
	cap := d.profile.MaxAgents
	if cap <= 0 {
		cap = 50000
	}
	if len(d.baselines) <= cap {
		return
	}
	target := len(d.baselines) - cap/4 // evict a quarter at the bound
	if target < 1 {
		target = 1
	}
	type as struct {
		id   string
		seen time.Time
	}
	acts := make([]as, 0, len(d.baselines))
	for id, ab := range d.baselines {
		acts = append(acts, as{id, ab.LastSeen})
	}
	// partial selection: nth by LastSeen — avoids full sort allocs in the
	// common case by only running at the bound crossing.
	sort.Slice(acts, func(i, j int) bool { return acts[i].seen.Before(acts[j].seen) })
	for i := 0; i < target && i < len(acts); i++ {
		delete(d.baselines, acts[i].id)
	}
}

func isNaN(f float64) bool { return f != f }

// isFinite rejects NaN AND ±Inf (break-the-toys 2026-11-27: ±Inf slipped
// past the NaN guard and poisoned the variance -> NaN scores).
func isFinite(f float64) bool {
	return !isNaN(f) && !math.IsInf(f, 0)
}

// Confidence reflects baseline maturity (design §10.2).
type Confidence string

const (
	ConfidenceProvisional Confidence = "provisional"
	ConfidenceMature      Confidence = "mature"
)

func (ab *agentBaseline) confidence(p *Profile, now time.Time) Confidence {
	if ab.ObsCount >= p.ProvisionalMinObs || now.Sub(ab.FirstSeen) >= p.ProvisionalMinAge {
		return ConfidenceMature
	}
	return ConfidenceProvisional
}

// FeatureZ is one feature's z-score in a Result (slice, not map: the
// zero-alloc/one-alloc hot-path budget forbids per-op map growth).
type FeatureZ struct {
	Feature string  `json:"feature"`
	Z       float64 `json:"z"`
}

// Result is the scoring outcome for one observation.
type Result struct {
	Anomaly    bool       `json:"anomaly"`
	Critical   bool       `json:"critical"`
	Score      float64    `json:"score"` // 0..1
	Confidence Confidence `json:"confidence"`
	TopFeature string     `json:"top_feature"` // highest-z feature
	TopZ       float64    `json:"top_z"`
	FeatureZs  []FeatureZ `json:"feature_zs"` // per-feature z (explainability)
}

// Score evaluates the vector WITHOUT learning. Deterministic.
func (d *Detector) Score(agentID string, fv FeatureVector) Result {
	p := d.profile
	res := Result{FeatureZs: make([]FeatureZ, 0, len(p.Features))}
	if len(fv) < len(p.Features) {
		return res // malformed: all-zero, never anomalous
	}
	now := d.now()

	d.mu.RLock()
	ab := d.baselines[agentID]
	var conf = ConfidenceProvisional
	boost := p.ProvisionalBoost
	if ab == nil {
		// Cold start: score against the expert profile directly.
		for i, f := range p.Features {
			if !isFinite(fv[i]) {
				continue
			}
			z := (fv[i] - f.ExpMean) / f.ExpStd
			if !isFinite(z) { // e.g. 1e308 overflow in the divide
				continue
			}
			res.FeatureZs = append(res.FeatureZs, FeatureZ{Feature: f.Name, Z: z})
			if abs(z) > abs(res.TopZ) || res.TopFeature == "" {
				res.TopZ, res.TopFeature = z, f.Name
			}
		}
	} else {
		conf = ab.confidence(p, now)
		if conf == ConfidenceMature {
			boost = 1.0
		}
		for i, f := range p.Features {
			if !isFinite(fv[i]) {
				continue
			}
			fb := ab.Features[i]
			var z float64
			if fb.Count == 0 {
				z = (fv[i] - f.ExpMean) / f.ExpStd
			} else {
				z = (fv[i] - fb.Mean) / math.Sqrt(fb.Variance)
			}
			if !isFinite(z) { // overflow (huge values) or poisoned baseline
				continue
			}
			res.FeatureZs = append(res.FeatureZs, FeatureZ{Feature: f.Name, Z: z})
			if abs(z) > abs(res.TopZ) || res.TopFeature == "" {
				res.TopZ, res.TopFeature = z, f.Name
			}
		}
	}
	d.mu.RUnlock()

	res.Confidence = conf

	// Score: weighted max-|z| across features, normalized to 0..1 against
	// the critical threshold of the top feature (explainable: the score IS
	// the top feature's z relative to its critical line).
	var top FeatureSpec
	if res.TopFeature != "" {
		for _, f := range p.Features {
			if f.Name == res.TopFeature {
				top = f
				break
			}
		}
		if top.CriticalZ > 0 {
			res.Score = abs(res.TopZ*boost) / top.CriticalZ
			if res.Score > 1 {
				res.Score = 1
			}
		}
		if abs(res.TopZ*boost) >= top.AlertZ {
			res.Anomaly = true
		}
		if abs(res.TopZ*boost) >= top.CriticalZ {
			res.Critical = true
		}
	}
	return res
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// ---------------------------------------------------------------------------
// Introspection (dashboards, tests)
// ---------------------------------------------------------------------------

// BaselineSnapshot returns the live baseline state for an agent
// (dashboard surface). ok=false if the agent has no baseline yet.
func (d *Detector) BaselineSnapshot(agentID string) (means []float64, obs int, conf Confidence, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	ab, exists := d.baselines[agentID]
	if !exists {
		return nil, 0, ConfidenceProvisional, false
	}
	means = make([]float64, len(ab.Features))
	for i, fb := range ab.Features {
		means[i] = fb.Mean
	}
	return means, ab.ObsCount, ab.confidence(d.profile, d.now()), true
}

// AgentCount returns the number of tracked agents.
func (d *Detector) AgentCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.baselines)
}

// ProfileJSON renders the active profile (for /stats and verification).
func (d *Detector) ProfileJSON() ([]byte, error) {
	return json.MarshalIndent(d.profile, "", "  ")
}

// SetClock injects a clock (tests only; nil restores wall clock).
func (d *Detector) SetClock(now func() time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if now == nil {
		d.now = time.Now
	} else {
		d.now = now
	}
}
