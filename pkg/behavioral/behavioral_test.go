// SPDX-License-Identifier: Apache-2.0
//
// pkg/behavioral tests — Phase 4b v1 statistical baselining.

package behavioral

import (
	"testing"
	"time"
)

func vec(vals ...float64) FeatureVector { return FeatureVector(vals) }

func newVec(d *Detector, vals ...float64) FeatureVector {
	// pad to profile length with profile means (missing telemetry surface
	// is represented by the expert expectation, i.e. no anomaly signal)
	p := d.profile
	if len(vals) >= len(p.Features) {
		return FeatureVector(vals)
	}
	out := make(FeatureVector, len(p.Features))
	for i := range p.Features {
		if i < len(vals) {
			out[i] = vals[i]
		} else {
			out[i] = p.Features[i].ExpMean
		}
	}
	return out
}

func TestNew_ValidatesProfile(t *testing.T) {
	if _, err := New(&Profile{EWMAAlpha: 0, Features: DefaultProfile().Features}); err == nil {
		t.Fatal("alpha=0 must be rejected")
	}
	if _, err := New(&Profile{EWMAAlpha: 0.1, Features: nil}); err == nil {
		t.Fatal("empty features must be rejected")
	}
	p := DefaultProfile()
	p.Features[0].ExpStd = 0
	if _, err := New(p); err == nil {
		t.Fatal("exp_std=0 must be rejected")
	}
	if _, err := New(nil); err != nil {
		t.Fatalf("nil profile must fall back to DefaultProfile: %v", err)
	}
}

func TestColdStart_ScoresAgainstExpertProfile(t *testing.T) {
	d, _ := New(nil)
	// tool-calls-per-minute far above the expert mean (2±2): z = (12-2)/2 = 5
	r := d.Score("agent-a", newVec(d, 12))
	if !r.Anomaly || !r.Critical {
		t.Fatalf("cold-start z=5 must be critical: %+v", r)
	}
	if r.Confidence != ConfidenceProvisional {
		t.Fatalf("cold start must be provisional: %+v", r)
	}
	// At the expert mean: no anomaly.
	r = d.Score("agent-b", newVec(d, 2))
	if r.Anomaly {
		t.Fatalf("at-expert-mean must not be anomalous: %+v", r)
	}
	if r.TopFeature != "tool-calls-per-minute" {
		t.Fatalf("top feature = %q, want tool-calls-per-minute", r.TopFeature)
	}
}

func TestBaselineLearns_AndDetectsDeviationFromOwnHistory(t *testing.T) {
	d, _ := New(nil)
	// The agent is consistently slow: 0.5 calls/min over many sessions.
	for i := 0; i < 50; i++ {
		d.BaselineLearn("slow-agent", newVec(d, 0.5))
	}
	// Its own normal is fine now.
	r := d.Score("slow-agent", newVec(d, 0.5))
	if r.Anomaly {
		t.Fatalf("own-baseline value must not be anomalous: %+v", r)
	}
	// The expert profile would call 0.5 calls/min quiet-but-fine anyway;
	// the real test: a burst of 6 calls/min is ~z>3 vs its own history.
	r = d.Score("slow-agent", newVec(d, 6.0))
	if !r.Anomaly {
		t.Fatalf("burst vs own history must be anomalous: %+v", r)
	}
	// Explainability: z's present for every feature.
	if len(r.FeatureZs) != len(d.profile.Features) {
		t.Fatalf("feature z map = %d, want %d", len(r.FeatureZs), len(d.profile.Features))
	}
}

func TestProvisionalBoost_AndMaturityTransition(t *testing.T) {
	d, _ := New(nil)
	now := time.Now()
	d.SetClock(func() time.Time { return now })
	for i := 0; i < 100; i++ { // 100 obs < 200 → provisional
		d.BaselineLearn("agent-x", newVec(d, 2))
	}
	_, _, conf, _ := d.BaselineSnapshot("agent-x")
	if conf != ConfidenceProvisional {
		t.Fatalf("100 obs must still be provisional: %v", conf)
	}
	// Provisional scoring uses the boost: mild deviation amplified.
	// Baseline mean ~2, floored variance ~1 (25% of expert prior) ->
	// value 5 => z=3, boosted 3.75 (anomaly, sub-critical).
	rProv := d.Score("agent-x", newVec(d, 5))
	if !rProv.Anomaly || rProv.Critical {
		t.Fatalf("provisional boosted z=3.75 must alert but not be critical: %+v", rProv)
	}
	// Age the baseline past 7 days WITHOUT more observations: maturity
	// flips by age (whichever-first rule).
	d.SetClock(func() time.Time { return now.Add(8 * 24 * time.Hour) })
	_, _, conf, _ = d.BaselineSnapshot("agent-x")
	if conf != ConfidenceMature {
		t.Fatalf("8-day-old baseline must be mature: %v", conf)
	}
	// Mature scoring: no boost (z=3 exactly at alert, below boosted).
	rMat := d.Score("agent-x", newVec(d, 5))
	if rMat.Confidence != ConfidenceMature {
		t.Fatalf("expected mature confidence: %+v", rMat)
	}
	if rMat.Score >= rProv.Score && rProv.Score > 0 {
		t.Fatalf("mature score (%v) must be <= provisional boosted score (%v)", rMat.Score, rProv.Score)
	}
}

func TestNaNVectors_NeverLearnNeverScore(t *testing.T) {
	d, _ := New(nil)
	p := d.profile
	fv := make(FeatureVector, len(p.Features))
	for i := range fv {
		fv[i] = p.Features[i].ExpMean
	}
	fv[0] = NaN()
	d.BaselineLearn("nan-agent", fv)
	_, obs, _, ok := d.BaselineSnapshot("nan-agent")
	if !ok || obs != 1 {
		t.Fatalf("NaN feature must not block learning of other features: obs=%d ok=%v", obs, ok)
	}
	// z-map skips NaN features; never anomalous from NaN alone.
	r := d.Score("nan-agent", fv)
	for _, fz := range r.FeatureZs {
		if fz.Feature == "tool-calls-per-minute" {
			t.Fatal("NaN feature must not produce a z")
		}
	}
}

func TestDeterminism(t *testing.T) {
	// Same profile + same observations → identical scores, feature order.
	mk := func() *Detector {
		d, _ := New(nil)
		var clock time.Time = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
		d.SetClock(func() time.Time { return clock })
		for i := 0; i < 30; i++ {
			d.BaselineLearn("det", newVec(d, float64(i%4)+1))
		}
		return d
	}
	a, b := mk(), mk()
	ra := a.Score("det", newVec(a, 9))
	rb := b.Score("det", newVec(b, 9))
	if ra.Score != rb.Score || ra.Anomaly != rb.Anomaly || ra.TopZ != rb.TopZ {
		t.Fatalf("non-deterministic: %+v vs %+v", ra, rb)
	}
}

func NaN() float64 {
	var zero float64
	return zero / zero
}
