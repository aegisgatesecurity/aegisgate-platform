package behavioral

import (
	"fmt"
	"math"
	"math/rand"
	"sync"
	"testing"
	"time"
)

// Break-the-toys item 3: adversarial input + concurrency + allocation
// verification for the behavioral detector.
//
// Attacks:
//   - NaN / Inf / huge / negative feature vectors
//   - wrong-length vectors (partial / oversized)
//   - clock skew (first-seen in the future, negative ages)
//   - 100k-agent churn against the eviction bound
//   - concurrent Learn/Score across goroutines
//
// Properties asserted:
//   - NEVER panics; never returns NaN Score; Result is always coherent
//   - Score path allocations stay bounded (zero-alloc hot path claim)
//   - agent map stays bounded under churn (eviction works)

func TestBehavioralBreak_AdversarialVectors(t *testing.T) {
	d, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := len(DefaultProfile().Features)
	hostile := []FeatureVector{
		make(FeatureVector, n),
		nil,
		make(FeatureVector, 0),
		make(FeatureVector, n+5),
		make(FeatureVector, n-1),
	}
	for i := range hostile[0] {
		hostile[0][i] = float64(i + 1)
	}
	// NaN/Inf/huge/negative fills
	for _, fill := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e308, -1e308, math.SmallestNonzeroFloat64} {
		fv := make(FeatureVector, n)
		for i := range fv {
			fv[i] = fill
		}
		hostile = append(hostile, fv)
	}
	for i, fv := range hostile {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("hostile vector %d panicked: %v", i, r)
				}
			}()
			d.BaselineLearn("agent-x", fv)
			res := d.Score("agent-x", fv)
			if math.IsNaN(res.Score) || math.IsInf(res.Score, 0) {
				t.Errorf("hostile vector %d: Score is NaN/Inf: %+v", i, res.Score)
			}
		}()
	}
}

func TestBehavioralBreak_NaNEverything(t *testing.T) {
	d, _ := New(nil)
	// Learn NaNs for many rounds, then score clean values — the baseline
	// must not poison the score into NaN.
	n := len(DefaultProfile().Features)
	nanVec := make(FeatureVector, n)
	for i := range nanVec {
		nanVec[i] = math.NaN()
	}
	for i := 0; i < 500; i++ {
		d.BaselineLearn("nan-agent", nanVec)
	}
	clean := make(FeatureVector, n)
	for i := range clean {
		clean[i] = 1.0
	}
	res := d.Score("nan-agent", clean)
	if math.IsNaN(res.Score) {
		t.Fatal("NaN-poisoned baseline produced NaN score on clean input")
	}
}

func TestBehavioralBreak_AgentChurnEviction(t *testing.T) {
	d, _ := New(nil)
	n := len(DefaultProfile().Features)
	fv := make(FeatureVector, n)
	for i := range fv {
		fv[i] = float64(i)
	}
	for i := 0; i < 200000; i++ {
		d.BaselineLearn(fmt.Sprintf("churn-%d", i), fv)
	}
	d.mu.Lock()
	size := len(d.baselines)
	d.mu.Unlock()
	if size > 100000 {
		t.Fatalf("eviction failed: 200k agents -> %d baselines (bound 100k)", size)
	}
}

func TestBehavioralBreak_ConcurrentLearnScore(t *testing.T) {
	d, _ := New(nil)
	n := len(DefaultProfile().Features)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(g)))
			for i := 0; i < 2000; i++ {
				fv := make(FeatureVector, n)
				for j := range fv {
					fv[j] = rng.Float64() * 100
				}
				agent := fmt.Sprintf("agent-%d", rng.Intn(50))
				d.BaselineLearn(agent, fv)
				res := d.Score(agent, fv)
				if math.IsNaN(res.Score) {
					t.Errorf("NaN score under concurrency")
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestBehavioralBreak_AllocBudget verifies the zero-alloc hot path claim:
// after warm-up, Score must not allocate.
func TestBehavioralBreak_AllocBudget(t *testing.T) {
	d, _ := New(nil)
	n := len(DefaultProfile().Features)
	fv := make(FeatureVector, n)
	for i := range fv {
		fv[i] = float64(i) + 0.5
	}
	for i := 0; i < 100; i++ {
		d.BaselineLearn("alloc-agent", fv)
		_ = d.Score("alloc-agent", fv)
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = d.Score("alloc-agent", fv)
	})
	// Budget: ONE alloc/op (the per-feature-z explainability slice).
	// The original "zero-alloc" design claim was revised 2026-11-27
	// during break-the-toys: keeping per-feature explainability in the
	// Result API is worth exactly one small allocation; true zero-alloc
	// would mean deleting the explainability surface.
	if allocs > 1 {
		t.Errorf("Score hot path allocates %.1f allocs/op (budget: 1 — explainability slice)", allocs)
	}
}

// TestBehavioralBreak_ClockSkew exercises confidence tiers with hostile
// wall clocks (first-seen in the future, zero time).
func TestBehavioralBreak_ClockSkew(t *testing.T) {
	d, _ := New(nil)
	n := len(DefaultProfile().Features)
	fv := make(FeatureVector, n)
	d.mu.Lock()
	d.baselines["skew-agent"] = &agentBaseline{
		Features:  make([]featureBaseline, n),
		FirstSeen: time.Now().Add(1000 * time.Hour), // future: negative age
		LastSeen:  time.Time{},                      // zero: pre-epoch age
		ObsCount:  1,
	}
	d.mu.Unlock()
	d.BaselineLearn("skew-agent", fv)
	res := d.Score("skew-agent", fv)
	if math.IsNaN(res.Score) {
		t.Fatal("clock skew produced NaN score")
	}
}
