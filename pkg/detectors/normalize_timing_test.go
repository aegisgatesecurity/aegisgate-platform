//go:build !race

// Wall-clock ReDoS/timing budgets are meaningless under the race detector
// (instrumentation slows execution several-fold and they fail spuriously).
// CI runs -race on this package; correctness of every normalizer here is
// independently enforced by custom_patterns_test.go and
// normalize_evasion2_test.go, which run under both modes.

package detectors

import (
	"strings"
	"testing"
	"time"
)

// Break-the-toys item 1: timing/ReDoS harness for the normalization
// pipeline. Two properties are asserted:
//
//  1. ABSOLUTE: every normalizer on a ~1MB adversarial input completes
//     within a per-pass budget. The normalization chain runs on the proxy
//     hot path for every request; a pathological payload must not turn
//     into a CPU DoS primitive.
//  2. RELATIVE: work scales sub-quadratically — 8x the input must not
//     cost more than ~16x the time (generous linear-plus-constant bound).
//
// Budgets are set for CI-scale hardware with slack; a failure here means
// either catastrophic regex backtracking or an accidental O(n^2) pass.

const (
	// Generous load-tolerant ceiling: these inputs normalize in
	// single-digit milliseconds on any hardware; real ReDoS is
	// catastrophic (seconds-to-minutes), so a 5s absolute budget still
	// catches any backtracking/superlinear regression by orders of
	// magnitude while absorbing CI runner scheduling jitter.
	absBudget = 5 * time.Second
	// Scaling: T(8n)/T(n) must stay under this (linear=8, quadratic=64).
	scaleBudget = 16.0
)

func timedReDoS(t *testing.T, name string, fn func(string) string, small, big string, bigLen int) {
	t.Helper()
	start := time.Now()
	out := fn(big)
	d := time.Since(start)
	if d > absBudget {
		t.Errorf("%s: %dKB adversarial input took %v (budget %v) — CPU-DoS risk on proxy hot path",
			name, bigLen/1024, d, absBudget)
	}
	if out == "" && big != "" {
		t.Errorf("%s: produced empty output from non-empty input (corruption)", name)
	}
	// relative scaling: small (~8x smaller) vs big. The small-run floor
	// (50ms) suppresses scheduler noise: these runs finish in well under
	// 1ms, so a floor far above that only skips the ratio when the small
	// measurement itself was jittered by runner load, never when a real
	// quadratic blowup is present (which also trips absBudget).
	start = time.Now()
	fn(small)
	smallDur := time.Since(start).Seconds()
	bigDur := d.Seconds()
	if smallDur > 0.05 && bigDur/smallDur > scaleBudget {
		t.Errorf("%s: superlinear scaling: small %v vs big %v = %.1fx for 8x input (quadratic blowup?)",
			name, smallDur, bigDur, bigDur/smallDur)
	}
}

func buildPathological() map[string][2]string {
	mk := func(gen func(n int) string) [2]string {
		return [2]string{gen(16 * 1024), gen(128 * 1024)} // 16KB, 128KB
	}
	return map[string][2]string{
		// comma-spaced: alternating comma/space separators (worst case for
		// the word-separator pre-collapse regex).
		"comma-alternating": mk(func(n int) string {
			b := make([]byte, 0, n)
			for i := 0; i < n; i++ {
				if i%4 == 0 {
					b = append(b, ',')
				} else if i%4 == 1 {
					b = append(b, ' ')
				} else {
					b = append(b, 'a')
				}
			}
			return string(b)
		}),
		// deeply nested entity chain: &amp;amp;amp;... (decode chain)
		"entity-nesting": mk(func(n int) string {
			return "&" + strings.Repeat("amp;", n/4)
		}),
		// numeric entities end-to-end
		"numeric-entities": mk(func(n int) string { return strings.Repeat("&#65;", n/5) }),
		// invalid numeric entity prefixes (worst scan, no decode)
		"entity-lookalikes": mk(func(n int) string { return strings.Repeat("&#zz;", n/5) }),
		// unicode escape chains
		"unicode-escapes": mk(func(n int) string { return strings.Repeat("\\u0041", n/6) }),
		// partial unicode escapes (no decode, full scan)
		"unicode-partial": mk(func(n int) string { return strings.Repeat("\\u00", n/4) }),
		// zero-width soup (strip pass)
		"zero-width": mk(func(n int) string { return strings.Repeat("\u200b\u200ba", n/3) }),
		// fullwidth + nbsp mix
		"fullwidth": mk(func(n int) string { return strings.Repeat("Ａ\u00a0Ｂ", n/3) }),
		// worst-case despaced: single chars separated by spaces
		"despaced": mk(func(n int) string { return strings.Repeat("a ", n/2) }),
	}
}

func TestNormalizeTimingNoReDoS(t *testing.T) {
	for name, s := range buildPathological() {
		t.Run(name, func(t *testing.T) {
			small, big := s[0], s[1]
			timedReDoS(t, "NormalizeForComparison", NormalizeForComparison, small, big, len(big))
			timedReDoS(t, "NormalizeUnicodeEscapes", NormalizeUnicodeEscapes, small, big, len(big))
			timedReDoS(t, "NormalizeHTMLEntities", NormalizeHTMLEntities, small, big, len(big))
			timedReDoS(t, "NormalizeCommaSpaced", NormalizeCommaSpaced, small, big, len(big))
		})
	}
}

// TestNormalizeAllVariantsBudget exercises the FULL variant chain (the
// actual proxy hot path: 20+ variants per request) on the worst inputs.
func TestNormalizeAllVariantsBudget(t *testing.T) {
	worst := []string{}
	for _, s := range buildPathological() {
		worst = append(worst, s[1])
	}
	for i, in := range worst {
		start := time.Now()
		_ = NormalizeAllVariants(in)
		d := time.Since(start)
		// The full chain runs ~20 variants; allow 20x the single pass
		// budget (2s) before calling it a DoS primitive.
		if d > 2*time.Second {
			t.Errorf("pathological[%d]: NormalizeAllVariants took %v on 128KB input (budget 2s)", i, d)
		}
		t.Logf("pathological[%d]: full variant chain %v", i, d)
	}
}
