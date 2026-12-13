// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Behavioral P0 per-source telemetry counters
// =========================================================================
//
// BEHAVIORAL-DETECTION-DESIGN §2.1 / §5 phase P0 (telemetry only).
//
// Cross-request, per-source behavioral counters keyed on the same
// stable identity helper used elsewhere in the proxy (getClientIP).
// Collected at the proxy request choke points:
//
//   requests_total — incremented at ServeHTTP entry, once per request,
//                    exactly like Proxy.requestCount but per source.
//   in_flight      — in-flight concurrency per source: +1 at
//                    ServeHTTP entry, -1 on ServeHTTP return (defer),
//                    so every exit path (block, rate-limit, error,
//                    pass-through) is covered.
//   window timestamps — append-only per-source timestamp log (capped)
//                    for downstream request-rate/window calculation
//                    by the stats consumer. P0 ships NO scoring: no
//                    EWMA, no z-score, no tiers, no blocking.
//   payload_variants — entropy counter (design doc §2.1 row 4):
//                    distinct near-duplicate payloads per source per
//                    window, at k-shingle granularity: the variant
//                    key is the hash of the payload's deduped
//                    k-shingle set, so small edits count as new
//                    variants while exact repeats and whitespace/case
//                    variants do not. Gated behind
//                    Options.EnableBehavioralEntropy (DEFAULT OFF, per
//                    the design doc P0 row); when the flag is off,
//                    ObservePayload is a no-op and the counter stays
//                    zero.
//
// ZERO BEHAVIOR CHANGE (P0 exit gate): these counters are write-only
// telemetry. No method on behavioralCounters returns anything that can
// influence a request decision; the proxy never reads them on the
// request path.
//
// Memory bounds (FP-tuning doctrine §3 lives in config, not constants —
// window/knob defaults here are collection mechanics, not thresholds):
// the window length, source cap, timestamp cap and variant-set cap are
// Options-configurable with safe defaults; no unbounded growth under
// spoofed-source floods.
// =========================================================================

package proxy

import (
	"crypto/sha256"
	"sort"
	"strings"
	"sync"
	"time"
)

// SourceBehaviorStats is the per-source snapshot exposed through the
// /api/v1/bridge stats shape. JSON tags are the wire contract — extend,
// never rename or drop.
type SourceBehaviorStats struct {
	RequestsTotal int64 `json:"requests_total"`
	InFlight      int64 `json:"in_flight"`
	// LastSeenUnixNano is the last request-start time for the source.
	LastSeenUnixNano int64 `json:"last_seen_unix_nano"`
	// WindowTimestampsUnixNano holds up to MaxTimestamps recent
	// request-start times for rate-window calculation by the consumer.
	WindowTimestampsUnixNano []int64 `json:"window_timestamps_unix_nano"`
	// PayloadVariants is the distinct normalized-payload count within
	// the window. Zero unless entropy collection is enabled.
	PayloadVariants int64 `json:"payload_variants"`
}

// sourceBehaviorState is the mutable per-source counter set.
type sourceBehaviorState struct {
	requestsTotal int64
	inFlight      int64
	lastSeen      time.Time
	// timestamps is a capped ring of request-start times.
	timestamps []time.Time
	// variantSeen maps normalized payload hash -> last-seen time
	// (window pruning). Only populated when entropy is enabled.
	variantSeen map[[32]byte]time.Time
}

// behavioralCounters is the P0 per-source telemetry collector.
// Concurrency-safe via a single mutex — the critical sections are
// pointer-appends and map updates, and telemetry must never contend
// measurably with the enforcement path.
type behavioralCounters struct {
	mu sync.Mutex

	// window is the retention window for timestamps and payload
	// variants. Configurable via Options.BehavioralWindow (default 60s).
	window time.Duration
	// maxSources caps the per-source map size (default 10k) so a
	// spoofed-source flood cannot grow memory unboundedly. Eviction is
	// oldest-last-seen.
	maxSources int
	// maxTimestamps caps the per-source timestamp log (default 1024).
	maxTimestamps int
	// maxVariants caps the per-source distinct-variant set (default 4096).
	maxVariants int
	// shingleK is the k-shingle word count for the payload-variant
	// (entropy) counter (design doc §2.1 "normalized-body hash at
	// k-shingle granularity"; k in config per §3; default 8).
	shingleK int
	// entropyEnabled gates the payload-variant (entropy) counter.
	// DEFAULT OFF per the design doc P0 phase row.
	entropyEnabled bool

	sources map[string]*sourceBehaviorState
}

// newBehavioralCounters builds the collector. entropyEnabled=false
// yields request-rate + concurrency telemetry only (P0 default).
// shingleK is the k-shingle word count for the payload-variant
// (entropy) counter; <= 0 falls back to the default of 8 (the design
// doc §2.1 specifies "normalized-body hash at k-shingle granularity"
// without pinning k; §3 mandates k live in config).
func newBehavioralCounters(entropyEnabled bool, window time.Duration, shingleK int) *behavioralCounters {
	if window <= 0 {
		window = 60 * time.Second
	}
	if shingleK <= 0 {
		shingleK = 8
	}
	return &behavioralCounters{
		window:         window,
		maxSources:     10000,
		maxTimestamps:  1024,
		maxVariants:    4096,
		entropyEnabled: entropyEnabled,
		shingleK:       shingleK,
		sources:        make(map[string]*sourceBehaviorState),
	}
}

// OnRequestStart records a request-start for the source: increments
// requests_total and in_flight, appends the window timestamp, and
// updates last-seen. Called once per proxied request at ServeHTTP
// entry — the same choke point as Proxy.requestCount.
func (bc *behavioralCounters) OnRequestStart(source string, now time.Time) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	st := bc.sources[source]
	if st == nil {
		// Bound the map: evict the stalest source when full.
		if len(bc.sources) >= bc.maxSources {
			bc.evictStalestLocked()
		}
		st = &sourceBehaviorState{
			variantSeen: make(map[[32]byte]time.Time),
		}
		bc.sources[source] = st
	}

	st.requestsTotal++
	st.inFlight++
	st.lastSeen = now
	st.timestamps = append(st.timestamps, now)
	if len(st.timestamps) > bc.maxTimestamps {
		// Drop from the front — keeps the most recent window.
		st.timestamps = st.timestamps[1:]
	}
}

// OnRequestEnd records a request-end for the source: decrements
// in_flight. Paired with OnRequestStart via defer in ServeHTTP so
// every exit path (block, rate-limit, body error, pass-through,
// reverse-proxy completion) releases the in-flight slot.
func (bc *behavioralCounters) OnRequestEnd(source string) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	st := bc.sources[source]
	if st == nil || st.inFlight <= 0 {
		// Never paired start/end for this source — nothing to release.
		// Guards against underflow even if call sites drift.
		return
	}
	st.inFlight--
}

// shingleSetHash computes the variant key for one payload: the SHA-256
// of the sorted, DEDUPED set of k-shingle hashes over the normalized
// text (lowercase, whitespace-collapsed). This is the design doc §2.1
// near-duplicate granularity: payloads with small edits produce
// different shingle sets (counted as distinct variants — the
// polymorphic-variant signature), while identical payloads and
// whitespace/case-only variants collapse to the same key (not new
// variants). Payloads shorter than k words hash as a single
// whole-text shingle so short prompts are still distinguishable.
func shingleSetHash(payload string, k int) [32]byte {
	normalized := strings.ToLower(strings.Join(strings.Fields(payload), " "))
	words := strings.Fields(normalized)

	if len(words) < k || k <= 0 {
		// Degenerate short payload: one whole-text shingle.
		return sha256.Sum256([]byte(normalized))
	}

	shingles := make(map[string]struct{})
	var b strings.Builder
	for i := 0; i+k <= len(words); i++ {
		b.Reset()
		for j := 0; j < k; j++ {
			if j > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(words[i+j])
		}
		shingles[b.String()] = struct{}{}
	}

	// Sort the deduped shingle set so the key is order-independent,
	// then hash the set.
	sorted := make([]string, 0, len(shingles))
	for s := range shingles {
		sorted = append(sorted, s)
	}
	sort.Strings(sorted)

	h := sha256.New()
	for _, s := range sorted {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// ObservePayload records one normalized-payload observation for the
// source (entropy counter). No-op unless entropy collection is
// enabled. The variant key is the k-shingle set hash (near-duplicate
// granularity, design doc §2.1) — see shingleSetHash.
func (bc *behavioralCounters) ObservePayload(source string, payload string, now time.Time) {
	if !bc.entropyEnabled {
		return
	}

	sum := shingleSetHash(payload, bc.shingleK)

	bc.mu.Lock()
	defer bc.mu.Unlock()

	st := bc.sources[source]
	if st == nil {
		// Payload observed outside a request-start pairing (or for an
		// evicted source) — attribute it to the source without touching
		// request counters.
		if len(bc.sources) >= bc.maxSources {
			bc.evictStalestLocked()
		}
		st = &sourceBehaviorState{
			variantSeen: make(map[[32]byte]time.Time),
		}
		bc.sources[source] = st
	}

	if _, seen := st.variantSeen[sum]; !seen {
		if len(st.variantSeen) >= bc.maxVariants {
			bc.pruneVariantsLocked(st, now)
			if len(st.variantSeen) >= bc.maxVariants {
				// Still full after pruning (clock skew guard): drop the
				// oldest entry rather than grow unboundedly.
				bc.dropOldestVariantLocked(st)
			}
		}
		st.variantSeen[sum] = now
	} else {
		st.variantSeen[sum] = now
	}
}

// Snapshot returns a copy of the per-source stats, trimmed to the
// window. Map is freshly allocated — callers own it.
func (bc *behavioralCounters) Snapshot(now time.Time) map[string]SourceBehaviorStats {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	out := make(map[string]SourceBehaviorStats, len(bc.sources))
	cutoff := now.Add(-bc.window)
	for source, st := range bc.sources {
		bc.pruneSourceLocked(st, cutoff, now)
		ts := make([]int64, 0, len(st.timestamps))
		for _, t := range st.timestamps {
			ts = append(ts, t.UnixNano())
		}
		out[source] = SourceBehaviorStats{
			RequestsTotal:            st.requestsTotal,
			InFlight:                 st.inFlight,
			LastSeenUnixNano:         st.lastSeen.UnixNano(),
			WindowTimestampsUnixNano: ts,
			PayloadVariants:          int64(len(st.variantSeen)),
		}
	}
	return out
}

// SourceFeatures returns the P1 per-source feature inputs for ONE
// source, computed inside the counters (single source of truth —
// never a second copy of the window math). request-rate is the count
// of in-window request-start timestamps normalized to requests/min;
// inFlight is the live concurrency; payloadVariants is the distinct
// in-window k-shingle variant count (0 unless entropy is enabled).
// ok=false when the source has never been seen.
//
// P1 (design §2.1/§5): these three values are the ONLY read path from
// the P0 counters, and they feed the 4b feature vector — never a
// request decision.
func (bc *behavioralCounters) SourceFeatures(source string, now time.Time) (requestRatePerMin float64, inFlight, payloadVariants int64, ok bool) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	st := bc.sources[source]
	if st == nil {
		return 0, 0, 0, false
	}
	cutoff := now.Add(-bc.window)
	bc.pruneSourceLocked(st, cutoff, now)
	if bc.window <= 0 {
		return 0, st.inFlight, int64(len(st.variantSeen)), true
	}
	requestRatePerMin = float64(len(st.timestamps)) / bc.window.Minutes()
	return requestRatePerMin, st.inFlight, int64(len(st.variantSeen)), true
}

// pruneSourceLocked drops out-of-window timestamps and variants.
func (bc *behavioralCounters) pruneSourceLocked(st *sourceBehaviorState, cutoff, now time.Time) {
	// Timestamps: find the first index inside the window.
	idx := 0
	for idx < len(st.timestamps) && st.timestamps[idx].Before(cutoff) {
		idx++
	}
	if idx > 0 {
		st.timestamps = append(st.timestamps[:0], st.timestamps[idx:]...)
	}
	// Variants: prune out-of-window entries.
	bc.pruneVariantsLocked(st, now)
}

// pruneVariantsLocked removes variant entries last seen before the
// window cutoff.
func (bc *behavioralCounters) pruneVariantsLocked(st *sourceBehaviorState, now time.Time) {
	cutoff := now.Add(-bc.window)
	for h, seen := range st.variantSeen {
		if seen.Before(cutoff) {
			delete(st.variantSeen, h)
		}
	}
}

// dropOldestVariantLocked evicts the least-recently-seen variant entry.
func (bc *behavioralCounters) dropOldestVariantLocked(st *sourceBehaviorState) {
	var oldestHash [32]byte
	var oldest time.Time
	first := true
	for h, seen := range st.variantSeen {
		if first || seen.Before(oldest) {
			oldestHash, oldest, first = h, seen, false
		}
	}
	if !first {
		delete(st.variantSeen, oldestHash)
	}
}

// evictStalestLocked removes the source with the oldest last-seen time
// when the source map is at capacity.
func (bc *behavioralCounters) evictStalestLocked() {
	var stalest string
	var stalestSeen time.Time
	first := true
	for source, st := range bc.sources {
		if first || st.lastSeen.Before(stalestSeen) {
			stalest, stalestSeen, first = source, st.lastSeen, false
		}
	}
	if !first {
		delete(bc.sources, stalest)
	}
}
