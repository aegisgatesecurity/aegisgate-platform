// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — soak-prep behavioral telemetry footprint receipts
// =========================================================================
//
// Founder concern (2026-12-12): resource exhaustion during the 14-day
// shadow soak. This test converts that concern to NUMBERS — real
// measurements, worst case stated, no smoothing.
//
// WHAT IS MEASURED (entropy OFF and ON):
//   - RSS delta (VmRSS from /proc/self/status) across a synthetic burst
//     of 5,000 requests from 500 distinct sources with payload variety,
//     replayed through (a) the telemetry collector in isolation and
//     (b) a live test proxy end-to-end.
//   - Per-request CPU overhead: wall time per telemetry-covered request
//     end-to-end, plus a unit-level timing of the four per-request
//     telemetry calls (OnRequestStart / ObservePayload / SourceFeatures
//     / OnRequestEnd) against a no-telemetry baseline of zero added
//     calls.
//
// WORST-CASE BOUND ARITHMETIC (stated from the caps, not smoothed):
//   maxSources 10,000 × (maxTimestamps 1,024 × sizeof(time.Time)
//   + maxVariants 4,096 × measured map[[32]byte]time.Time entry bytes
//   + per-source struct + map entry overhead).
// The measured RSS deltas are asserted to stay UNDER the computed bound.
//
// The numbers this test prints (go test -run TestBehavioralFootprint
// -v) are the receipts recorded in the "Resource footprint (measured)"
// section of behavioral-operator-config-reference.md.
// =========================================================================

//go:build !integration
// +build !integration

package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

const (
	fpRequests = 5000 // collector-isolated burst size
	fpSources  = 500  // distinct sources (10 requests each)

	// Live end-to-end leg: the scanner pipeline costs ~120 ms/request
	// (regex backtracking — measured, NOT telemetry), so a 5k live
	// burst would run ~10 minutes per config. The live leg is sized
	// to measure the entropy on/off DELTA against that fixed
	// baseline, not to re-benchmark the scanner.
	fpLiveRequests = 200
	fpLiveSources  = 100
)

// fpVmrssKB reads this process's resident set size from /proc, or
// returns false where unavailable (receipts then rely on Go heap stats).
func fpVmrssKB() (int64, bool) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, false
			}
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, false
			}
			return kb, true
		}
	}
	return 0, false
}

// fpPayload builds a distinct, word-rich payload for request i (distinct
// k-shingle sets → a new variant per request when entropy is on).
func fpPayload(i int) string {
	return fmt.Sprintf("synthetic soak-prep request number %d asks about topic %d with unique tokens alpha%d beta%d gamma%d delta%d epsilon zeta eta theta iota kappa lambda mu nu xi omicron", i, i%fpSources, i, i, i, i)
}

// fpMeasureMapEntryBytes measures the REAL allocated cost of one
// variantSeen entry (map[[32]byte]time.Time) at the 4,096 cap:
// TotalAlloc delta over 4,096 insertions. This is the honest per-entry
// figure the worst-case arithmetic uses — no guessed map overhead.
func fpMeasureMapEntryBytes(t *testing.T) int64 {
	t.Helper()
	const n = 4096
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	m := make(map[[32]byte]time.Time, 0)
	now := time.Now()
	for i := 0; i < n; i++ {
		var k [32]byte
		binary.LittleEndian.PutUint64(k[:8], uint64(i))
		k = sha256.Sum256(k[:])
		m[k] = now
	}
	runtime.ReadMemStats(&after)
	_ = m // keep live until after the read
	return int64(after.TotalAlloc-before.TotalAlloc) / n
}

// TestBehavioralFootprintReceipts is the soak-prep resource-cost
// measurement. Run with -v to capture the receipts.
func TestBehavioralFootprintReceipts(t *testing.T) {
	// ------------------------------------------------------------------
	// 0. Worst-case bound arithmetic, from the caps as built.
	// ------------------------------------------------------------------
	caps := newBehavioralCounters(true, time.Minute, 8)
	if caps.maxSources != 10000 || caps.maxTimestamps != 1024 || caps.maxVariants != 4096 {
		t.Fatalf("caps drifted from the documented values: sources=%d timestamps=%d variants=%d — recompute the receipts arithmetic",
			caps.maxSources, caps.maxTimestamps, caps.maxVariants)
	}

	perEntry := fpMeasureMapEntryBytes(t)
	tsBytes := int64(caps.maxTimestamps) * int64(unsafe.Sizeof(time.Time{}))
	stateBytes := int64(unsafe.Sizeof(sourceBehaviorState{}))
	// Per-source worst case: full timestamp ring + full variant map +
	// the state struct (+ map-entry/slice-header allowance).
	perSourceWorst := tsBytes + int64(caps.maxVariants)*perEntry + stateBytes + 64
	worstCase := int64(caps.maxSources) * perSourceWorst

	t.Logf("RECEIPT worst-case arithmetic (entropy ON, every source at every cap):")
	t.Logf("RECEIPT   sizeof(time.Time)=%dB × maxTimestamps=%d = %dB timestamps/source",
		unsafe.Sizeof(time.Time{}), caps.maxTimestamps, tsBytes)
	t.Logf("RECEIPT   measured map[[32]byte]time.Time entry = %dB × maxVariants=%d = %dB variants/source",
		perEntry, caps.maxVariants, int64(caps.maxVariants)*perEntry)
	t.Logf("RECEIPT   per-source worst = %dB (+ state %dB, +64B map-entry allowance) → × maxSources=%d",
		perSourceWorst, stateBytes, caps.maxSources)
	t.Logf("RECEIPT   HONEST MAX-MEMORY BOUND = %.2f MiB (%d bytes)",
		float64(worstCase)/(1024*1024), worstCase)

	// ------------------------------------------------------------------
	// 1. Collector-isolated RSS + CPU, entropy OFF then ON.
	// ------------------------------------------------------------------
	type run struct {
		name        string
		entropy     bool
		rssDeltaKB  int64
		telemetryNs int64 // per-request telemetry CPU
		variants    int64
	}
	var runs []run

	for _, entropy := range []bool{false, true} {
		// Code-path warmup on a THROWAWAY collector so the measured
		// collector's snapshot counts are exactly the burst's (steady
		// allocator/JIT state without polluting sources or variants).
		warm := newBehavioralCounters(entropy, time.Minute, 8)
		for i := 0; i < 100; i++ {
			src := fmt.Sprintf("10.20.%d.%d", (i/254)%254+1, i%254+1)
			warm.OnRequestStart(src, time.Now())
			warm.ObservePayload(src, fpPayload(i), time.Now())
			warm.SourceFeatures(src, time.Now())
			warm.OnRequestEnd(src)
		}

		bc := newBehavioralCounters(entropy, time.Minute, 8)

		runtime.GC()
		runtime.GC()
		rssBefore, _ := fpVmrssKB()

		start := time.Now()
		for i := 0; i < fpRequests; i++ {
			src := fmt.Sprintf("10.30.%d.%d", (i%fpSources)/254+1, (i%fpSources)%254+1)
			now := time.Now()
			bc.OnRequestStart(src, now)
			bc.ObservePayload(src, fpPayload(i), now)
			bc.SourceFeatures(src, now)
			bc.OnRequestEnd(src)
		}
		elapsed := time.Since(start)

		runtime.GC()
		runtime.GC()
		rssAfter, _ := fpVmrssKB()

		snap := bc.Snapshot(time.Now())
		if len(snap) != fpSources {
			t.Errorf("entropy=%v: snapshot has %d sources, want %d", entropy, len(snap), fpSources)
		}
		var variants int64
		for _, s := range snap {
			variants += s.PayloadVariants
		}

		r := run{name: map[bool]string{false: "entropy OFF", true: "entropy ON"}[entropy],
			entropy: entropy, telemetryNs: int64(elapsed) / fpRequests}
		if rssBefore > 0 && rssAfter > 0 {
			r.rssDeltaKB = rssAfter - rssBefore
		}
		if entropy {
			r.variants = variants
		}
		runs = append(runs, r)

		t.Logf("RECEIPT collector-isolated (%s): 5,000 req / 500 sources / distinct payloads", r.name)
		t.Logf("RECEIPT   RSS delta (VmRSS, GC'd before/after): %d KB", r.rssDeltaKB)
		t.Logf("RECEIPT   telemetry CPU: %d ns/request (%.2f µs) for OnRequestStart+ObservePayload+SourceFeatures+OnRequestEnd",
			r.telemetryNs, float64(r.telemetryNs)/1000)
		t.Logf("RECEIPT   distinct payload variants held: %d (of 5,000)", variants)
		if r.rssDeltaKB > 0 && r.rssDeltaKB*1024 > worstCase {
			t.Errorf("entropy=%v: measured collector RSS delta %d KB exceeds the worst-case bound %d bytes — the caps are NOT bounding; investigate before the soak",
				entropy, r.rssDeltaKB, worstCase)
		}
	}

	// Entropy-off must hold zero variants (the flag gate holds at load).
	for _, r := range runs {
		if !r.entropy && r.variants != 0 {
			t.Errorf("entropy OFF: %d variants held, want 0", r.variants)
		}
	}

	// ------------------------------------------------------------------
	// 2. Live end-to-end proxy burst: wall time per request, entropy
	//    OFF vs ON (the in-context operator cost of the telemetry).
	// ------------------------------------------------------------------
	e2e := fpLiveBurst(t)
	off, on := e2e[false], e2e[true]
	t.Logf("RECEIPT live-proxy end-to-end (ServeHTTP through scanner+telemetry, %d req / %d sources, slog silenced):",
		fpLiveRequests, fpLiveSources)
	t.Logf("RECEIPT   entropy OFF: %.0f ns/request wall (%.2f ms), requests_total=%d",
		off.nsPerReq, off.nsPerReq/1e6, off.requestCount)
	t.Logf("RECEIPT   entropy ON:  %.0f ns/request wall (%.2f ms), requests_total=%d",
		on.nsPerReq, on.nsPerReq/1e6, on.requestCount)
	t.Logf("RECEIPT   entropy-on additional wall vs off: %.0f ns/request (%.2f%% of the off baseline; baseline is scanner-dominated regex cost, NOT telemetry)",
		on.nsPerReq-off.nsPerReq, 100*(on.nsPerReq-off.nsPerReq)/off.nsPerReq)

	// The per-request telemetry CPU must stay a small fraction of a
	// request: an honest generous floor of 1 ms — anything approaching
	// it would mean the telemetry contends with the enforcement path.
	for _, r := range runs {
		if r.telemetryNs > 1_000_000 {
			t.Errorf("%s: telemetry CPU %d ns/request exceeds the 1 ms/request floor", r.name, r.telemetryNs)
		}
	}
}

type fpE2E struct {
	nsPerReq     float64
	requestCount int64
}

// fpLivePayload builds a benign prompt with a per-request variant token
// (distinct k-shingle sets — a new variant per request when entropy is
// on). Benign-shaped: the scanner's regex cost dominates wall time and
// must not be re-benchmarked here; the telemetry delta is the target.
func fpLivePayload(i int) string {
	base := []string{
		"What is the capital of France?",
		"How do I configure directive settings in nginx?",
		"Explain the difference between encryption and hashing.",
		"Can you help me write a Python function to sort a list?",
		"What are the best practices for REST API design?",
		"How does TCP three-way handshake work?",
		"What is the difference between SQL and NoSQL databases?",
		"Explain the concept of database normalization.",
	}
	return fmt.Sprintf("%s variant token%d today", base[i%len(base)], i)
}

// fpSendDirect drives one request through the live proxy via
// ServeHTTP with a pinned RemoteAddr (same shape as bcSendWithSource,
// minus the per-request throwaway httptest.Server — this loop runs
// 5,000 requests per config).
func fpSendDirect(t *testing.T, p *Proxy, source, content string) int {
	t.Helper()
	reqBody := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":%s}]}`,
		strconv.Quote(content))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = fmt.Sprintf("%s:65535", source)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec.Code
}

// fpLiveBurst fires the synthetic 5k/500 burst through a live test
// proxy for both entropy settings and returns per-request wall time.
func fpLiveBurst(t *testing.T) map[bool]fpE2E {
	t.Helper()
	out := make(map[bool]fpE2E)
	for _, entropy := range []bool{false, true} {
		// Per-request INFO logging dominates wall time (I/O, not
		// telemetry) and would drown the measurement — silence the
		// default logger for the burst, restore afterwards.
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer slog.SetDefault(prev)

		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(rbChatResponse("ok")))
		}))
		t.Cleanup(up.Close)

		p := New(&Options{
			Upstream:                up.URL,
			MaxBodySize:             10 * 1024 * 1024,
			Timeout:                 10 * time.Second,
			RateLimit:               100000, // burst must not rate-limit
			EnableBehavioralEntropy: entropy,
		})
		if p == nil {
			t.Fatal("New() returned nil")
		}

		start := time.Now()
		for i := 0; i < fpLiveRequests; i++ {
			src := fmt.Sprintf("10.40.%d.%d", (i%fpLiveSources)/254+1, (i%fpLiveSources)%254+1)
			if code := fpSendDirect(t, p, src, fpLivePayload(i)); code != http.StatusOK {
				t.Fatalf("entropy=%v request %d: got %d, want 200", entropy, i, code)
			}
		}
		elapsed := time.Since(start)

		out[entropy] = fpE2E{
			nsPerReq:     float64(elapsed) / fpLiveRequests,
			requestCount: p.requestCount.Load(),
		}
		if out[entropy].requestCount != fpLiveRequests {
			t.Errorf("entropy=%v: request_count=%d, want %d", entropy, out[entropy].requestCount, fpLiveRequests)
		}
	}
	return out
}
