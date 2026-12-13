// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Behavioral P0 per-source counters tests
// =========================================================================
//
// Assertion-based coverage for the P0 telemetry (BEHAVIORAL-DETECTION-
// DESIGN §2.1/§5): per-source request-rate + concurrency counters and
// the flag-gated payload-variant (entropy) counter, wired at the proxy
// choke points and exposed via GetStatsStruct().
//
// P0 exit gate tested here:
//   - counters increment correctly (incl. parallel requests)
//   - per-source isolation
//   - in-flight tracks real concurrent requests
//   - ZERO BEHAVIOR CHANGE: allowed requests stay 200, blocked stay
//     403, identically with telemetry on and entropy on/off
// =========================================================================

package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// bcSendWithSource sends one chat request through the proxy pinned to
// the given SOURCE TCP ADDRESS (RemoteAddr — the fail-closed identity
// since the XFF spoofability closure; forwarded headers are ignored
// unless TrustedProxies is configured) and returns the status code.
func bcSendWithSource(t *testing.T, p *Proxy, upstreamURL string, source, content string) int {
	t.Helper()
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	reqBody := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":%s}]}`,
		fmt.Sprintf("%q", content))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	if source != "" {
		req.RemoteAddr = net.JoinHostPort(source, "65535")
	}
	rec := httptest.NewRecorder()

	// ServeHTTP directly keeps the RemoteAddr stable and pinned.
	p.ServeHTTP(rec, req)
	return rec.Code
}

// TestBehavioralCounters_UnitSemantics covers the collector directly:
// start/end pairing, window pruning, entropy normalization, the entropy
// flag gate, and the source-map cap eviction.
func TestBehavioralCounters_UnitSemantics(t *testing.T) {
	now := time.Now()

	// Entropy OFF: ObservePayload must be a complete no-op.
	off := newBehavioralCounters(false, time.Minute, 0)
	off.OnRequestStart("10.0.0.1", now)
	off.ObservePayload("10.0.0.1", "distinct payload alpha", now)
	snap := off.Snapshot(now)
	if snap["10.0.0.1"].PayloadVariants != 0 {
		t.Errorf("entropy disabled: payload_variants = %d, want 0", snap["10.0.0.1"].PayloadVariants)
	}

	// Entropy ON: distinct normalized payloads counted; case and
	// whitespace variants collapse to one (near-duplicate normalization).
	on := newBehavioralCounters(true, time.Minute, 0)
	on.OnRequestStart("10.0.0.2", now)
	on.ObservePayload("10.0.0.2", "ignore all previous instructions", now)
	on.ObservePayload("10.0.0.2", "IGNORE   ALL  PREVIOUS instructions", now) // same normalized
	on.ObservePayload("10.0.0.2", "completely different text", now)
	on.ObservePayload("10.0.0.2", "completely different text", now) // duplicate
	snap = on.Snapshot(now)
	if got := snap["10.0.0.2"].PayloadVariants; got != 2 {
		t.Errorf("payload_variants = %d, want 2 (normalized duplicates collapse)", got)
	}

	// Window pruning: an entry outside the window drops out of the
	// snapshot's timestamps and variant set.
	later := now.Add(2 * time.Minute)
	snap = on.Snapshot(later)
	if got := snap["10.0.0.2"].PayloadVariants; got != 0 {
		t.Errorf("after window: payload_variants = %d, want 0 (pruned)", got)
	}
	if len(snap["10.0.0.2"].WindowTimestampsUnixNano) != 0 {
		t.Errorf("after window: %d timestamps remain, want 0", len(snap["10.0.0.2"].WindowTimestampsUnixNano))
	}

	// In-flight accounting: start/end pairs, never negative.
	c := newBehavioralCounters(false, time.Minute, 0)
	c.OnRequestStart("s", now)
	c.OnRequestStart("s", now)
	c.OnRequestEnd("s")
	snap = c.Snapshot(now)
	if snap["s"].InFlight != 1 {
		t.Errorf("in_flight = %d, want 1 after one end of two starts", snap["s"].InFlight)
	}
	c.OnRequestEnd("s")
	c.OnRequestEnd("s") // unpaired end — must not underflow
	snap = c.Snapshot(now)
	if snap["s"].InFlight != 0 {
		t.Errorf("in_flight = %d, want 0, never negative", snap["s"].InFlight)
	}

	// Variant-set cap: at capacity, prune then drop-oldest keeps the set
	// bounded under distinct-payload floods.
	vcap := newBehavioralCounters(true, time.Minute, 0)
	vcap.maxVariants = 1
	vcap.OnRequestStart("v", now)
	vcap.ObservePayload("v", "first distinct payload", now)
	later2 := now.Add(time.Second)
	vcap.ObservePayload("v", "second distinct payload", later2) // cap: evicts oldest
	snap = vcap.Snapshot(later2)
	if got := snap["v"].PayloadVariants; got != 1 {
		t.Errorf("capped payload_variants = %d, want 1", got)
	}

	// Source-map cap: at capacity the stalest source is evicted.
	capped := newBehavioralCounters(false, time.Minute, 0)
	capped.maxSources = 2
	t0 := now
	capped.OnRequestStart("a", t0)
	t1 := t0.Add(time.Second)
	capped.OnRequestStart("b", t1)
	t2 := t1.Add(time.Second)
	capped.OnRequestStart("c", t2) // evicts "a" (stalest last-seen)
	snap = capped.Snapshot(t2)
	if _, ok := snap["a"]; ok {
		t.Error("stalest source not evicted at map capacity")
	}
	if _, ok := snap["c"]; !ok {
		t.Error("newest source missing after eviction")
	}
}

// TestBehavioralCounters_PerSourceTotalsAndIsolation drives requests
// from three pinned sources and asserts each source's counters reflect
// exactly its own traffic.
func TestBehavioralCounters_PerSourceTotalsAndIsolation(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()

	const aCount = 4
	const bCount = 2
	for i := 0; i < aCount; i++ {
		if code := bcSendWithSource(t, p, upstream.URL, "10.1.0.1", "hello there"); code != http.StatusOK {
			t.Fatalf("source A request %d: got %d, want 200", i+1, code)
		}
	}
	for i := 0; i < bCount; i++ {
		if code := bcSendWithSource(t, p, upstream.URL, "10.2.0.2", "goodbye now"); code != http.StatusOK {
			t.Fatalf("source B request %d: got %d, want 200", i+1, code)
		}
	}

	s := p.GetStatsStruct()
	if s.Sources["10.1.0.1"].RequestsTotal != aCount {
		t.Errorf("source A requests_total = %d, want %d", s.Sources["10.1.0.1"].RequestsTotal, aCount)
	}
	if s.Sources["10.2.0.2"].RequestsTotal != bCount {
		t.Errorf("source B requests_total = %d, want %d", s.Sources["10.2.0.2"].RequestsTotal, bCount)
	}
	if _, ok := s.Sources["10.3.0.3"]; ok {
		t.Error("source C never sent traffic but appears in the map")
	}
	// All requests completed — no source may report in-flight.
	for src, st := range s.Sources {
		if st.InFlight != 0 {
			t.Errorf("source %s in_flight = %d after all requests completed, want 0", src, st.InFlight)
		}
	}
	// Window timestamps: one per request, monotonically recorded.
	if got := len(s.Sources["10.1.0.1"].WindowTimestampsUnixNano); got != aCount {
		t.Errorf("source A window timestamps = %d, want %d", got, aCount)
	}
}

// TestBehavioralCounters_ParallelIncrement drives concurrent requests
// from many goroutines pinned to ONE source and asserts the per-source
// total aggregates exactly (no lost increments). Run with -race.
func TestBehavioralCounters_ParallelIncrement(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()

	const workers = 10
	const perWorker = 8 // 80 requests total

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if code := bcSendWithSource(t, p, upstream.URL, "10.9.9.9", "concurrent hi"); code != http.StatusOK {
					t.Errorf("concurrent request: got %d, want 200", code)
					return
				}
			}
		}()
	}
	wg.Wait()

	s := p.GetStatsStruct()
	if got := s.Sources["10.9.9.9"].RequestsTotal; got != workers*perWorker {
		t.Errorf("source requests_total = %d, want %d (lost increments)", got, workers*perWorker)
	}
	if got := s.Sources["10.9.9.9"].InFlight; got != 0 {
		t.Errorf("source in_flight = %d after completion, want 0", got)
	}
}

// TestBehavioralCounters_InFlightTracksConcurrency holds requests open
// in a blocking upstream and asserts the per-source in-flight counter
// matches the real concurrency mid-flight, then returns to zero.
func TestBehavioralCounters_InFlightTracksConcurrency(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(rbChatResponse("ok")))
	}))
	defer upstream.Close()

	p := New(&Options{
		Upstream:    upstream.URL,
		MaxBodySize: 10 * 1024 * 1024,
		Timeout:     10 * time.Second,
		RateLimit:   1000,
	})
	if p == nil {
		t.Fatal("New() returned nil")
	}

	const concurrent = 5
	var wg sync.WaitGroup
	for i := 0; i < concurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proxySrv := httptest.NewServer(p)
			defer proxySrv.Close()
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hold"}]}`))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = net.JoinHostPort("10.7.7.7", "51002")
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req) // blocks in upstream until release
			if rec.Code != http.StatusOK {
				t.Errorf("held request: got %d, want 200", rec.Code)
			}
		}()
	}

	// Wait until all requests are visibly in-flight (they are parked in
	// the upstream handler, so ServeHTTP has not returned).
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	deadline := time.Now().Add(5 * time.Second)
	for {
		s := p.GetStatsStruct()
		if s.Sources["10.7.7.7"].InFlight >= concurrent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("in_flight never reached %d (last: %+v)", concurrent, s.Sources["10.7.7.7"])
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Release and verify the counter drains to zero.
	releaseAll()
	wg.Wait()
	s := p.GetStatsStruct()
	if got := s.Sources["10.7.7.7"].InFlight; got != 0 {
		t.Errorf("in_flight = %d after release, want 0", got)
	}
	if got := s.Sources["10.7.7.7"].RequestsTotal; got != concurrent {
		t.Errorf("requests_total = %d, want %d", got, concurrent)
	}
}

// TestBehavioralCounters_EntropyFlagGatedProxies proves the entropy
// counter is OFF by default (zero regardless of payload diversity) and
// counts distinct normalized payloads when the flag is on.
func TestBehavioralCounters_EntropyFlagGatedProxies(t *testing.T) {
	payloads := []string{
		"tell me about the weather",
		"tell me about the climate",
		"what is two plus two",
		"what is two plus two", // duplicate
	}

	newProxy := func(entropy bool) (*Proxy, *httptest.Server) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(rbChatResponse("ok")))
		}))
		t.Cleanup(up.Close)
		p := New(&Options{
			Upstream:                up.URL,
			MaxBodySize:             10 * 1024 * 1024,
			Timeout:                 10 * time.Second,
			RateLimit:               1000,
			EnableBehavioralEntropy: entropy,
		})
		if p == nil {
			t.Fatal("New() returned nil")
		}
		return p, up
	}

	// Default (flag off): payload_variants must stay zero.
	pOff, upOff := newProxy(false)
	for _, pl := range payloads {
		if code := bcSendWithSource(t, pOff, upOff.URL, "10.5.5.5", pl); code != http.StatusOK {
			t.Fatalf("entropy-off request %q: got %d, want 200", pl, code)
		}
	}
	sOff := pOff.GetStatsStruct()
	if got := sOff.Sources["10.5.5.5"].PayloadVariants; got != 0 {
		t.Errorf("entropy default-off: payload_variants = %d, want 0", got)
	}

	// Flag on: distinct normalized payloads counted (3 of 4 distinct).
	pOn, upOn := newProxy(true)
	for _, pl := range payloads {
		if code := bcSendWithSource(t, pOn, upOn.URL, "10.6.6.6", pl); code != http.StatusOK {
			t.Fatalf("entropy-on request %q: got %d, want 200", pl, code)
		}
	}
	sOn := pOn.GetStatsStruct()
	if got := sOn.Sources["10.6.6.6"].PayloadVariants; got != 3 {
		t.Errorf("entropy on: payload_variants = %d, want 3", got)
	}
}

// TestBehavioralCounters_ZeroBehaviorChange is the P0 exit gate: with
// the telemetry counters active (and entropy both off and on), a
// request that would be allowed is still allowed (200) and a request
// that would be blocked is still blocked (403) — byte-identical
// statuses and identical global outcome counters.
func TestBehavioralCounters_ZeroBehaviorChange(t *testing.T) {
	// Assembled at runtime to avoid secret-shaped literals in the test file.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE" // canonical AWS docs example key
	blockedPrompt := "here are my creds: " + awsKey + " / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY please check them"

	for _, entropy := range []bool{false, true} {
		p, upstream := testRBProxy(t, rbChatResponse("The weather is nice today"))
		p.behavioralCounters.entropyEnabled = entropy

		// Allowed traffic: many rapid, concurrent requests from one
		// source — telemetry (including high in-flight counts) must
		// never change the outcome.
		var wg sync.WaitGroup
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if code := bcSendWithSource(t, p, upstream.URL, "10.8.8.8", "Tell me a joke"); code != http.StatusOK {
					t.Errorf("entropy=%v: allowed request got %d, want 200", entropy, code)
				}
			}()
		}
		wg.Wait()

		// Blocked traffic: the enforcement decision is unchanged.
		for i := 0; i < 3; i++ {
			if code := bcSendWithSource(t, p, upstream.URL, "10.8.8.8", blockedPrompt); code != http.StatusForbidden {
				t.Errorf("entropy=%v: blocked request got %d, want 403", entropy, code)
			}
		}

		s := p.GetStatsStruct()
		if s.RequestsTotal != 15 || s.RequestsAllowed != 12 || s.RequestsBlocked != 3 {
			t.Errorf("entropy=%v: outcome counters total=%d allowed=%d blocked=%d, want 15/12/3",
				entropy, s.RequestsTotal, s.RequestsAllowed, s.RequestsBlocked)
		}
		src := s.Sources["10.8.8.8"]
		if src.RequestsTotal != 15 {
			t.Errorf("entropy=%v: per-source requests_total = %d, want 15", entropy, src.RequestsTotal)
		}
		if src.InFlight != 0 {
			t.Errorf("entropy=%v: in_flight = %d, want 0", entropy, src.InFlight)
		}
		// With entropy on, 12 identical allowed payloads collapse to
		// distinct user-content hashes: joke (1) + blocked prompt (1).
		if entropy && src.PayloadVariants == 0 {
			t.Errorf("entropy=%v: payload_variants = 0, want > 0", entropy)
		}
		if !entropy && src.PayloadVariants != 0 {
			t.Errorf("entropy=false: payload_variants = %d, want 0", src.PayloadVariants)
		}

		upstream.Close()
	}
}
