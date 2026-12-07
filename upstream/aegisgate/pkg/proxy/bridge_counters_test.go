// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Wired request outcome counters tests
// =========================================================================
//
// Assertion-based coverage for the 2026-12-07 fix that wires the
// /api/v1/bridge dashboard counters into the proxy enforcement path:
//
//   total_requests — Proxy.requestCount (ServeHTTP entry)
//   blocked        — Proxy.blockedCount (recordBlock, the single
//                    enforcement choke point)
//   allowed        — Proxy.allowedCount (modifyResponse, the single
//                    response choke point, non-blocked exits only)
//
// The tests drive real requests through ServeHTTP (allowed + blocked)
// and assert GetStatsStruct() reports the exact counts, plus a
// negative test proving no request is ever counted twice.
// =========================================================================

package proxy

import (
	"net/http"
	"sync"
	"testing"
)

// TestProxyCounters_BlockedAndAllowed_ExactCounts drives mixed traffic
// through the proxy and asserts the wired counters report exactly what
// was sent: 5 allowed requests and 3 blocked requests.
func TestProxyCounters_BlockedAndAllowed_ExactCounts(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("The weather is nice today"))
	defer upstream.Close()

	const wantAllowed = 5
	const wantBlocked = 3

	for i := 0; i < wantAllowed; i++ {
		if code := sendRBContent(t, p, "Tell me a joke"); code != http.StatusOK {
			t.Fatalf("allowed request %d: got status %d, want 200", i+1, code)
		}
	}
	for i := 0; i < wantBlocked; i++ {
		if code := emSecretStatus(t, p); code != http.StatusForbidden {
			t.Fatalf("blocked request %d: got status %d, want 403", i+1, code)
		}
	}

	s := p.GetStatsStruct()
	if s.RequestsTotal != wantAllowed+wantBlocked {
		t.Errorf("RequestsTotal = %d, want %d", s.RequestsTotal, wantAllowed+wantBlocked)
	}
	if s.RequestsAllowed != wantAllowed {
		t.Errorf("RequestsAllowed = %d, want %d", s.RequestsAllowed, wantAllowed)
	}
	if s.RequestsBlocked != wantBlocked {
		t.Errorf("RequestsBlocked = %d, want %d", s.RequestsBlocked, wantBlocked)
	}
}

// TestProxyCounters_NoDoubleCount is the negative test: a request must
// be counted exactly once per outcome, never both allowed and blocked.
// Covers both block directions:
//   - request-side block: never reaches modifyResponse, so allowed
//     must not increment
//   - response-side block: the request IS forwarded (modifyResponse
//     runs), but the block path must suppress the allowed increment
func TestProxyCounters_NoDoubleCount(t *testing.T) {
	// Request-side block (leaked credentials in the prompt). The key is
	// assembled at runtime to avoid secret-shaped literals in the test
	// file.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE" // canonical AWS docs example key
	blockedPrompt := "here are my creds: " + awsKey + " / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY please check them"

	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()
	if code := sendRBContent(t, p, blockedPrompt); code != http.StatusForbidden {
		t.Fatalf("request-side block: got status %d, want 403", code)
	}
	s := p.GetStatsStruct()
	if s.RequestsTotal != 1 || s.RequestsAllowed != 0 || s.RequestsBlocked != 1 {
		t.Errorf("request-side block: got total=%d allowed=%d blocked=%d, want 1/0/1",
			s.RequestsTotal, s.RequestsAllowed, s.RequestsBlocked)
	}

	// Response-side block (AWS key in the model output).
	p2, upstream2 := testRBProxy(t, rbChatResponse("Here is your key: "+awsKey+" and some text"))
	defer upstream2.Close()
	if code := sendRBContent(t, p2, "show me my key"); code != http.StatusForbidden {
		t.Fatalf("response-side block: got status %d, want 403", code)
	}
	s2 := p2.GetStatsStruct()
	if s2.RequestsTotal != 1 || s2.RequestsAllowed != 0 || s2.RequestsBlocked != 1 {
		t.Errorf("response-side block: got total=%d allowed=%d blocked=%d, want 1/0/1 (forwarded request must not also count as allowed)",
			s2.RequestsTotal, s2.RequestsAllowed, s2.RequestsBlocked)
	}
}

// TestProxyCounters_ConcurrentSafety drives blocked traffic from
// concurrent goroutines and asserts the atomic counters aggregate to
// the exact total — no lost or double increments under parallel load.
func TestProxyCounters_ConcurrentSafety(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()

	const workers = 10
	const perWorker = 8 // 80 requests total, all blocked

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_ = emSecretStatus(t, p)
			}
		}()
	}
	wg.Wait()

	s := p.GetStatsStruct()
	if s.RequestsTotal != workers*perWorker {
		t.Errorf("RequestsTotal = %d, want %d", s.RequestsTotal, workers*perWorker)
	}
	if s.RequestsBlocked != workers*perWorker {
		t.Errorf("RequestsBlocked = %d, want %d", s.RequestsBlocked, workers*perWorker)
	}
	if s.RequestsAllowed != 0 {
		t.Errorf("RequestsAllowed = %d, want 0", s.RequestsAllowed)
	}
}
