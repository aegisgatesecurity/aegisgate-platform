package correlation

import "testing"

// P2 pins (2026-11-30): the ARTEX indicator predicates previously had an
// operator-precedence bug — the metadata-only branch escaped the protocol
// constraint, so ANY-protocol events with matching metadata false-matched.
func TestARTEXIndicatorProtocolGate(t *testing.T) {
	eng := &Engine{}
	// matchesIndicator is the internal predicate switch (via the
	// exported wrapper if present; construct events directly).
	mk := func(proto, etype string, md map[string]string) *Event {
		e := NewEvent(proto, etype, "test", "")
		for k, v := range md {
			e.Metadata[k] = v
		}
		return e
	}

	// multi_endpoint_scan: metadata marker on a NON-HTTP event must NOT match.
	e := mk("grpc", "request", map[string]string{"scan_type": "multi_endpoint"})
	if eng.eventMatchesIndicator(e, "multi_endpoint_scan") {
		t.Fatal("multi_endpoint_scan must not match non-HTTP events via metadata")
	}
	// ...but the same marker ON http must match.
	e2 := mk("http", "request", map[string]string{"scan_type": "multi_endpoint"})
	if !eng.eventMatchesIndicator(e2, "multi_endpoint_scan") {
		t.Fatal("multi_endpoint_scan must match HTTP events with the metadata marker")
	}

	// parallel_agent_activity: multi_agent=true on non-a2a must NOT match.
	e3 := mk("http", "request", map[string]string{"multi_agent": "true"})
	if eng.eventMatchesIndicator(e3, "parallel_agent_activity") {
		t.Fatal("parallel_agent_activity must not match non-a2a events via metadata")
	}
	e4 := mk("a2a", "request", map[string]string{"multi_agent": "true"})
	if !eng.eventMatchesIndicator(e4, "parallel_agent_activity") {
		t.Fatal("parallel_agent_activity must match a2a events with the metadata marker")
	}

	// cross_agent_handoff: same contract.
	e5 := mk("http", "request", map[string]string{"handoff": "true"})
	if eng.eventMatchesIndicator(e5, "cross_agent_handoff") {
		t.Fatal("cross_agent_handoff must not match non-a2a events via metadata")
	}
	e6 := mk("a2a", "coordination", nil)
	if !eng.eventMatchesIndicator(e6, "parallel_agent_activity") {
		t.Fatal("a2a coordination must match parallel_agent_activity")
	}
}
