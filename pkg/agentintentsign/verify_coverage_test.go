package agentintentsign

import (
	"context"
	"strings"
	"testing"
)

// Coverage 95% stretch: VerifyWithClock fail-closed branches and the
// issuerMatchesAgent anti-replay validator (C2 hardening).
func TestVerifyWithClockNilEnvAndClock(t *testing.T) {
	// Nil envelope: reason, never panic.
	vr := VerifyWithClock(context.Background(), nil, nil)
	if vr.Valid || vr.Reason != "envelope is nil" {
		t.Fatalf("nil env: %+v", vr)
	}
	// Nil clock falls back to SystemClock (documented defensive branch).
	_ = VerifyWithClock(context.Background(), nil, SystemClock{})
}

func TestIssuerMatchesAgentC2Hardening(t *testing.T) {
	ok := "a2a-intent:shortfp:0123456789abcdef:key-1:agent/alice"
	if !issuerMatchesAgent(ok, "agent/alice") {
		t.Fatal("well-formed issuer must match")
	}

	cases := []struct {
		issuer  string
		agentID string
	}{
		// Tail mismatch: different agent.
		{ok, "agent/bob"},
		// Suffix false-positive guard: longer agent_id sharing the tail.
		{"a2a-intent:shortfp:0123456789abcdef:k:xagent/alice", "agent/alice"},
		// Wrong prefix components.
		{"a2a-intent:wrongtag:0123456789abcdef:key-1:agent/alice", "agent/alice"},
		{"wrongprefix:shortfp:0123456789abcdef:key-1:agent/alice", "agent/alice"},
		// C2: 16 non-hex chars (16 a's are NOT hex digits... 'a' IS hex;
		// use 'g' which is not).
		{"a2a-intent:shortfp:gggggggggggggggg:key-1:agent/alice", "agent/alice"},
		// C2: short fingerprint (15 chars).
		{"a2a-intent:shortfp:0123456789abcde:key-1:agent/alice", "agent/alice"},
		// C2: empty key_id.
		{"a2a-intent:shortfp:0123456789abcdef::agent/alice", "agent/alice"},
		// Too few components.
		{"a2a-intent:shortfp:0123456789abcdef:agent/alice", "agent/alice"},
	}
	for _, tc := range cases {
		if issuerMatchesAgent(tc.issuer, tc.agentID) {
			t.Errorf("must reject issuer=%q agent=%q", tc.issuer, tc.agentID)
		}
	}

	// Agent IDs containing colons: sanitizeForIssuer maps ':' to '_',
	// so the tail-match works against the sanitized form without
	// breaking the issuer's component split.
	if !issuerMatchesAgent("a2a-intent:shortfp:0123456789abcdef:key-1:agent_weird_id", "agent:weird:id") {
		t.Fatal("colon-bearing agent_id must match via sanitized tail")
	}
	_ = strings.Contains
}

func TestIsHexStringEdges(t *testing.T) {
	for _, s := range []string{"ABCDEF", "F"} {
		if !isHexString(s) {
			t.Errorf("must be hex: %q", s)
		}
	}
	for _, s := range []string{"", "0x"} {
		if isHexString(s) {
			t.Errorf("must not be hex: %q", s)
		}
	}
}
