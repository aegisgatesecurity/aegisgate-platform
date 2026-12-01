package acp

import "testing"

// Coverage 95% stretch: session-stats accessors, rate-limit stat updates,
// and the ACP message content-extraction branches.

func TestGetSessionStats(t *testing.T) {
	rs := NewACPResponseScanner()
	// Unknown session -> nil.
	if s := rs.GetSessionStats("nope"); s != nil {
		t.Fatalf("unknown session must return nil, got %+v", s)
	}
	// Known session: seeded via CheckRateLimit's stat path
	// (updateRateLimitStats is called by CheckRateLimit under lock).
	rs.mu.Lock()
	rs.stats["sess-1"] = &ACPScanStats{RateLimitHits: 3, MessagesScanned: 1}
	rs.mu.Unlock()
	s := rs.GetSessionStats("sess-1")
	if s == nil || s.RateLimitHits != 3 {
		t.Fatalf("known session stats: %+v", s)
	}
}

func TestResetAllSessionStats(t *testing.T) {
	rs := NewACPResponseScanner()
	rs.mu.Lock()
	rs.stats["a"] = &ACPScanStats{}
	rs.stats["b"] = &ACPScanStats{}
	rs.mu.Unlock()
	all := rs.ResetAllSessionStats()
	if len(all) != 2 {
		t.Fatalf("want 2 stats entries, got %d", len(all))
	}
	// The clear is ClearSessionStats (ResetAll only snapshots).
	rs.ClearSessionStats("a")
	if len(rs.stats) != 1 {
		t.Fatalf("clear must remove one entry: %d left", len(rs.stats))
	}
}

func TestExtractContentFromACPMessage(t *testing.T) {
	cases := []struct {
		name string
		msg  *ACPMessage
		want string
	}{
		{"nil message", nil, ""},
		{"string result", &ACPMessage{Result: "direct text"}, "direct text"},
		{"bytes result", &ACPMessage{Result: []byte("byte text")}, "byte text"},
		{"map result with text key", &ACPMessage{Result: map[string]interface{}{"text": "from text"}}, "from text"},
		{"map result with content key", &ACPMessage{Result: map[string]interface{}{"content": "from content"}}, "from content"},
		{"map result without keys falls to params", &ACPMessage{Result: map[string]interface{}{"other": 1}, Params: map[string]interface{}{"text": "from params"}}, "from params"},
		{"empty message", &ACPMessage{}, ""},
	}
	for _, tc := range cases {
		if got := extractContentFromACPMessage(tc.msg); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
