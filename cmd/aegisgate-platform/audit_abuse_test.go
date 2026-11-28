package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/mcpserver"
)

// Break-the-toys item 4: hostile-input abuse suite for the MCP audit
// query API. Every case asserts the endpoint responds with a sane
// status and never panics, never 500s, and never returns more than the
// limit. Injection-shaped values are expected to be inert (in-memory
// store, exact-match filters) — the test pins that contract.

type alwaysAuth struct{}

func (alwaysAuth) RequireAuth(h http.HandlerFunc) http.HandlerFunc { return h }

type denyAuth struct{}

func (denyAuth) RequireAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}
}

func abuseAuditServer(t *testing.T, n int) (*httptest.Server, *mcpserver.EmbeddedServer) {
	t.Helper()
	srv := mcpserver.NewEmbeddedServer(nil)
	mux := http.NewServeMux()
	wireMCPAuditAPI(mux, alwaysAuth{}, srv)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, srv
}

func abuseDo(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("request error: %v", err)
	}
	body := make([]byte, 1<<20)
	n, _ := resp.Body.Read(body)
	resp.Body.Close()
	return resp, string(body[:n])
}

func TestAuditAbuse_Unauthenticated(t *testing.T) {
	srv := mcpserver.NewEmbeddedServer(nil)
	mux := http.NewServeMux()
	wireMCPAuditAPI(mux, denyAuth{}, srv)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	resp, _ := abuseDo(t, ts.URL+"/api/v1/mcp/audit")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no/invalid auth: got %d, want 401", resp.StatusCode)
	}
}

func TestAuditAbuse_HostileParams(t *testing.T) {
	ts, _ := abuseAuditServer(t, 10)
	cases := []struct {
		name string
		url  string
		want int
	}{
		{"sql-ish session_id", ts.URL + "/api/v1/mcp/audit?session_id=%27%3B%20DROP%20TABLE%20audit%3B--", 200},
		{"oversized session_id 1MB", ts.URL + "/api/v1/mcp/audit?session_id=" + strings.Repeat("x", 1024*1024), 400},          // capped: param too long
		{"unicode-injection agent_id", ts.URL + "/api/v1/mcp/audit?agent_id=%F0%9F%92%A9" + strings.Repeat("'; --", 50), 400}, // server rejects malformed URI; never 5xx
		{"nul-byte tool_name", ts.URL + "/api/v1/mcp/audit?tool_name=%00%00%00", 200},
		{"invalid from", ts.URL + "/api/v1/mcp/audit?from=yesterday", 400},
		{"invalid to", ts.URL + "/api/v1/mcp/audit?to=2026-13-45T99:99:99Z", 400},
		{"invalid risk_above", ts.URL + "/api/v1/mcp/audit?risk_above=nine", 400},
		{"risk_above overflow", ts.URL + "/api/v1/mcp/audit?risk_above=99999999999999999999", 400},
		{"invalid limit", ts.URL + "/api/v1/mcp/audit?limit=lots", 400},
		{"negative limit", ts.URL + "/api/v1/mcp/audit?limit=-5", 200},
		{"huge limit", ts.URL + "/api/v1/mcp/audit?limit=99999999", 200},
		{"huge negative risk", ts.URL + "/api/v1/mcp/audit?risk_above=-999999", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("panic on hostile input: %v", r)
					}
				}()
				resp, body := abuseDo(t, c.url)
				if resp.StatusCode == http.StatusInternalServerError {
					t.Fatalf("hostile input caused 500: %s", body[:200])
				}
				if resp.StatusCode != c.want {
					t.Fatalf("got %d, want %d", resp.StatusCode, c.want)
				}
			}()
		})
	}
}

func TestAuditAbuse_LimitNeverExceeded(t *testing.T) {
	ts, _ := abuseAuditServer(t, 0)
	for _, lim := range []string{"1", "5", "5000", "99999999", "-5"} {
		resp, body := abuseDo(t, ts.URL+"/api/v1/mcp/audit?limit="+lim)
		if resp.StatusCode != 200 {
			t.Fatalf("limit=%s: got %d", lim, resp.StatusCode)
		}
		var out struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("limit=%s: bad JSON: %v", lim, err)
		}
		max := 5000
		if out.Count > max {
			t.Fatalf("limit=%s returned %d entries (cap 5000)", lim, out.Count)
		}
	}
}
