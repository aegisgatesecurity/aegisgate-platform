// =========================================================================
// MCP Audit Query API (MCP residual set, 2026-11-27).
// =========================================================================
//
// GET /api/v1/mcp/audit — query the embedded MCP server's action audit
// log with the standalone aegisgate-mcp AuditFilter semantics: session,
// agent, tool, action type, allowed, time range, risk threshold.
// Auth-required (platform auth middleware); returns 503 when the
// embedded MCP server is not enabled.
//
// Query parameters:
//   session_id, agent_id, tool_name, action_type — exact match
//   allowed=true|false                          — filter by outcome
//   from, to                                    — RFC3339 time range
//   risk_above=N                                — RiskScore strictly above N
//   limit=N (default 500, max 5000)             — response cap
// =========================================================================

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/mcpserver"
	"github.com/aegisgatesecurity/aegisguard/pkg/audit"
)

const mcpAuditDefaultLimit = 500
const mcpAuditMaxLimit = 5000

// wireMCPAuditAPI mounts the audit query endpoint. server may be nil
// (embedded MCP disabled) — the endpoint then reports 503.
func wireMCPAuditAPI(mux *http.ServeMux, authMW interface {
	RequireAuth(http.HandlerFunc) http.HandlerFunc
}, server *mcpserver.EmbeddedServer) {
	mux.HandleFunc("/api/v1/mcp/audit", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if server == nil {
			http.Error(w, `{"error":"embedded MCP server not enabled"}`, http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}

		q := r.URL.Query()
		// Cap filter param sizes (break-the-toys 2026-11-27: a 1MB
		// param reached the handler and was compared against every ring
		// entry — a CPU-amplification primitive. 256 bytes is ample for
		// any legitimate ID/name/value filter.)
		for _, k := range []string{"session_id", "agent_id", "tool_name", "action_type"} {
			if len(q.Get(k)) > 256 {
				http.Error(w, `{"error":"filter parameter too long (max 256 bytes)"}`, http.StatusBadRequest)
				return
			}
		}
		filter := &audit.QueryFilter{
			SessionID:  q.Get("session_id"),
			AgentID:    q.Get("agent_id"),
			ToolName:   q.Get("tool_name"),
			ActionType: q.Get("action_type"),
		}
		if v := q.Get("allowed"); v == "true" {
			b := true
			filter.Allowed = &b
		} else if v == "false" {
			b := false
			filter.Allowed = &b
		}
		if v := q.Get("from"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				filter.FromTime = &t
			} else {
				http.Error(w, `{"error":"invalid 'from' (want RFC3339)"}`, http.StatusBadRequest)
				return
			}
		}
		if v := q.Get("to"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				filter.ToTime = &t
			} else {
				http.Error(w, `{"error":"invalid 'to' (want RFC3339)"}`, http.StatusBadRequest)
				return
			}
		}
		if v := q.Get("risk_above"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				http.Error(w, `{"error":"invalid 'risk_above' (want integer)"}`, http.StatusBadRequest)
				return
			}
			filter.RiskAbove = n
		}
		limit := mcpAuditDefaultLimit
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				http.Error(w, `{"error":"invalid 'limit' (want integer)"}`, http.StatusBadRequest)
				return
			}
			limit = n
		}
		if limit < 1 {
			limit = 1
		}
		if limit > mcpAuditMaxLimit {
			limit = mcpAuditMaxLimit
		}

		filter.Limit = limit // cap materialization at the query itself
		entries := server.QueryAudit(filter)
		if len(entries) > limit {
			entries = entries[:limit]
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Count   int            `json:"count"`
			Entries []audit.Action `json:"entries"`
		}{
			Count:   len(entries),
			Entries: entries,
		})
	}))
	log.Printf("[MCP] audit query API mounted at /api/v1/mcp/audit (503 when embedded MCP is off)")
}
