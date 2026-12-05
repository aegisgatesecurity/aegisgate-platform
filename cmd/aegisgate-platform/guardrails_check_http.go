// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Guardrails content-check HTTP API — SDK-BUILDS-SERVER (2026-11-30,
// founder-approved build). The SDK contract (sdk/go/types.go
// GuardrailsResult) is {allowed, reason, rules, metadata}; no endpoint
// existed returning that shape (/api/v1/guardrails is a stats endpoint).
// This adapter runs the PROVEN response-guard scan chain
// (pkg/response) over submitted content — no new engine, same detection
// core the proxy enforces with.
// =========================================================================

package main

import (
	"encoding/json"
	"net/http"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/response"
)

// wireGuardrailsCheckHandlers mounts POST /api/v1/guardrails/check.
func wireGuardrailsCheckHandlers(mux *http.ServeMux, authMW *auth.Middleware) {
	guard := response.NewResponseGuard()
	mux.HandleFunc("/api/v1/guardrails/check", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed (use POST)"})
			return
		}
		var req struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid request: " + err.Error()})
			return
		}
		result, err := guard.ScanWithContext(r.Context(), req.Content, nil)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": "scan failed: " + err.Error()})
			return
		}
		// Map the scan result onto the SDK GuardrailsResult contract.
		out := map[string]any{"allowed": result.Allowed}
		reason := result.BlockReason
		rules := make([]string, 0, len(result.Threats))
		for _, t := range result.Threats {
			rules = append(rules, t.Type+":"+t.Pattern)
			if reason == "" {
				reason = t.Message
			}
		}
		if reason != "" {
			out["reason"] = reason
		}
		out["rules"] = rules
		out["metadata"] = map[string]any{
			"pii":        len(result.DetectedPII),
			"secrets":    len(result.DetectedSecrets),
			"latency_ms": result.LatencyMs,
		}
		writeJSON(w, out)
	}))
}
