// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Policies + incidents-alias + ml-withdrawal HTTP surface
// (SDK-BUILDS-SERVER workstream, 2026-11-30).
//
// - GET /api/v1/policies + /{id}: read-only view of the compliance
//   policy engine (the engine feeds complianceAPI evaluation; the SDK
//   contract is sdk/go/types.go Policy).
// - GET/POST /api/v1/incidents/ : alias for the existing /api/v1/incidents
//   route (SDK trailing-slash variant).
// - /api/v1/ml/*: 410 Gone — ML threat detection WITHDRAWN 2026-11-23
//   (docs/ML-WITHDRAWN.md). The SDK gets an honest error, not a 404.
// =========================================================================

package main

import (
	"net/http"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
)

// wirePoliciesHandlers mounts the policies read API + incidents alias +
// ml withdrawal responses.
func wirePoliciesHandlers(mux *http.ServeMux, authMW *auth.Middleware, eng *compliance.PolicyEngine) {
	mux.HandleFunc("/api/v1/policies", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
			return
		}
		policies := eng.ListPolicies(compliance.PolicyFilter{})
		writeJSON(w, map[string]any{"policies": policies, "count": len(policies)})
	}))
	mux.HandleFunc("/api/v1/policies/", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/")
		p, err := eng.GetPolicy(id)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, p)
	}))

	// SDK trailing-slash variant of the incidents collection: redirect
	// to the canonical non-slash route (307 preserves method + body).
	mux.HandleFunc("/api/v1/incidents/", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/api/v1/incidents", http.StatusTemporaryRedirect)
	}))

	// ML withdrawal: honest 410 Gone for every SDK ml/* method.
	mlGone := authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
		writeJSON(w, map[string]string{
			"error":  "gone",
			"reason": "ML threat detection was WITHDRAWN 2026-11-23 (see docs/ML-WITHDRAWN.md); the ml/* API is permanently removed",
		})
	})
	mux.HandleFunc("/api/v1/ml/", mlGone)
}
