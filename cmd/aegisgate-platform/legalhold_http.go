// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Legal Hold HTTP API — SDK-BUILDS-SERVER workstream (2026-11-30).
//
// The shipped Go/Python SDKs call /api/v1/legal-holds (create/list/get/
// release/check); the engine (pkg/legalhold Service, Postgres-backed
// when available, already enforcing the retention prune cycle) existed
// but had no HTTP surface. Wire contract: sdk/go/types.go LegalHold —
// field-for-field identical to legalhold.Hold JSON tags.
//
// Post/Release are AdminOnly (role-based, P0 batch B2); get/list/check
// require authentication.
// =========================================================================

package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/legalhold"
)

// wireLegalHoldHandlers mounts the legal-hold SDK endpoints.
func wireLegalHoldHandlers(mux *http.ServeMux, authMW *auth.Middleware, svc *legalhold.Service) {
	mux.HandleFunc("/api/v1/legal-holds", authMW.RequireAuth(handleLegalHoldCollection(svc)))
	mux.HandleFunc("/api/v1/legal-holds/", authMW.RequireAuth(handleLegalHoldItem(svc)))
}

func handleLegalHoldCollection(svc *legalhold.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet: // list
			holds := svc.ListHolds(r.Context())
			writeJSON(w, map[string]any{"holds": holds})
		case http.MethodPost: // create
			var req struct {
				EntityID   string `json:"entity_id"`
				EntityType string `json:"entity_type"`
				Reason     string `json:"reason"`
				IssuedBy   string `json:"issued_by"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "invalid request: " + err.Error()})
				return
			}
			if auth.GetUserRole(r.Context()) != rbac.UserRoleAdmin {
				w.WriteHeader(http.StatusForbidden)
				writeJSON(w, map[string]string{"error": "admin role required to place legal holds"})
				return
			}
			if strings.TrimSpace(req.EntityID) == "" || strings.TrimSpace(req.Reason) == "" {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "entity_id and reason are required"})
				return
			}
			hold, err := svc.CreateHold(r.Context(), req.EntityID, req.EntityType, req.Reason, req.IssuedBy)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, hold)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
		}
	}
}

func handleLegalHoldItem(svc *legalhold.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/legal-holds/")
		switch {
		case strings.HasPrefix(rest, "check/"): // GET /check/{entityID}
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			entityID := strings.TrimPrefix(rest, "check/")
			if entityID == "" {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "entity id required"})
				return
			}
			writeJSON(w, map[string]bool{"under_hold": svc.IsUnderHold(r.Context(), entityID)})
		case rest == "": // collection on trailing slash
			handleLegalHoldCollection(svc)(w, r)
		default: // GET/DELETE /{id}
			holdID := rest
			switch r.Method {
			case http.MethodGet:
				hold, err := svc.GetHold(r.Context(), holdID)
				if err != nil {
					w.WriteHeader(http.StatusNotFound)
					writeJSON(w, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, hold)
			case http.MethodDelete:
				if auth.GetUserRole(r.Context()) != rbac.UserRoleAdmin {
					w.WriteHeader(http.StatusForbidden)
					writeJSON(w, map[string]string{"error": "admin role required to release legal holds"})
					return
				}
				if err := svc.ReleaseHold(r.Context(), holdID); err != nil {
					w.WriteHeader(http.StatusNotFound)
					writeJSON(w, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, map[string]string{"status": "released"})
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
				writeJSON(w, map[string]string{"error": "method not allowed"})
			}
		}
	}
}
