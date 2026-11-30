// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// /auth/users HTTP API — SDK-BUILDS-SERVER (2026-11-30).
// Founder-approved design: two verbs (GET list, POST create), entire
// surface admin-ROLE-gated, password write-only (never in responses).
// Wire contract: sdk/go/types.go UserInfo / CreateUserRequest.
// =========================================================================

package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/userstore"
)

// wireUsersHandlers mounts the /auth/users SDK endpoints.
func wireUsersHandlers(mux *http.ServeMux, authMW *auth.Middleware, svc *userstore.Service) {
	requireAdmin := func(inner http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if auth.GetUserRole(r.Context()) != rbac.UserRoleAdmin {
				w.WriteHeader(http.StatusForbidden)
				writeJSON(w, map[string]string{"error": "admin role required"})
				return
			}
			inner(w, r)
		}
	}
	mux.HandleFunc("/auth/users", authMW.RequireAuth(requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			users, err := svc.ListUsers(r.Context())
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, users)
		case http.MethodPost:
			var req struct {
				Username string `json:"username"`
				Password string `json:"password"`
				Role     string `json:"role"`
				Email    string `json:"email"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "invalid request: " + err.Error()})
				return
			}
			// Role must be a real rbac role — nothing else creates a
			// usable account (P0 doctrine: roles are not free strings).
			switch req.Role {
			case "viewer", "operator", "admin":
			default:
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "role must be one of: viewer, operator, admin"})
				return
			}
			tenantID := auth.GetTenantID(r.Context())
			u, err := svc.CreateUser(r.Context(), req.Username, req.Role, req.Email, req.Password, tenantID)
			if err != nil {
				if err == userstore.ErrDuplicateUsername {
					w.WriteHeader(http.StatusConflict)
					writeJSON(w, map[string]string{"error": err.Error()})
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": err.Error()})
				return
			}
			// Echo ONLY the wire type — never password material.
			writeJSON(w, map[string]string{
				"id": u.ID, "username": u.Username, "role": u.Role, "email": u.Email,
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
		}
	})))
	// trailing-slash alias for the collection
	mux.HandleFunc("/auth/users/", func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimPrefix(r.URL.Path, "/auth/users/") == "" {
			http.Redirect(w, r, "/auth/users", http.StatusTemporaryRedirect)
			return
		}
		http.NotFound(w, r)
	})
}
