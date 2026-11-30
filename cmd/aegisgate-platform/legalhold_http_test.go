package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/legalhold"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
)

func newLegalHoldMux(t *testing.T) (*http.ServeMux, *auth.Middleware) {
	t.Helper()
	svc := legalhold.NewService()
	mw := auth.NewMiddleware(&auth.Config{
		JWTSigningKey: []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:  "t", RequireAuth: true,
		ScopedTokens: map[string]auth.ScopedToken{
			"admin-t": {Token: "admin-t", Role: rbac.UserRoleAdmin, Tier: "enterprise"},
			"user-t":  {Token: "user-t", Role: rbac.UserRoleViewer, Tier: "community"},
		},
	})
	mux := http.NewServeMux()
	wireLegalHoldHandlers(mux, mw, svc)
	return mux, nil
}

// SDK contract efficacy (2026-11-30): POST create, GET list, GET /check/{id},
// GET /{id}, DELETE /{id} — the exact LegalHoldService surface in sdk/go.
func TestLegalHoldHTTPRoundTrip(t *testing.T) {
	mux, _ := newLegalHoldMux(t)

	// Create (with admin role context via test path: RequireAuth disabled,
	// but the admin gate checks the role — set it on the request context).
	body := `{"entity_id":"user-123","entity_type":"user","reason":"case-2026-001","issued_by":"counsel"}`
	req := httptest.NewRequest("POST", "/api/v1/legal-holds", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Token admin-t")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var hold struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hold); err != nil || hold.ID == "" {
		t.Fatalf("create response: %v %s", err, rec.Body.String())
	}

	// Non-admin create must be forbidden.
	req2 := httptest.NewRequest("POST", "/api/v1/legal-holds", bytes.NewBufferString(body))
	req2.Header.Set("Authorization", "Token user-t")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("non-admin create: want 403, got %d", rec2.Code)
	}

	// List
	req3 := httptest.NewRequest("GET", "/api/v1/legal-holds", nil)
	req3.Header.Set("Authorization", "Token user-t")
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("list: %d", rec3.Code)
	}
	var list struct {
		Holds []json.RawMessage `json:"holds"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &list); err != nil || len(list.Holds) != 1 {
		t.Fatalf("list: %v %s", err, rec3.Body.String())
	}

	// Check under hold
	req4 := httptest.NewRequest("GET", "/api/v1/legal-holds/check/user-123", nil)
	req4.Header.Set("Authorization", "Token user-t")
	rec4 := httptest.NewRecorder()
	mux.ServeHTTP(rec4, req4)
	var chk struct {
		UnderHold bool `json:"under_hold"`
	}
	if err := json.Unmarshal(rec4.Body.Bytes(), &chk); err != nil || !chk.UnderHold {
		t.Fatalf("check: %v %s", err, rec4.Body.String())
	}

	// Get by id
	req5 := httptest.NewRequest("GET", "/api/v1/legal-holds/"+hold.ID, nil)
	req5.Header.Set("Authorization", "Token user-t")
	rec5 := httptest.NewRecorder()
	mux.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("get: %d", rec5.Code)
	}

	// Release (admin)
	req6 := httptest.NewRequest("DELETE", "/api/v1/legal-holds/"+hold.ID, nil)
	req6.Header.Set("Authorization", "Token admin-t")
	rec6 := httptest.NewRecorder()
	mux.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rec6.Code, rec6.Body.String())
	}

	// Post-release check must be false
	req7 := httptest.NewRequest("GET", "/api/v1/legal-holds/check/user-123", nil)
	req7.Header.Set("Authorization", "Token user-t")
	rec7 := httptest.NewRecorder()
	mux.ServeHTTP(rec7, req7)
	if err := json.Unmarshal(rec7.Body.Bytes(), &chk); err != nil || chk.UnderHold {
		t.Fatalf("post-release check: %v %s", err, rec7.Body.String())
	}
}
