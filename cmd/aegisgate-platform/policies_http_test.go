package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
)

func newPoliciesMux() *http.ServeMux {
	mw := auth.NewMiddleware(&auth.Config{
		JWTSigningKey: []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:  "t", RequireAuth: true,
	})
	eng := compliance.NewPolicyEngine()
	mux := http.NewServeMux()
	wirePoliciesHandlers(mux, mw, eng)
	return mux
}

func TestPoliciesReadAPI(t *testing.T) {
	mux := newPoliciesMux()
	req := httptest.NewRequest("GET", "/api/v1/policies", nil)
	req.Header.Set("Authorization", "Token t")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list policies: %d %s", rec.Code, rec.Body.String())
	}
	// unknown id -> 404
	req2 := httptest.NewRequest("GET", "/api/v1/policies/nope", nil)
	req2.Header.Set("Authorization", "Token t")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("unknown policy: want 404, got %d", rec2.Code)
	}
}

// ml/* must be 410 Gone with the withdrawal notice — not a 404.
func TestMLWithdrawnGone(t *testing.T) {
	mux := newPoliciesMux()
	for _, p := range []string{"/api/v1/ml/metrics", "/api/v1/ml/evasion/detect", "/api/v1/ml/ab-tests"} {
		req := httptest.NewRequest("GET", p, nil)
		req.Header.Set("Authorization", "Token t")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusGone {
			t.Errorf("%s: want 410 Gone, got %d", p, rec.Code)
		}
		if !contains(rec.Body.String(), "WITHDRAWN") {
			t.Errorf("%s: response must cite the ML withdrawal", p)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
