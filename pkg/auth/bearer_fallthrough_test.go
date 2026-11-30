package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// P1 pin (audit 2026-11-30): the shipped SDK sends "Bearer <API-token>";
// a JWT-parse failure must fall through to the API-token validator.
func TestBearerAPITokenFallthrough(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:    []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:     "sdk-style-token-value",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)
	handler := m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("GET", "/v1/x", nil)
	req.Header.Set("Authorization", "Bearer sdk-style-token-value") // NOT a JWT
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Bearer-held API token must authenticate via fallthrough; got %d", rec.Code)
	}

	req2 := httptest.NewRequest("GET", "/v1/x", nil)
	req2.Header.Set("Authorization", "Bearer wrong-value")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("invalid on both paths must 401; got %d", rec2.Code)
	}
}
