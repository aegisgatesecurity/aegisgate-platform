package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// P0 pin (audit 2026-11-29): the shipped SDKs send X-API-Key; the server
// must accept it as an API-token credential.
func TestXAPIKeyAccepted(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:    []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:     "test-api-token-value",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("GET", "/api/v1/anything", nil)
	req.Header.Set("X-API-Key", "test-api-token-value")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("X-API-Key with valid token must authenticate; got %d", rec.Code)
	}

	// Invalid key is still rejected.
	req2 := httptest.NewRequest("GET", "/api/v1/anything", nil)
	req2.Header.Set("X-API-Key", "wrong-token")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("invalid X-API-Key must be rejected; got %d", rec2.Code)
	}
}
