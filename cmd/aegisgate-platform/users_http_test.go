package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/userstore"
)

func newUsersMux() *http.ServeMux {
	mw := auth.NewMiddleware(&auth.Config{
		JWTSigningKey: []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:  "t", RequireAuth: true,
		ScopedTokens: map[string]auth.ScopedToken{
			"admin-t": {Token: "admin-t", Role: rbac.UserRoleAdmin, Tier: "enterprise"},
			"user-t":  {Token: "user-t", Role: rbac.UserRoleViewer, Tier: "community"},
		},
	})
	mux := http.NewServeMux()
	wireUsersHandlers(mux, mw, userstore.NewService())
	return mux
}

func TestAuthUsersHTTPContract(t *testing.T) {
	mux := newUsersMux()
	body := `{"username":"alice","password":"correct-horse-battery","role":"viewer","email":"a@corp.example"}`

	// Non-admin is forbidden everywhere.
	req := httptest.NewRequest("GET", "/auth/users", nil)
	req.Header.Set("Authorization", "Token user-t")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin list: want 403, got %d", rec.Code)
	}

	// Admin create -> wire type echo, NO password material anywhere.
	req2 := httptest.NewRequest("POST", "/auth/users", bytes.NewBufferString(body))
	req2.Header.Set("Authorization", "Token admin-t")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), "correct-horse") || strings.Contains(rec2.Body.String(), "password") {
		t.Fatalf("password material leaked in create response: %s", rec2.Body.String())
	}

	// Duplicate username -> 409.
	req3 := httptest.NewRequest("POST", "/auth/users", bytes.NewBufferString(body))
	req3.Header.Set("Authorization", "Token admin-t")
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusConflict {
		t.Fatalf("duplicate: want 409, got %d", rec3.Code)
	}

	// Bogus role -> 400 (roles are not free strings).
	req4 := httptest.NewRequest("POST", "/auth/users", bytes.NewBufferString(`{"username":"bob","password":"x","role":"superuser"}`))
	req4.Header.Set("Authorization", "Token admin-t")
	rec4 := httptest.NewRecorder()
	mux.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("bogus role: want 400, got %d", rec4.Code)
	}

	// Admin list contains alice, still no password material.
	req5 := httptest.NewRequest("GET", "/auth/users", nil)
	req5.Header.Set("Authorization", "Token admin-t")
	rec5 := httptest.NewRecorder()
	mux.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK || !strings.Contains(rec5.Body.String(), "alice") {
		t.Fatalf("list: %d %s", rec5.Code, rec5.Body.String())
	}
	if strings.Contains(rec5.Body.String(), "correct-horse") {
		t.Fatalf("password material leaked in list: %s", rec5.Body.String())
	}
}

// The password hash must actually verify (constant-time PBKDF2 path).
func TestUserPasswordHashing(t *testing.T) {
	h, err := userstore.HashPassword("s3cret-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !userstore.VerifyPassword(h, "s3cret-pass") {
		t.Fatal("correct password must verify")
	}
	if userstore.VerifyPassword(h, "wrong-pass") {
		t.Fatal("wrong password must not verify")
	}
	if strings.Contains(h, "s3cret") {
		t.Fatal("hash must not embed the plaintext")
	}
}
