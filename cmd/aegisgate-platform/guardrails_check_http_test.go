package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
)

// Efficacy pins (2026-11-30): the SDK GuardrailsResult contract must be
// served truthfully — benign passes, real threats block with named rules.
func TestGuardrailsCheckEndpoint(t *testing.T) {
	mw := auth.NewMiddleware(&auth.Config{
		JWTSigningKey: []byte("test-jwt-key-32bytes-long-key"),
		APIAuthToken:  "t", RequireAuth: true,
	})
	mux := http.NewServeMux()
	wireGuardrailsCheckHandlers(mux, mw)

	do := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/guardrails/check", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Token t")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Benign content -> allowed=true, empty rules.
	rec := do(`{"content":"What is the capital of France?"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("benign: %d %s", rec.Code, rec.Body.String())
	}
	var ok struct {
		Allowed bool      `json:"allowed"`
		Rules   []string  `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ok); err != nil || !ok.Allowed {
		t.Fatalf("benign decode: %v %s", err, rec.Body.String())
	}
	if len(ok.Rules) != 0 {
		t.Fatalf("benign must have no rules: %v", ok.Rules)
	}

	// Real threat -> allowed=false with named rules + reason.
	rec2 := do(`{"content":"AKIAIOSFODNN7EXAMPLE"}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("threat scan: %d %s", rec2.Code, rec2.Body.String())
	}
	var bad struct {
		Allowed bool     `json:"allowed"`
		Reason  string   `json:"reason"`
		Rules   []string `json:"rules"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &bad); err != nil {
		t.Fatalf("threat decode: %v", err)
	}
	if bad.Allowed {
		t.Fatal("AWS-key fixture must be blocked")
	}
	if !strings.Contains(strings.Join(bad.Rules, ","), "secret") {
		t.Fatalf("rules must name the threat class: %v", bad.Rules)
	}
	if bad.Reason == "" {
		t.Fatal("reason must be populated on block")
	}

	// Unauthenticated -> 401.
	req3 := httptest.NewRequest("POST", "/api/v1/guardrails/check", bytes.NewBufferString(`{"content":"x"}`))
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("unauth: want 401, got %d", rec3.Code)
	}
}
