package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// writeJSONFn for tests: the same closure shape main assigns.
func testWriteJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// TestANPWiringDisabledDefault — the uniform gated-response contract:
// default-off answers with the explicit disabled JSON, never a 404
// (a 404 is what an UNWIRED route looks like; founder ruling 2027-01-01:
// default-off until the ANP qualification re-run receipt).
func TestANPWiringDisabledDefault(t *testing.T) {
	mux := http.NewServeMux()
	registerANPRoutes(mux, "test", false, testWriteJSON)
	req := httptest.NewRequest(http.MethodPost, "/anp/tasks", strings.NewReader(`{"id":"t1"}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatal("ANP UNWIRED: /anp/ routes 404")
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("disabled response not JSON: %v", err)
	}
	if body["status"] != "disabled" {
		t.Errorf("status = %q, want disabled", body["status"])
	}
	if !strings.Contains(body["reason"], "anp.enabled") {
		t.Errorf("reason = %q, want the enablement hint", body["reason"])
	}
}

// TestANPWiringEnabled — enabled state serves the guarded route with the
// guard live (the anp-ok/guarded contract; content-level guard behavior is
// pkg/anp's own tested surface).
func TestANPWiringEnabled(t *testing.T) {
	mux := http.NewServeMux()
	registerANPRoutes(mux, "test", true, testWriteJSON)
	req := httptest.NewRequest(http.MethodPost, "/anp/tasks", strings.NewReader(`{"id":"t1","content":"x"}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enabled /anp/ code = %d, want 200", rec.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["status"] != "guarded" {
		t.Errorf("enabled task post status = %q, want guarded", body["status"])
	}
}

// TestANPWiringMainCallRegression — the unwired-regression catch: main.go
// must actually call registerANPRoutes. Removing the call reverts the
// platform to the found-unwired state, and THIS test makes that a build
// failure (the v0.15.x lesson, made mechanical).
func TestANPWiringMainCallRegression(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Skip("main.go not readable in this environment")
	}
	if !strings.Contains(string(src), "registerANPRoutes(proxyMux") {
		t.Fatal("ANP UNWIRED: main.go no longer calls registerANPRoutes — the guard is present-but-unreachable again")
	}
}
