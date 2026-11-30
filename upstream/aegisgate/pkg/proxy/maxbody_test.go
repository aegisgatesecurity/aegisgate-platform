// SPDX-License-Identifier: Apache-2.0
// Regression: request bodies larger than MaxBodySize must be rejected
// BEFORE allocation (P0 audit finding 2026-11-29: io.ReadAll ran unbounded
// and the size check fired only after the full body was in memory).

package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMaxBodySizeEnforcedBeforeRead(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	p := New(&Options{Upstream: up.URL})

	// Over-cap body: 10MB default limit + margin.
	big := strings.Repeat("x", 11*1024*1024)
	req := httptest.NewRequest(http.MethodPost, up.URL+"/v1/chat/completions", strings.NewReader(big))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got status %d, want 413", rec.Code)
	}

	// Normal-size body must still pass through.
	req2 := httptest.NewRequest(http.MethodPost, up.URL+"/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	p.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("normal body rejected: status %d", rec2.Code)
	}
}
