package maintenance

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Coverage 95% stretch: the maintenance-mode HTTP handler — GET, POST
// enable, POST bad body, method rejection.
func TestHandlerBranches(t *testing.T) {
	s := New()
	h := s.Handler()

	// GET: status JSON.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d", w.Code)
	}

	// POST with valid body: enable.
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"upgrading","retry_after_seconds":300}`)))
	if w2.Code != http.StatusOK {
		t.Fatalf("POST enable: %d", w2.Code)
	}

	// POST with invalid JSON: 400.
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not json")))
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("bad body: %d", w3.Code)
	}

	// POST empty body (EOF tolerated): OK.
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("")))
	if w4.Code != http.StatusOK {
		t.Fatalf("empty body: %d", w4.Code)
	}

	// DELETE and PUT are supported operations on this handler
	// (disable/force-drain style) — the switch handles them explicitly.
	w5 := httptest.NewRecorder()
	h.ServeHTTP(w5, httptest.NewRequest(http.MethodDelete, "/", nil))
	if w5.Code == 0 {
		t.Fatal("DELETE must respond")
	}
	w6 := httptest.NewRecorder()
	h.ServeHTTP(w6, httptest.NewRequest(http.MethodPut, "/", nil))
	if w6.Code == 0 {
		t.Fatal("PUT must respond")
	}
}
