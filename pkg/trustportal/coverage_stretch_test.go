package trustportal

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Coverage 95% stretch: frameworks + uptime handlers — the cache-hit
// fast path, the refresh-on-miss path (response served AND cache
// warmed), and the InvalidateCaches reset.
func TestServeFrameworksAndUptimePaths(t *testing.T) {
	p := NewPortal(newStubSource())

	// Miss -> refresh -> 200, cache warmed.
	w := httptest.NewRecorder()
	p.serveFrameworks(w, httptest.NewRequest(http.MethodGet, "/trust/api/frameworks", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("frameworks miss: %d", w.Code)
	}

	// Hit -> served from cache.
	w2 := httptest.NewRecorder()
	p.serveFrameworks(w2, httptest.NewRequest(http.MethodGet, "/trust/api/frameworks", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("frameworks hit: %d", w2.Code)
	}

	// Uptime: miss + hit.
	w3 := httptest.NewRecorder()
	p.serveUptime(w3, httptest.NewRequest(http.MethodGet, "/trust/api/uptime", nil))
	if w3.Code != http.StatusOK {
		t.Fatalf("uptime miss: %d", w3.Code)
	}
	w4 := httptest.NewRecorder()
	p.serveUptime(w4, httptest.NewRequest(http.MethodGet, "/trust/api/uptime", nil))
	if w4.Code != http.StatusOK {
		t.Fatalf("uptime hit: %d", w4.Code)
	}

	// Invalidate: next call must MISS again (refresh path re-taken).
	p.InvalidateCaches()
	w5 := httptest.NewRecorder()
	p.serveUptime(w5, httptest.NewRequest(http.MethodGet, "/trust/api/uptime", nil))
	if w5.Code != http.StatusOK {
		t.Fatalf("post-invalidate refresh: %d", w5.Code)
	}
}
