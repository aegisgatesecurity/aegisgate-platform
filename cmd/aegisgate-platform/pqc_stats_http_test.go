// SPDX-License-Identifier: Apache-2.0
// P7 telemetry tests: the /api/v1/pqc/stats endpoint and the Lens
// feature-detect header counting on the IOC pull (the queryable twin
// of the Lens WebCrypto ML-DSA feature-detect path — the PQ-verify
// ratio signal the design doc §4.2 watches before dropping the
// entitlement ECDSA leg).
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestPQCStatsHandler_CountsAndRatio(t *testing.T) {
	// Reset the process-wide counters for a deterministic assertion.
	lensPQCStatCounters.MLDSAReports.Store(0)
	lensPQCStatCounters.ClassicalReports.Store(0)

	h := pqcStatsHandler()
	// Empty counters: zero ratio, no divide-by-zero.
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/api/v1/pqc/stats", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var zero pqcStats
	if err := json.Unmarshal(w.Body.Bytes(), &zero); err != nil {
		t.Fatal(err)
	}
	if zero.LensMLDSAReports != 0 || zero.LensClassicalReports != 0 || zero.LensMLDSARatio != 0 {
		t.Fatalf("empty stats = %+v, want zeros", zero)
	}

	// 3 PQ + 1 classical reports -> ratio 0.75.
	recordLensMldsaReport("1")
	recordLensMldsaReport("1")
	recordLensMldsaReport("1")
	recordLensMldsaReport("0")
	// Malformed/absent values must not be counted.
	recordLensMldsaReport("")
	recordLensMldsaReport("yes")
	recordLensMldsaReport("2")

	w = httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/api/v1/pqc/stats", nil))
	var got pqcStats
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.LensMLDSAReports != 3 || got.LensClassicalReports != 1 {
		t.Fatalf("counters = %+v, want mldsa=3 classical=1 (malformed ignored)", got)
	}
	if got.LensMLDSARatio != 0.75 {
		t.Fatalf("ratio = %v, want 0.75", got.LensMLDSARatio)
	}

	// Method guard.
	w = httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, "/api/v1/pqc/stats", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", w.Code)
	}
}

func TestRecordLensMldsaReport_Concurrent(t *testing.T) {
	// The IOC pull handler runs on dashboard-mux goroutines; the
	// counters must be race-free (exercised by -race on this package).
	lensPQCStatCounters.MLDSAReports.Store(0)
	lensPQCStatCounters.ClassicalReports.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(pq bool) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if pq {
					recordLensMldsaReport("1")
				} else {
					recordLensMldsaReport("0")
				}
			}
		}(i%2 == 0)
	}
	wg.Wait()
	if m := lensPQCStatCounters.MLDSAReports.Load(); m != 500 {
		t.Fatalf("mldsa reports = %d, want 500", m)
	}
	if c := lensPQCStatCounters.ClassicalReports.Load(); c != 500 {
		t.Fatalf("classical reports = %d, want 500", c)
	}
}

func TestLensIOCPull_CountsMldsaHeader(t *testing.T) {
	// End-to-end: the /api/v1/ioc/latest handler counts the Lens
	// feature-detect header, and /api/v1/pqc/stats serves the ratio.
	lensPQCStatCounters.MLDSAReports.Store(0)
	lensPQCStatCounters.ClassicalReports.Store(0)
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "")
	w := lensTestWiring(t) // same helper the lens_ioc API tests use
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, v := range []string{"1", "1", "0"} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/ioc/latest", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Aegisgate-Lens-Mldsa", v)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ioc pull with header %q: status %d", v, resp.StatusCode)
		}
	}
	// A pull without the header must not count.
	resp, err := http.Get(srv.URL + "/api/v1/ioc/latest")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/pqc/stats", nil)
	statsResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK {
		t.Fatalf("pqc stats status = %d", statsResp.StatusCode)
	}
	var got pqcStats
	if err := json.NewDecoder(statsResp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.LensMLDSAReports != 2 || got.LensClassicalReports != 1 {
		t.Fatalf("counted pulls = %+v, want mldsa=2 classical=1", got)
	}
	if got.LensMLDSARatio < 0.66 || got.LensMLDSARatio > 0.67 {
		t.Fatalf("ratio = %v, want ~0.667", got.LensMLDSARatio)
	}
}
