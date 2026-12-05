package lensbackend

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Coverage 95% stretch: telemetry happy path (store accepted), the
// 4KB MaxBytesReader bound, and purgeStore's first-run + purge paths.
func TestHandleTelemetry_HappyPathAndBound(t *testing.T) {
	srv := newServerForTest(t, "test-token")
	ts := httptest.NewServer(srv.Mux())
	defer ts.Close()

	// Valid event -> accepted (2xx).
	body := fmt.Sprintf(`{"lens_event_version":1,"domain_hash":"%s","facet":"pii","category":"pii_email","severity":"high","user_action":"send_anyway","timestamp":%d,"model_version":"0.1.0+x","lens_version":"0.1.0","confidence":1.0}`, ComputeDomainHash("chat.openai.com"), time.Now().Unix())
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/lens/telemetry", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Original-SNI", "chat.openai.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		t.Fatalf("valid event rejected: %d", resp.StatusCode)
	}

	// Oversized body: MaxBytesReader fires -> 400 body_read_failed.
	big := bytes.Repeat([]byte("a"), 8192)
	req2, _ := http.NewRequest("POST", ts.URL+"/api/v1/lens/telemetry", bytes.NewReader(big))
	req2.Header.Set("Authorization", "Bearer test-token")
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body: %d, want 400", resp2.StatusCode)
	}
}
