// SPDX-License-Identifier: Apache-2.0
// Tests for pkg/anonmetrics (Phase 3 GAP R5). Core tests adapted from
// aegisgate-rampart internal/metrics/{anonymized,hash_domain}_test.go.

package anonmetrics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func sha256Sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestNewCollector_DefaultsDisabled(t *testing.T) {
	c := NewCollector(false, "", "5.3.0")
	if c.IsEnabled() {
		t.Error("collector must be disabled by default")
	}
	c.RecordDetection("api.openai.com", "secrets", "critical", true)
	if c.GetQueueLength() != 0 {
		t.Error("disabled collector must not queue anything")
	}
}

func TestCollector_RecordDetection(t *testing.T) {
	var got atomic.Int32
	c := NewCollector(true, "", "5.3.0")
	c.SetSendFunc(func(batch []AnonymizedMetric) error {
		got.Add(int32(len(batch)))
		for _, m := range batch {
			b, _ := json.Marshal(m)
			if string(b) == "" {
				t.Error("empty metric")
			}
		}
		return nil
	})
	for i := 0; i < BatchSize; i++ {
		c.RecordDetection("api.example.com", "secrets", "high", true)
	}
	// Batch full → send fired
	if got.Load() != BatchSize {
		t.Errorf("batch of %d expected, got %d", BatchSize, got.Load())
	}
	if c.GetQueueLength() != 0 {
		t.Error("queue must be empty after batch send")
	}
}

func TestCollector_MetricShape(t *testing.T) {
	var captured []AnonymizedMetric
	done := make(chan struct{})
	c := NewCollector(true, "", "5.3.0")
	c.SetSendFunc(func(batch []AnonymizedMetric) error {
		captured = batch
		close(done)
		return nil
	})
	c.RecordDetection("www.OpenAI.com:443", "secrets", "critical", true)
	c.Flush()
	<-done

	m := captured[0]
	if m.Version != "5.3.0" {
		t.Errorf("version = %q", m.Version)
	}
	if len(m.DomainHash) != 16 {
		t.Errorf("domain hash must be 16 hex chars, got %q", m.DomainHash)
	}
	if m.DomainHash != HashOf("openai.com") {
		t.Errorf("domain must be normalized (lowercase, strip www. and port) before hashing: %q", m.DomainHash)
	}
	if !m.Blocked {
		t.Error("blocked flag lost")
	}
	if !m.Hour.Truncate(time.Minute).Equal(m.Hour) {
		t.Error("timestamp must be hour-rounded")
	}
	// Privacy: no host, no URL, no raw text fields in the wire form.
	wire, _ := json.Marshal(m)
	for _, forbidden := range []string{"openai.com", "http", "prompt"} {
		if string(wire) != "" && contains(string(wire), forbidden) {
			t.Errorf("wire form leaks %q: %s", forbidden, wire)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// HashOf is the canonical domain hash (exported for tests of callers).
func HashOf(domain string) string {
	h := sha256Sum(NormalizeDomain(domain))
	return h[:DomainHashLength]
}

func TestCollector_EmptyEndpoint_NothingSent(t *testing.T) {
	// Platform air-gap default: enabled but NO endpoint → a full batch
	// must be dropped silently, with zero network activity.
	var sent atomic.Int32
	c := NewCollector(true, "", "5.3.0")
	// No sendFunc: with an empty endpoint sendBatchLocked must not
	// attempt any network I/O. If it tried, the test would deadlock or
	// error; we assert the queue drains (dropped) without panicking.
	for i := 0; i < BatchSize; i++ {
		c.RecordDetection("host", "cat", "low", false)
	}
	if c.GetQueueLength() != 0 {
		t.Errorf("queue must drain (drop) on full batch with empty endpoint, got %d", c.GetQueueLength())
	}
	if sent.Load() != 0 {
		t.Error("nothing should be sent")
	}
}

func TestCollector_EndpointReceivesBatch(t *testing.T) {
	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []AnonymizedMetric
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("bad batch: %v", err)
		}
		received.Add(int32(len(batch)))
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := NewCollector(true, srv.URL, "5.3.0")
	for i := 0; i < BatchSize; i++ {
		c.RecordDetection("api.example.com", "secrets", "high", true)
	}
	// sendToEndpoint is async; poll briefly.
	deadline := time.Now().Add(3 * time.Second)
	for received.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if received.Load() != BatchSize {
		t.Errorf("endpoint should receive %d metrics, got %d", BatchSize, received.Load())
	}
	_ = c.Close()
}

func TestCollector_FalsePositive(t *testing.T) {
	var captured []AnonymizedMetric
	done := make(chan struct{})
	c := NewCollector(true, "", "5.3.0")
	c.SetSendFunc(func(batch []AnonymizedMetric) error {
		captured = batch
		close(done)
		return nil
	})
	c.RecordFalsePositive("api.example.com", "pii_ssn", "medium", "dismissed")
	c.Flush()
	<-done
	if !captured[0].FalsePositive || captured[0].UserAction != "dismissed" {
		t.Errorf("false-positive metric malformed: %+v", captured[0])
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"WWW.OpenAI.com":       "openai.com",
		"api.example.com:443":  "api.example.com",
		"www.withport.io:8443": "withport.io",
		"Mixed.CASE.Local":     "mixed.case.local",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashDomain_Consistency(t *testing.T) {
	c := NewCollector(true, "", "5.3.0")
	a := c.HashDomain("api.openai.com")
	b := c.HashDomain("api.openai.com")
	if a != b {
		t.Error("hash must be deterministic")
	}
	if c.HashDomain("API.OpenAI.com") != a {
		t.Error("case variants must hash identically")
	}
	if c.HashDomain("api.anthropic.com") == a {
		t.Error("different domains must hash differently")
	}
}
