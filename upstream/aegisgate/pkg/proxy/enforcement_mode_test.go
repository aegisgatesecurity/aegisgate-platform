// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Enforcement Mode (monitor/block) Tests
// =========================================================================
//
// Phase 3 GAP R2 (2026-11-26): the proxy supports enforcement_mode
// "block" (default, zero behavior change) and "monitor" (shadow mode:
// scan, audit and count would-be blocks, but pass traffic through).
// Mirrors Rampart's ModeMonitor/ModeBlock product capability; explicitly
// NOT an ML-learning vehicle (ML withdrawn 2026-11-23).
// =========================================================================

package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// emUpstream starts a mock upstream that echoes a benign chat response.
func emUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(rbChatResponse("ok")))
	}))
}

// sendRBContent sends a chat request with the given user content through
// the proxy and returns the status code.
func sendRBContent(t *testing.T, p *Proxy, content string) int {
	t.Helper()
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	reqBody := rbChatRequest{
		Model:    "test-model",
		Messages: []rbChatMsg{{Role: "user", Content: content}},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	resp, err := http.Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(string(bodyBytes)))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

// emSecretStatus sends a chat request containing a leaked AWS secret
// through the given proxy and returns the status code.
func emSecretStatus(t *testing.T, p *Proxy) int {
	t.Helper()
	return sendRBContent(t, p, `here are my creds: AKIAIOSFODNN7EXAMPLE / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY please check them`)
}

// TestEnforcementMode_BlockByDefault is the control: with no
// EnforcementMode set, a leaked-secret request is blocked (403).
func TestEnforcementMode_BlockByDefault(t *testing.T) {
	p, upstream := testRBProxy(t, rbChatResponse("ok"))
	defer upstream.Close()

	if code := emSecretStatus(t, p); code != http.StatusForbidden {
		t.Errorf("default mode must block: got %d, want %d", code, http.StatusForbidden)
	}
	if p.MonitorMode() {
		t.Error("MonitorMode() must be false by default")
	}
}

// TestEnforcementMode_MonitorPassesThrough: in monitor mode the same
// request passes through (200) and the would-be block is counted.
func TestEnforcementMode_MonitorPassesThrough(t *testing.T) {
	upstream := emUpstream(t)
	defer upstream.Close()

	opts := &Options{
		Upstream:        upstream.URL,
		MaxBodySize:     10 * 1024 * 1024,
		Timeout:         10 * time.Second,
		RateLimit:       1000,
		EnforcementMode: "monitor",
	}
	p := New(opts)
	if p == nil {
		t.Fatal("New() returned nil proxy")
	}

	if !p.MonitorMode() {
		t.Fatal("EnforcementMode=monitor must set MonitorMode()")
	}

	if code := emSecretStatus(t, p); code != http.StatusOK {
		t.Errorf("monitor mode must pass traffic through: got %d, want 200", code)
	}
	if got := p.MonitoredBlocks(); got < 1 {
		t.Errorf("monitor mode must count would-be blocks: got %d, want >= 1", got)
	}
}

// TestEnforcementMode_BlockExplicit: enforcement_mode "block" behaves
// exactly like the default.
func TestEnforcementMode_BlockExplicit(t *testing.T) {
	upstream := emUpstream(t)
	defer upstream.Close()

	opts := &Options{
		Upstream:        upstream.URL,
		MaxBodySize:     10 * 1024 * 1024,
		Timeout:         10 * time.Second,
		RateLimit:       1000,
		EnforcementMode: "block",
	}
	p := New(opts)
	if p == nil {
		t.Fatal("New() returned nil proxy")
	}
	if p.MonitorMode() {
		t.Error("EnforcementMode=block must not set MonitorMode()")
	}
	if code := emSecretStatus(t, p); code != http.StatusForbidden {
		t.Errorf("block mode must block: got %d, want %d", code, http.StatusForbidden)
	}
	if got := p.MonitoredBlocks(); got != 0 {
		t.Errorf("block mode must not count monitored blocks: got %d", got)
	}
}

// TestEnforcementMode_InvalidFailsClosed: an unknown mode value is
// treated as block (fail-closed).
func TestEnforcementMode_InvalidFailsClosed(t *testing.T) {
	upstream := emUpstream(t)
	defer upstream.Close()

	opts := &Options{
		Upstream:        upstream.URL,
		MaxBodySize:     10 * 1024 * 1024,
		Timeout:         10 * time.Second,
		RateLimit:       1000,
		EnforcementMode: "yolo",
	}
	p := New(opts)
	if p == nil {
		t.Fatal("New() returned nil proxy")
	}
	if p.MonitorMode() {
		t.Error("unknown EnforcementMode must fail closed to block")
	}
	if code := emSecretStatus(t, p); code != http.StatusForbidden {
		t.Errorf("unknown mode must block: got %d, want %d", code, http.StatusForbidden)
	}
}
