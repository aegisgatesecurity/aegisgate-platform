// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Sync Manifest/Rate-Limit & Misc Coverage Tests
//
// Focused coverage for the manifest handler's delta-sync parsing, the
// health rate limiter, STIX type mapping, and the error branches of
// the RLS conn/tx helpers.
package ioc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	stixtypes "github.com/aegisgatesecurity/aegisgate/pkg/threatintel"
)

func covSync(t *testing.T, ratePerMinute int) *Sync {
	t.Helper()

	store, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sync, err := NewSync(SyncConfig{
		InstanceID:         "covtest-sync",
		SigningKey:         key,
		KeyID:              "covtest-key",
		Store:              store,
		Tier:               tier.TierProfessional,
		EnableShare:        true,
		EnableReceive:      true,
		ClientTimeout:      5 * time.Second,
		GossipInterval:     time.Hour, // effectively disabled
		RateLimitPerMinute: ratePerMinute,
	})
	if err != nil {
		t.Fatalf("NewSync: %v", err)
	}
	return sync
}

func TestSync_HandleManifest_ValidAndInvalidSince(t *testing.T) {
	sync := covSync(t, 60)

	// Valid RFC3339 since: must serve a signed bundle (200).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/manifest?since=2026-01-01T00:00:00Z", nil)
	rec := httptest.NewRecorder()
	sync.handleManifest(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("valid since: expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected application/json content type, got %q", ct)
	}

	// Invalid since: 400 with a descriptive message.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/manifest?since=not-a-date", nil)
	rec2 := httptest.NewRecorder()
	sync.handleManifest(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("invalid since: expected 400, got %d", rec2.Code)
	}
	if !contains(rec2.Body.String(), "invalid since parameter") {
		t.Errorf("unexpected error body: %s", rec2.Body.String())
	}

	// No since at all: full manifest, also 200.
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/manifest", nil)
	rec3 := httptest.NewRecorder()
	sync.handleManifest(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Errorf("no since: expected 200, got %d", rec3.Code)
	}
}

func TestSync_RateLimitedHealth_429AfterQuota(t *testing.T) {
	// One request per minute allowed: the second hit from the same
	// (non-peer) IP must be throttled with 429 + Retry-After.
	sync := covSync(t, 1)

	hit := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/health", nil)
		req.RemoteAddr = "203.0.113.9:4444"
		rec := httptest.NewRecorder()
		sync.rateLimitedHealth(rec, req)
		return rec.Code
	}

	if code := hit(); code != http.StatusOK {
		t.Fatalf("first health request: expected 200, got %d", code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/health", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	rec := httptest.NewRecorder()
	sync.rateLimitedHealth(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second health request: expected 429, got %d", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "60" {
		t.Errorf("expected Retry-After: 60, got %q", ra)
	}
}

func TestStix_IndicatorTypeMapping(t *testing.T) {
	if got, ok := stixIndicatorTypeToIOCType(stixtypes.IndicatorType("anomalous-activity")); !ok || got != IOCTypeAnomalyScore {
		t.Errorf("anomalous-activity: expected (%s,true), got (%s,%v)", IOCTypeAnomalyScore, got, ok)
	}
	if got, ok := stixIndicatorTypeToIOCType(stixtypes.IndicatorType("malicious-activity")); ok || got != "" {
		t.Errorf("malicious-activity: expected no canonical mapping, got (%s,%v)", got, ok)
	}
	if got, ok := stixIndicatorTypeToIOCType(stixtypes.IndicatorType("bogus-type")); ok || got != "" {
		t.Errorf("unknown type: expected no mapping, got (%s,%v)", got, ok)
	}
}

func TestRLS_ConnHelpers_ErrorBranches(t *testing.T) {
	store := newLivePostgres(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // every Exec must now fail

	conn, err := store.pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()

	if err := SetTenantContextOnConn(ctx, conn, "covtest", false); err == nil {
		t.Error("SetTenantContextOnConn with cancelled ctx: expected error")
	}
	if err := ClearTenantContextOnConn(ctx, conn); err == nil {
		t.Error("ClearTenantContextOnConn with cancelled ctx: expected error")
	}
}

func TestRLS_SetTenantContext_ErrorBranch(t *testing.T) {
	store := newLivePostgres(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	conn, err := store.pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()

	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(context.Background())

	if err := SetTenantContext(ctx, tx, "covtest", false); err == nil {
		t.Error("SetTenantContext with cancelled ctx: expected error")
	}
}

// contains is a tiny substring helper to avoid importing strings in
// every test function.
func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
