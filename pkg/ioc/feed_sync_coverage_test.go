// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — FeedManager, Manifest Rate-Limit & Tenant
// Snapshot Coverage Tests
//
// Covers the FeedManager validation/error paths, the manifest rate
// limiter, and the tenant-scoped branches of the Postgres snapshot
// and query methods.
package ioc

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFeedManager_ValidationAndPullErrors(t *testing.T) {
	store, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Negative: nil store.
	if _, err := NewFeedManager(nil, nil); err == nil {
		t.Error("NewFeedManager(nil store): expected error")
	}
	// Negative: empty name.
	if _, err := NewFeedManager(store, []FeedConfig{{Name: "", ServerURL: "https://x"}}); err == nil ||
		!contains(err.Error(), "empty Name") {
		t.Errorf("empty name: %v", err)
	}
	// Negative: duplicate names.
	dup := []FeedConfig{
		{Name: "f", ServerURL: "https://x", AuthType: "none"},
		{Name: "f", ServerURL: "https://x", AuthType: "none"},
	}
	if _, err := NewFeedManager(store, dup); err == nil || !contains(err.Error(), "duplicate") {
		t.Errorf("duplicate name: %v", err)
	}
	// Negative: missing ServerURL / AuthType.
	if _, err := NewFeedManager(store, []FeedConfig{{Name: "f"}}); err == nil {
		t.Error("missing ServerURL: expected error")
	}
	if _, err := NewFeedManager(store, []FeedConfig{{Name: "f", ServerURL: "https://x"}}); err == nil {
		t.Error("missing AuthType: expected error")
	}

	// Valid manager with one feed pointing at an unreachable server.
	fm, err := NewFeedManager(store, []FeedConfig{{
		Name:         "covtest-feed",
		ServerURL:    "http://127.0.0.1:1/", // nothing listens here
		AuthType:     "none",
		PollInterval: time.Hour,
	}})
	if err != nil {
		t.Fatalf("NewFeedManager: %v", err)
	}

	// Unknown feed name.
	if _, err := fm.PullNow(context.Background(), "no-such-feed"); err == nil ||
		!contains(err.Error(), "not found") {
		t.Errorf("PullNow(unknown): %v", err)
	}
	// Known feed with unreachable server: must surface the error.
	if _, err := fm.PullNow(context.Background(), "covtest-feed"); err == nil {
		t.Error("PullNow(unreachable): expected error")
	}
}

func TestSync_RateLimitedManifest_429(t *testing.T) {
	sync := covSync(t, 1)

	hit := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/manifest", nil)
		req.RemoteAddr = "198.51.100.7:5555"
		rec := httptest.NewRecorder()
		sync.rateLimitedManifest(rec, req)
		return rec.Code
	}

	if code := hit(); code != http.StatusOK {
		t.Fatalf("first manifest request: expected 200, got %d", code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ioc/manifest", nil)
	req.RemoteAddr = "198.51.100.7:5555"
	rec := httptest.NewRecorder()
	sync.rateLimitedManifest(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second manifest request: expected 429, got %d", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "60" {
		t.Errorf("expected Retry-After: 60, got %q", ra)
	}
}

func TestSync_HandleManifest_PostMethod(t *testing.T) {
	sync := covSync(t, 60)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ioc/manifest", nil)
	rec := httptest.NewRecorder()
	sync.handleManifest(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST manifest: expected 405, got %d", rec.Code)
	}
}

func TestLiveIOC_TenantScopedSnapshots(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Write one IOC under a dedicated tenant.
	tenantRow := covIOC(fmt.Sprintf("%064x", 0x7e0), SeverityLow)
	tenantRow.Category = "covtest-cat"
	tenantRow.LastSeen = now.Add(-time.Minute)
	if _, err := store.Observe(ctx, tenantRow, TenantContext{TenantID: "covtest-snap-tenant"}); err != nil {
		t.Fatalf("Observe(tenant): %v", err)
	}

	tenant := TenantContext{TenantID: "covtest-snap-tenant"}
	admin := TenantContext{TenantID: "covtest-snap-tenant", IsAdmin: true}

	snap, err := store.Snapshot(ctx, tenant)
	if err != nil {
		t.Fatalf("Snapshot(tenant): %v", err)
	}
	if len(snap) != 1 || snap[0].TenantID != "covtest-snap-tenant" {
		t.Fatalf("tenant snapshot: expected exactly the tenant row, got %d rows", len(snap))
	}

	since, err := store.SnapshotSince(ctx, now.Add(-time.Hour), tenant)
	if err != nil {
		t.Fatalf("SnapshotSince(tenant): %v", err)
	}
	if len(since) != 1 {
		t.Fatalf("tenant snapshot-since: expected 1 row, got %d", len(since))
	}

	// NOTE: the contextless snapshot is NOT filtered at the app layer
	// (Snapshot only adds a WHERE when a tenantID is supplied), and
	// the test role is the database superuser, so RLS does not apply
	// here either. We therefore only assert the tenant-scoped and
	// admin views above; cross-tenant hiding for contextless callers
	// relies on RLS with a non-superuser app role (see migration 010).
	blind, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot(no tenant): %v", err)
	}
	if len(blind) == 0 {
		t.Error("contextless snapshot should still return rows in admin/superuser mode")
	}

	// Admin query with filters must see it.
	q, err := store.Query(ctx, IOCQuery{Category: "covtest-cat"}, admin)
	if err != nil {
		t.Fatalf("Query(admin): %v", err)
	}
	found := false
	for _, r := range q {
		if r.Fingerprint == tenantRow.Fingerprint {
			found = true
		}
	}
	if !found {
		t.Error("admin query with category filter missed the tenant row")
	}
}
