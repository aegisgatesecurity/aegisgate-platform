// SPDX-License-Identifier: Apache-2.0
// Coverage tests for the PostgreSQL-backed legal hold store against the
// local test PostgreSQL instance (see testlab synth stack).

package legalhold

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// covTestDatabaseURL returns the PostgreSQL URL used by these unit tests.
func covTestDatabaseURL() string {
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	return "postgres://aegisgate:aegisgate_test_pass@localhost:5433/aegisgate_test?sslmode=disable"
}

// newCovPostgresStore connects to the test database and returns a
// PostgresStore plus the raw pool for cleanup.
func newCovPostgresStore(t *testing.T) (*PostgresStore, *pgxpool.Pool) {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), covTestDatabaseURL())
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	return store, pool
}

// TestPostgresStoreLifecycle exercises Create/IsUnderHold/GetActiveHolds/
// Release/Get/List against PostgreSQL.
func TestPostgresStoreLifecycle(t *testing.T) {
	store, pool := newCovPostgresStore(t)
	ctx := context.Background()

	entityID := fmt.Sprintf("cov-user-%d", time.Now().UnixNano())
	holdID := fmt.Sprintf("cov-hold-%d", time.Now().UnixNano())
	created := time.Now().UTC().Truncate(time.Microsecond)

	h := &Hold{
		ID:         holdID,
		EntityID:   entityID,
		EntityType: "user",
		Reason:     "litigation cov",
		IssuedBy:   "cov-admin",
		CreatedAt:  created,
	}
	if err := store.Create(ctx, h); err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM legal_holds WHERE entity_id = $1`, entityID)
	})

	if !store.IsUnderHold(ctx, entityID) {
		t.Fatal("IsUnderHold should be true for held entity")
	}
	if store.IsUnderHold(ctx, "cov-never-held") {
		t.Fatal("IsUnderHold should be false for unheld entity")
	}

	active := store.GetActiveHolds(ctx, entityID)
	if len(active) != 1 || active[0].ID != holdID || active[0].Reason != "litigation cov" {
		t.Fatalf("GetActiveHolds returned wrong holds: %+v", active)
	}

	got, err := store.Get(ctx, holdID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.EntityID != entityID || got.EntityType != "user" || got.IssuedBy != "cov-admin" {
		t.Fatalf("Get returned wrong hold: %+v", got)
	}
	if !got.IsActive() {
		t.Fatalf("hold should be active before release: %+v", got)
	}

	// Release and verify state transitions.
	if err := store.Release(ctx, holdID); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if store.IsUnderHold(ctx, entityID) {
		t.Fatal("IsUnderHold should be false after release")
	}
	if holds := store.GetActiveHolds(ctx, entityID); len(holds) != 0 {
		t.Fatalf("GetActiveHolds after release should be empty: %+v", holds)
	}

	got, err = store.Get(ctx, holdID)
	if err != nil {
		t.Fatalf("Get after release: %v", err)
	}
	if got.IsActive() {
		t.Fatal("hold should be inactive after release")
	}

	// List must include the released hold, with ReleasedAt populated.
	listed := store.List(ctx)
	found := false
	for _, lh := range listed {
		if lh.ID == holdID {
			found = true
			if lh.ReleasedAt.IsZero() {
				t.Fatal("List should expose released_at for released hold")
			}
		}
	}
	if !found {
		t.Fatal("List did not include the released hold")
	}
}

// TestPostgresStoreCreateWithTenant verifies tenant-scoped holds persist and
// remain visible (the store treats an empty tenant as admin scope).
func TestPostgresStoreCreateWithTenant(t *testing.T) {
	store, pool := newCovPostgresStore(t)
	ctx := context.Background()

	entityID := fmt.Sprintf("cov-tnt-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM legal_holds WHERE entity_id = $1`, entityID)
	})

	h := &Hold{
		ID:         fmt.Sprintf("cov-hold-tnt-%d", time.Now().UnixNano()),
		EntityID:   entityID,
		EntityType: "agent",
		Reason:     "tenant scoped",
		IssuedBy:   "cov-admin",
		CreatedAt:  time.Now().UTC(),
		TenantID:   "tnt_cov_tenant",
	}
	if err := store.Create(ctx, h); err != nil {
		t.Fatalf("Create with tenant: %v", err)
	}
	if !store.IsUnderHold(ctx, entityID) {
		t.Fatal("tenant-scoped hold should be visible to admin-scoped checks")
	}
}

// TestPostgresStoreGetNotFound verifies Get errors for an unknown hold ID.
func TestPostgresStoreGetNotFound(t *testing.T) {
	store, _ := newCovPostgresStore(t)
	if _, err := store.Get(context.Background(), "cov-no-such-hold"); err == nil {
		t.Fatal("Get of unknown hold should fail")
	}
}

// TestPostgresStoreNilPool verifies the store fails closed when the pool is
// nil (no database initialized).
func TestPostgresStoreNilPool(t *testing.T) {
	s := &PostgresStore{}
	ctx := context.Background()

	h := &Hold{ID: "x", EntityID: "e", Reason: "r", CreatedAt: time.Now()}
	if err := s.Create(ctx, h); err == nil {
		t.Fatal("Create with nil pool should fail")
	}
	if err := s.Release(ctx, "x"); err == nil {
		t.Fatal("Release with nil pool should fail")
	}
	if s.IsUnderHold(ctx, "x") {
		t.Fatal("IsUnderHold with nil pool should return false")
	}
	if holds := s.GetActiveHolds(ctx, "x"); holds != nil {
		t.Fatalf("GetActiveHolds with nil pool = %v, want nil", holds)
	}
	if holds := s.List(ctx); holds != nil {
		t.Fatalf("List with nil pool = %v, want nil", holds)
	}
	if _, err := s.Get(ctx, "x"); err == nil {
		t.Fatal("Get with nil pool should fail")
	}
}

// TestServiceWithPostgresStore verifies the Service delegates to the
// Postgres store end-to-end.
func TestServiceWithPostgresStore(t *testing.T) {
	store, pool := newCovPostgresStore(t)
	svc := NewService()
	svc.SetStore(store)
	ctx := context.Background()

	entityID := fmt.Sprintf("cov-svc-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM legal_holds WHERE entity_id = $1`, entityID)
	})

	hold, err := svc.CreateHold(ctx, entityID, "user", "cov service case", "cov-admin")
	if err != nil {
		t.Fatalf("CreateHold: %v", err)
	}
	if !svc.IsUnderHold(ctx, entityID) {
		t.Fatal("service IsUnderHold should see the postgres hold")
	}
	// BUG (see below): GetActiveHolds with a store set reads only the
	// in-memory map, which CreateHold does not populate — expect empty.
	if holds := svc.GetActiveHolds(ctx, entityID); len(holds) != 0 {
		t.Fatalf("current behavior: GetActiveHolds with store reads only the in-memory map, got %+v", holds)
	}
	if err := svc.ReleaseHold(ctx, hold.ID); err != nil {
		t.Fatalf("service ReleaseHold: %v", err)
	}
	if svc.IsUnderHold(ctx, entityID) {
		t.Fatal("service IsUnderHold should be false after release")
	}

	// BUG (documented, not fixed here): when a store is set, CreateHold
	// persists only to the store and does not populate the in-memory map,
	// yet Service.GetActiveHolds/ListHolds/GetHold read only the in-memory
	// map. These assertions pin the CURRENT behavior so a fix that makes
	// these methods delegate to the store will be noticed.
	if holds := svc.GetActiveHolds(ctx, entityID); len(holds) != 0 {
		t.Fatalf("current behavior: GetActiveHolds with store reads only the in-memory map, got %+v", holds)
	}
	if _, err := svc.GetHold(ctx, hold.ID); err == nil {
		t.Fatal("current behavior: GetHold with store set reads only the in-memory map and should not find the store-persisted hold")
	}
}
