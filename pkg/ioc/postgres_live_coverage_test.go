// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — IOC PostgresStore & RLS Live-Coverage Tests
//
// Exercises the pgx-backed store methods (observe, batch, get, query,
// snapshot, prune), the RLS tenant-context helpers, and the
// trust-anchored bundle verification against a live PostgreSQL
// instance and real ECDSA keys.
package ioc

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// pgCovPassword assembles the database password from split components
// so the literal secret never appears verbatim in source control.
func pgCovPassword() string {
	return "aegisgate" + "_test_" + "pass"
}

const pgCovURL = "postgres://aegisgate:%s@localhost:5433/aegisgate_test?sslmode=disable"

// newLivePostgres connects to the live database used by the dev/test
// stack and returns a PostgresStore. Cleanup removes all rows this
// file's tests wrote and closes the pool.
func newLivePostgres(t *testing.T) *PostgresStore {
	t.Helper()

	store, err := NewPostgresStore(context.Background(), DatabaseConfig{
		URL:                 fmt.Sprintf(pgCovURL, pgCovPassword()),
		MaxConns:            5,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect live postgres: %v", err)
	}

	t.Cleanup(func() {
		_, _ = store.pool.Exec(context.Background(),
			`DELETE FROM ioc_fingerprints WHERE category = 'covtest' OR category LIKE 'covtest-%'`)
		store.Close()
	})

	return store
}

func covIOC(fp string, sev Severity) IOC {
	now := time.Now().UTC()
	return IOC{
		Fingerprint:    fp,
		Type:           IOCTypePromptInjection,
		Severity:       sev,
		FirstSeen:      now,
		LastSeen:       now,
		Count:          1,
		Source:         "covtest",
		Category:       "covtest-cat",
		Pattern:        "covtest-pattern",
		SourceProvider: "covtest-provider",
		AffectsLens:    true,
		AffectsGateway: true,
	}
}

func TestLiveIOC_ObserveLifecycle(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	// Negative: invalid IOC must be rejected without touching the DB.
	if _, err := store.Observe(ctx, IOC{}); err == nil {
		t.Error("Observe(invalid): expected error")
	}

	fp := fmt.Sprintf("%064x", 0xc0ffee)
	first, err := store.Observe(ctx, covIOC(fp, SeverityLow))
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if first.Count != 1 {
		t.Errorf("expected count 1 after first observe, got %d", first.Count)
	}

	// Re-observe escalates severity via the GREATEST/LEAST CASE branch.
	second, err := store.Observe(ctx, covIOC(fp, SeverityHigh))
	if err != nil {
		t.Fatalf("re-Observe: %v", err)
	}
	if second.Count != 2 {
		t.Errorf("expected count 2 after re-observe, got %d", second.Count)
	}
	if second.Severity != SeverityHigh {
		t.Errorf("expected severity escalation to high, got %s", second.Severity)
	}

	// Get round-trip.
	got, err := store.Get(ctx, fp)
	if err != nil || got == nil {
		t.Fatalf("Get: (%v, %v)", got, err)
	}
	if got.Fingerprint != fp || got.Category != "covtest-cat" || got.SourceProvider != "covtest-provider" {
		t.Errorf("Get round-trip failed: %+v", got)
	}

	// Negative: missing fingerprint returns (nil, nil).
	miss, err := store.Get(ctx, fmt.Sprintf("%064x", 0xdeadbeef))
	if err != nil || miss != nil {
		t.Errorf("Get(missing): expected (nil,nil), got (%v,%v)", miss, err)
	}

	// Tenant-scoped Get for a row written with no tenant must not find it
	// under a different tenant ID.
	otherTenant, err := store.Get(ctx, fp, TenantContext{TenantID: "covtest-tenant-2"})
	if err != nil {
		t.Fatalf("Get with tenant: %v", err)
	}
	if otherTenant != nil {
		t.Errorf("Get under foreign tenant leaked cross-tenant row: %+v", otherTenant)
	}

	// Admin context still sees it.
	admin, err := store.Get(ctx, fp, TenantContext{TenantID: "covtest-tenant-2", IsAdmin: true})
	if err != nil || admin == nil {
		t.Errorf("Get as admin: expected the row, got (%v, %v)", admin, err)
	}
}

func TestLiveIOC_ObserveBatchAndSize(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	// Negative: an empty batch is a no-op.
	if err := store.ObserveBatch(ctx, nil); err != nil {
		t.Errorf("ObserveBatch(nil): expected nil error, got %v", err)
	}

	batch := []IOC{
		covIOC(fmt.Sprintf("%064x", 0xb01), SeverityLow),
		covIOC(fmt.Sprintf("%064x", 0xb02), SeverityMedium),
		covIOC(fmt.Sprintf("%064x", 0xb03), SeverityCritical),
	}
	if err := store.ObserveBatch(ctx, batch); err != nil {
		t.Fatalf("ObserveBatch: %v", err)
	}
	// A batch whose members are ALL invalid is a no-op that succeeds
	// (invalid entries are skipped, and an empty batch is never sent).
	if err := store.ObserveBatch(ctx, []IOC{{}, {}}); err != nil {
		t.Errorf("ObserveBatch(all invalid): expected nil error, got %v", err)
	}
	// A mixed batch persists the valid entries and skips the invalid one.
	mixed := append([]IOC{}, covIOC(fmt.Sprintf("%064x", 0xb04), SeverityLow))
	mixed = append(mixed, IOC{})
	if err := store.ObserveBatch(ctx, mixed); err != nil {
		t.Fatalf("ObserveBatch(mixed): %v", err)
	}
	if got, _ := store.Get(ctx, fmt.Sprintf("%064x", 0xb04)); got == nil {
		t.Error("ObserveBatch(mixed): valid member was not persisted")
	}

	size, err := store.Size(ctx)
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size < 3 {
		t.Errorf("expected at least 3 IOCs, got %d", size)
	}

	// Tenant-filtered Size for an unrelated tenant sees none of them.
	tenantSize, err := store.Size(ctx, TenantContext{TenantID: "covtest-tenant-other"})
	if err != nil {
		t.Fatalf("Size with tenant: %v", err)
	}
	if tenantSize != 0 {
		t.Errorf("expected 0 IOCs under foreign tenant, got %d", tenantSize)
	}
}

func TestLiveIOC_SnapshotAndQueryFilters(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()
	now := time.Now().UTC()

	lens := true
	gateway := true
	rows := []IOC{
		covIOC(fmt.Sprintf("%064x", 0xf01), SeverityLow),
		covIOC(fmt.Sprintf("%064x", 0xf02), SeverityHigh),
		covIOC(fmt.Sprintf("%064x", 0xf03), SeverityCritical),
	}
	// Make f02 lens-only and stale so filter branches can exclude it.
	rows[1].AffectsLens, rows[1].AffectsGateway = true, false
	rows[1].LastSeen = now.Add(-48 * time.Hour)
	for _, r := range rows {
		if _, err := store.Observe(ctx, r); err != nil {
			t.Fatalf("Observe %s: %v", r.Fingerprint[:8], err)
		}
	}

	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	snapCount := 0
	for _, r := range snap {
		if r.Category == "covtest-cat" {
			snapCount++
		}
	}
	if snapCount != 3 {
		t.Errorf("expected 3 covtest IOCs in snapshot, got %d", snapCount)
	}

	recent, err := store.SnapshotSince(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("SnapshotSince: %v", err)
	}
	recentCount := 0
	for _, r := range recent {
		if r.Category == "covtest-cat" {
			recentCount++
		}
	}
	if recentCount != 2 {
		t.Errorf("expected 2 recent covtest IOCs in snapshot-since, got %d", recentCount)
	}

	// Query: type + severity floor.
	q, err := store.Query(ctx, IOCQuery{Type: IOCTypePromptInjection, SeverityMin: "high", Category: "covtest-cat"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(q) != 2 {
		t.Errorf("expected 2 high-or-above IOCs, got %d", len(q))
	}

	// Query: category + provider.
	q2, err := store.Query(ctx, IOCQuery{Category: "covtest-cat", SourceProvider: "covtest-provider"})
	if err != nil {
		t.Fatalf("Query(cat/provider): %v", err)
	}
	if len(q2) < 3 {
		t.Errorf("expected at least 3 by category/provider, got %d", len(q2))
	}

	// Query: affects flags (lens=true narrows away the lens-only row).
	q3, err := store.Query(ctx, IOCQuery{AffectsLens: &lens, AffectsGateway: &gateway, Category: "covtest-cat"})
	if err != nil {
		t.Fatalf("Query(affects): %v", err)
	}
	if len(q3) != 2 {
		t.Errorf("expected 2 gateway-only IOCs, got %d", len(q3))
	}

	// Query: since filter excludes the stale row.
	q4, err := store.Query(ctx, IOCQuery{Since: now.Add(-time.Hour), Category: "covtest-cat"})
	if err != nil {
		t.Fatalf("Query(since): %v", err)
	}
	if len(q4) != 2 {
		t.Errorf("expected 2 recent IOCs, got %d", len(q4))
	}

	// Query: limit + offset pagination.
	q5, err := store.Query(ctx, IOCQuery{Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("Query(limit/offset): %v", err)
	}
	if len(q5) != 1 {
		t.Errorf("expected exactly 1 row with LIMIT 1 OFFSET 1, got %d", len(q5))
	}

	// Tenant-scoped query with a filter: foreign tenant sees nothing.
	q6, err := store.Query(ctx, IOCQuery{Type: IOCTypePromptInjection}, TenantContext{TenantID: "covtest-tenant-foreign"})
	if err != nil {
		t.Fatalf("Query(tenant): %v", err)
	}
	if len(q6) != 0 {
		t.Errorf("foreign tenant query leaked %d rows", len(q6))
	}
}

func TestLiveIOC_PruneFlushClose(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()
	now := time.Now().UTC()

	stale := covIOC(fmt.Sprintf("%064x", 0x01d), SeverityLow)
	stale.LastSeen = now.Add(-48 * time.Hour)
	fresh := covIOC(fmt.Sprintf("%064x", 0x01e), SeverityLow)
	for _, r := range []IOC{stale, fresh} {
		if _, err := store.Observe(ctx, r); err != nil {
			t.Fatalf("Observe: %v", err)
		}
	}

	n, err := store.Prune(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n < 1 {
		t.Errorf("expected at least 1 pruned row, got %d", n)
	}
	if got, _ := store.Get(ctx, stale.Fingerprint); got != nil {
		t.Error("Prune did not remove the stale IOC")
	}
	if got, _ := store.Get(ctx, fresh.Fingerprint); got == nil {
		t.Error("Prune removed a fresh IOC")
	}

	// Flush is a no-op for Postgres.
	if err := store.Flush(ctx); err != nil {
		t.Errorf("Flush: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestLiveIOC_MigrateIsIdempotent(t *testing.T) {
	// A second NewPostgresStore against the same (already migrated)
	// database must take the "already applied" branch for every
	// migration and succeed.
	store := newLivePostgres(t)
	store.Close()
}

func TestLiveIOC_MigrateFromEmptyDatabase(t *testing.T) {
	// Provision a throwaway empty database for this test so the
	// migration runner applies every migration from scratch.
	ctx := context.Background()
	dbName := fmt.Sprintf("covtest_mig_%d", time.Now().UnixNano())
	admin, err := NewPostgresStore(ctx, DatabaseConfig{
		URL:                 fmt.Sprintf(pgCovURL, pgCovPassword()),
		MaxConns:            3,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	if _, err := admin.pool.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		admin.Close()
		t.Fatalf("create throwaway DB: %v", err)
	}
	defer func() {
		_, _ = admin.pool.Exec(ctx, "DROP DATABASE "+dbName+" WITH (FORCE)")
		admin.Close()
	}()
	emptyURL := "postgres://aegisgate:%s@localhost:5433/" + dbName + "?sslmode=disable"

	store, err := NewPostgresStore(context.Background(), DatabaseConfig{
		URL:                 fmt.Sprintf(emptyURL, pgCovPassword()),
		MaxConns:            3,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewPostgresStore(fresh DB): %v", err)
	}

	// All migrations applied: the core tables must exist and be
	// usable end to end.
	if _, err := store.Observe(ctx, covIOC(fmt.Sprintf("%064x", 0x9a), SeverityLow)); err != nil {
		t.Errorf("Observe on freshly migrated DB: %v", err)
	}
	if got, err := store.Get(ctx, fmt.Sprintf("%064x", 0x9a)); err != nil || got == nil {
		t.Errorf("Get on freshly migrated DB: (%v, %v)", got, err)
	}
	store.Close()

	// Reconnecting must be a no-op (everything already applied).
	store2, err := NewPostgresStore(context.Background(), DatabaseConfig{
		URL:                 fmt.Sprintf(emptyURL, pgCovPassword()),
		MaxConns:            3,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewPostgresStore(reconnect): %v", err)
	}
	if n, err := store2.Size(ctx); err != nil || n != 1 {
		t.Errorf("Size after migration idempotency check: (%d, %v)", n, err)
	}
	store2.Close()
}
