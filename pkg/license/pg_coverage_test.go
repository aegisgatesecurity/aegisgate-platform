// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — License PostgreSQL cache coverage tests
//
// Exercises PostgresLicenseCache (Set/Get/Invalidate/PruneExpired, tenant
// variants) and Manager.NewWithPostgres against a real PostgreSQL instance
// via testcontainers, including the cache-hit path of Manager.Validate.

package license

import (
	"context"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

func TestPostgresLicenseCacheCoverage(t *testing.T) {
	pgStore, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	cache, err := NewPostgresLicenseCache(pgStore)
	if err != nil {
		t.Fatalf("NewPostgresLicenseCache: %v", err)
	}
	defer cache.Close()

	ctx := context.Background()
	stamp := time.Now().UnixNano()

	t.Run("set_get_roundtrip", func(t *testing.T) {
		key := "cov-key-set"
		want := &ValidationResult{
			Valid:       true,
			Tier:        tier.TierDeveloper,
			Message:     "cached",
			ValidatedAt: time.Now().UTC(),
			Payload:     LicensePayload{LicenseID: "cov-lic-1", Tier: "developer", Customer: "cov"},
		}
		if err := cache.Set(ctx, key, want, time.Hour); err != nil {
			t.Fatalf("Set: %v", err)
		}
		got := cache.Get(ctx, key)
		if got == nil {
			t.Fatal("Get after Set = nil")
		}
		if got.Tier != tier.TierDeveloper || !got.Valid {
			t.Errorf("cached result = %+v, want developer/valid", got)
		}
		if got.Payload.LicenseID != "cov-lic-1" {
			t.Errorf("payload LicenseID = %q", got.Payload.LicenseID)
		}
	})

	t.Run("get_miss_returns_nil", func(t *testing.T) {
		if got := cache.Get(ctx, "cov-key-missing"); got != nil {
			t.Errorf("Get miss = %+v, want nil", got)
		}
	})

	t.Run("tenant_scoped_isolation", func(t *testing.T) {
		key := "cov-key-tenant"
		tenant := LicenseTenantContext{TenantID: "cov-tenant-a"}
		want := &ValidationResult{
			Valid:       true,
			Tier:        tier.TierEnterprise,
			ValidatedAt: time.Now().UTC(),
		}
		if err := cache.Set(ctx, key, want, time.Hour, tenant); err != nil {
			t.Fatalf("Set(tenant): %v", err)
		}
		if got := cache.Get(ctx, key, tenant); got == nil || got.Tier != tier.TierEnterprise {
			t.Errorf("Get(tenant) = %+v, want enterprise hit", got)
		}
		// Same key without tenant context must NOT see the tenant row
		// (RLS + the WHERE clause isolate tenants).
		if got := cache.Get(ctx, key); got != nil {
			t.Errorf("Get without tenant context saw tenant-scoped row: %+v", got)
		}
		// A different tenant must not see it either.
		other := LicenseTenantContext{TenantID: "cov-tenant-b"}
		if got := cache.Get(ctx, key, other); got != nil {
			t.Errorf("Get(other tenant) saw tenant-a row: %+v", got)
		}
		// Admin context may see cross-tenant rows.
		admin := LicenseTenantContext{TenantID: "cov-tenant-a", IsAdmin: true}
		if got := cache.Get(ctx, key, admin); got == nil {
			t.Error("Get(admin) should see the tenant row")
		}
	})

	t.Run("set_result_with_error_message", func(t *testing.T) {
		key := "cov-key-err"
		res := &ValidationResult{
			Valid:       false,
			Tier:        tier.TierCommunity,
			Error:       errDummy{msg: "bogus key"},
			ValidatedAt: time.Now().UTC(),
		}
		if err := cache.Set(ctx, key, res, time.Hour); err != nil {
			t.Fatalf("Set: %v", err)
		}
		got := cache.Get(ctx, key)
		if got == nil {
			t.Fatal("Get = nil")
		}
		if got.Error == nil || got.Error.Error() != "bogus key" {
			t.Errorf("Error = %v, want %q", got.Error, "bogus key")
		}
	})

	t.Run("invalidate_and_prune", func(t *testing.T) {
		key := "cov-key-inv"
		res := &ValidationResult{Valid: true, Tier: tier.TierDeveloper, ValidatedAt: time.Now().UTC()}
		if err := cache.Set(ctx, key, res, time.Hour); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if err := cache.Invalidate(ctx, key); err != nil {
			t.Fatalf("Invalidate: %v", err)
		}
		if got := cache.Get(ctx, key); got != nil {
			t.Errorf("Get after Invalidate = %+v, want nil", got)
		}
		// Invalidating a missing key is not an error.
		if err := cache.Invalidate(ctx, key); err != nil {
			t.Errorf("Invalidate missing = %v, want nil", err)
		}

		// Tenant-scoped invalidate.
		tkey := "cov-key-inv-tenant"
		tenant := LicenseTenantContext{TenantID: "cov-tenant-inv"}
		if err := cache.Set(ctx, tkey, res, time.Hour, tenant); err != nil {
			t.Fatalf("Set(tenant): %v", err)
		}
		if err := cache.Invalidate(ctx, tkey, tenant); err != nil {
			t.Fatalf("Invalidate(tenant): %v", err)
		}
		if got := cache.Get(ctx, tkey, tenant); got != nil {
			t.Errorf("Get after tenant Invalidate = %+v, want nil", got)
		}

		// Prune: store one already-expired entry, prune globally and
		// tenant-scoped, and make sure nothing errors either way.
		expiredRes := &ValidationResult{Valid: true, Tier: tier.TierCommunity, ValidatedAt: time.Now().UTC()}
		if err := cache.Set(ctx, "cov-key-stale", expiredRes, -time.Minute); err != nil {
			t.Fatalf("Set stale: %v", err)
		}
		pruned, err := cache.PruneExpired(ctx)
		if err != nil {
			t.Fatalf("PruneExpired: %v", err)
		}
		if pruned < 1 {
			t.Errorf("PruneExpired removed %d, want >= 1", pruned)
		}
		if got := cache.Get(ctx, "cov-key-stale"); got != nil {
			t.Errorf("Get after prune = %+v, want nil", got)
		}
		tenantPruned, err := cache.PruneExpired(ctx, LicenseTenantContext{TenantID: "cov-tenant-prune"})
		if err != nil {
			t.Fatalf("PruneExpired(tenant): %v", err)
		}
		if tenantPruned != 0 {
			t.Errorf("PruneExpired(tenant) removed %d, want 0 (no rows for that tenant)", tenantPruned)
		}
	})

	_ = stamp
}

type errDummy struct{ msg string }

func (e errDummy) Error() string { return e.msg }

// TestManagerWithPostgresCache_CacheHit verifies that a Manager wired to the
// PostgreSQL cache returns the cached result without re-validating.
func TestManagerWithPostgresCache_CacheHit(t *testing.T) {
	pgStore, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	cache, err := NewPostgresLicenseCache(pgStore)
	if err != nil {
		t.Fatalf("NewPostgresLicenseCache: %v", err)
	}
	defer cache.Close()

	mgr, err := NewWithPostgres(cache)
	if err != nil {
		t.Fatalf("NewWithPostgres: %v", err)
	}
	if !mgr.UsesPostgres() {
		t.Fatal("manager should report PostgreSQL caching active")
	}

	ctx := context.Background()
	key := "cov-manager-key"

	// Prime the cache with a result the raw key could never produce.
	cached := &ValidationResult{
		Valid:       true,
		Tier:        tier.TierEnterprise,
		Message:     "from cache",
		ValidatedAt: time.Now().UTC(),
	}
	if err := cache.Set(ctx, key, cached, time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got := mgr.Validate(key)
	if got.Tier != tier.TierEnterprise || got.Message != "from cache" {
		t.Errorf("Validate cache hit = %+v, want cached enterprise result", got)
	}

	// A key not in the cache is validated (invalid) and then stored.
	res := mgr.Validate("cov-definitely-bogus-key")
	if res.Valid {
		t.Error("bogus key must not validate")
	}
	stored := cache.Get(ctx, "cov-definitely-bogus-key")
	if stored == nil {
		t.Fatal("Validate should store the result in the PostgreSQL cache")
	}
	if stored.Valid {
		t.Error("stored result should be invalid")
	}
}
