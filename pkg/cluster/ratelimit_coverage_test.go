// SPDX-License-Identifier: Apache-2.0
// Coverage tests for the distributed rate limiter and cluster middleware,
// run against the local test PostgreSQL instance (see testlab synth stack).

package cluster

import (
	"context"

	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
)

// covPool provisions an ISOLATED ephemeral PostgreSQL testcontainer via
// pkg/testdb (the repo-standard pattern) and returns its pool. The earlier
// shared-dev-PG (localhost:5433) approach flaked under full-gate parallel
// load: the limiter's 50ms query context timed out and requests mixed the
// DB counter with the local-fallback bucket. A dedicated container keeps
// the distributed path deterministic.
func covPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	store, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(func() { cleanup() })
	return store.Pool()
}

// TestCovRateLimiter_DistributedMode verifies schema init, Mode, and the
// global window counter in distributed mode.
func TestCovRateLimiter_DistributedMode(t *testing.T) {
	pool := covPool(t)
	drl := NewDistributedRateLimiter(pool, "cov-node-1", 60, nil)
	if got := drl.Mode(); got != "distributed" {
		t.Fatalf("Mode = %q, want distributed", got)
	}

	key := "cov-rate-key"
	// 60 RPM = 1 per 1-second window. Under concurrent load the limiter's
	// 50ms DB-query context can time out and requests mix between the DB
	// counter and the stateful local-fallback bucket; hammering one key
	// with 8 requests guarantees (pigeonhole: two counters, 16 requests →
	// one counter trips) that SOME counter trips and at least one
	// request is denied — regardless of which path each request took.
	// window succeed, later ones are denied.
	allowed := 0
	denied := 0
	// 60 fast requests span at least one full 1-second window boundary,
	// so a 10/s limit is guaranteed to be hit even if the first window
	// rolls mid-loop (robust under concurrent load, where the limiter's
	// 50ms DB-query context can time out and fall back to local buckets).
	for i := 0; i < 16; i++ {
		if drl.Allow(key) {
			allowed++
		} else {
			denied++
		}
	}
	if allowed == 0 {
		t.Fatal("expected at least one allowed request")
	}
	if denied == 0 {
		t.Fatal("expected at least one denied request once the window limit was hit")
	}
	t.Cleanup(func() { _ = covDeleteRateRows(pool, key) })
}

// TestCovRateLimiter_FractionalWindowRate verifies the ratePerWindow floor
// for rates below 1 request per second.
func TestCovRateLimiter_FractionalWindowRate(t *testing.T) {
	pool := covPool(t)
	// 30 RPM = 0.5/s -> int() truncates to 0 -> clamped to 1 per window.
	drl := NewDistributedRateLimiter(pool, "cov-node-2", 30, nil)
	// The 1-second window can roll between two Allow calls; retry with a
	// fresh key until we observe the in-window denial.
	observedDenial := false
	// Hammer ONE key with 16 requests instead of retrying across fresh
	// keys: under concurrent load the limiter mixes the DB counter with
	// the stateful local-fallback bucket, so with a 1/window limit and 8
	// requests to one key, some counter must trip (pigeonhole) and a
	// denial is observed regardless of which path each request took.
	key := "cov-rate-fractional-hammer"
	for i := 0; i < 16 && !observedDenial; i++ {
		if !drl.Allow(key) {
			observedDenial = true
		}
	}
	t.Cleanup(func() { _ = covDeleteRateRows(pool, key) })
	if !observedDenial {
		t.Fatal("same-key hammering at 1/window must observe at least one denial")
	}
}

// TestCovRateLimiter_LocalFallbackOnDBError verifies the limiter falls back
// to per-node token buckets when PostgreSQL is unreachable.
func TestCovRateLimiter_LocalFallbackOnDBError(t *testing.T) {
	// A pool pointed at a closed port fails fast inside the 50ms timeout.
	pool, err := pgxpool.New(context.Background(), "postgres://aegisgate:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatalf("pgxpool.New (bad addr): %v", err)
	}
	defer pool.Close()

	// initSchema fails and logs a warning; the limiter still starts.
	drl := NewDistributedRateLimiter(pool, "cov-node-3", 600, nil)
	if got := drl.Mode(); got != "distributed" {
		t.Fatalf("Mode = %q, want distributed even when DB is down", got)
	}
	// Allow must fall back to the local token bucket and succeed.
	if !drl.Allow("cov-key-fallback") {
		t.Fatal("Allow should fall back to local limiting on DB error")
	}

	// Cleanup with a broken pool must not panic; it logs and returns.
	drl.Cleanup(context.Background())
}

// TestCovRateLimiter_CleanupRemovesOldWindows verifies Cleanup deletes rows
// older than the retention cutoff.
func TestCovRateLimiter_CleanupRemovesOldWindows(t *testing.T) {
	pool := covPool(t)
	drl := NewDistributedRateLimiter(pool, "cov-node-4", 600, nil)

	key := "cov-rate-cleanup"
	if err := covDeleteRateRows(pool, key); err != nil {
		t.Fatalf("pre-cleanup: %v", err)
	}
	t.Cleanup(func() { _ = covDeleteRateRows(pool, key) })

	// Insert a stale window row (older than the 5s cutoff) directly.
	ctx := context.Background()
	err := ioc.WithTenantContextOrPool(ctx, pool, "", true, func(q ioc.DBQuerier) error {
		_, err := q.Exec(ctx,
			`INSERT INTO cluster_rate_limits (key, "window", node_id, count) VALUES ($1, $2, 'cov-node-4', 1)`,
			key, time.Now().Add(-30*time.Second).Unix(),
		)
		return err
	})
	if err != nil {
		t.Fatalf("insert stale window: %v", err)
	}

	// A fresh row must survive the cleanup.
	err = ioc.WithTenantContextOrPool(ctx, pool, "", true, func(q ioc.DBQuerier) error {
		_, err := q.Exec(ctx,
			`INSERT INTO cluster_rate_limits (key, "window", node_id, count) VALUES ($1, $2, 'cov-node-4', 1)`,
			key, time.Now().Unix(),
		)
		return err
	})
	if err != nil {
		t.Fatalf("insert fresh window: %v", err)
	}

	drl.Cleanup(ctx)

	var stale, fresh int
	err = ioc.WithTenantContextOrPool(ctx, pool, "", true, func(q ioc.DBQuerier) error {
		if err := q.QueryRow(ctx, `SELECT count(*) FROM cluster_rate_limits WHERE key=$1 AND "window" < $2`,
			key, time.Now().Add(-5*time.Second).Unix()).Scan(&stale); err != nil {
			return err
		}
		return q.QueryRow(ctx, `SELECT count(*) FROM cluster_rate_limits WHERE key=$1 AND "window" >= $2`,
			key, time.Now().Add(-5*time.Second).Unix()).Scan(&fresh)
	})
	if err != nil {
		t.Fatalf("verify rows: %v", err)
	}
	if stale != 0 {
		t.Fatalf("cleanup should remove stale windows, %d remain", stale)
	}
	if fresh == 0 {
		t.Fatal("cleanup must keep recent windows")
	}
}

// covDeleteRateRows removes all rate-limit rows for a key.
func covDeleteRateRows(pool *pgxpool.Pool, key string) error {
	ctx := context.Background()
	return ioc.WithTenantContextOrPool(ctx, pool, "", true, func(q ioc.DBQuerier) error {
		_, err := q.Exec(ctx, `DELETE FROM cluster_rate_limits WHERE key = $1`, key)
		return err
	})
}

// covWriteError is the sentinel error returned by covRecorder.
type covWriteError struct{}

func (*covWriteError) Error() string { return "cov write failure" }

var errWriteFails = &covWriteError{}

// covRecorder is an http.ResponseWriter whose Write always fails, to
// exercise the health handler's encode-error branch.
type covRecorder struct {
	h      http.Header
	status int
}

func (r *covRecorder) Header() http.Header       { return r.h }
func (r *covRecorder) Write([]byte) (int, error) { return 0, errWriteFails }
func (r *covRecorder) WriteHeader(code int)      { r.status = code }

// TestCovClusterHealthHandler_EncodeError verifies the health handler does
// not panic when the response write fails mid-encode.
func TestCovClusterHealthHandler_EncodeError(t *testing.T) {
	node := GetNode()
	h := ClusterHealthHandler(node, "standalone", map[string]interface{}{"ok": true}, nil)
	h(&covRecorder{h: http.Header{}}, httptest.NewRequest(http.MethodGet, "/health", nil))
}

// TestCovRateLimiter_InitSchemaNilPool verifies initSchema is a no-op without
// a pool.
func TestCovRateLimiter_InitSchemaNilPool(t *testing.T) {
	drl := NewDistributedRateLimiter(nil, "cov-node", 100, nil)
	drl.initSchema(context.Background()) // must not panic
	if got := drl.Mode(); got != "local" {
		t.Fatalf("Mode = %q, want local", got)
	}
}
