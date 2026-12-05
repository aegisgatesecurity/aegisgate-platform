// SPDX-License-Identifier: Apache-2.0
// Local testcontainer helper for the pkg/ioc coverage tests.
//
// pkg/testdb cannot be imported from these tests (it imports pkg/ioc, and an
// internal test file importing its own package's dependant is an import
// cycle), so this mirrors the pkg/testdb SetupTestDB pattern directly:
// an ISOLATED ephemeral PostgreSQL testcontainer per test, migrated via
// the same NewPostgresStore path.

package ioc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// covStartTestDBRaw provisions an ISOLATED ephemeral PostgreSQL
// testcontainer WITHOUT connecting to it, returning the container's base
// URL (postgres://user:pass@host:port/, no database segment). Use when a
// test only needs a real database endpoint (e.g. production-mode TLS
// enforcement, where a migrated sslmode=disable connection is not
// allowed). The caller must register the returned cleanup function
// (typically via t.Cleanup).
func covStartTestDBRaw(t *testing.T) (baseURL string, cleanup func()) {
	t.Helper()
	ctx := context.Background()

	container, err := postgres.Run(ctx,
		"postgres:16-alpine",
		postgres.WithDatabase("aegisgate_test"),
		postgres.WithUsername("aegisgate"),
		// #nosec G101 -- test-only password for an ephemeral container.
		postgres.WithPassword("aegisgate_test_password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(30*time.Second)),
	)
	if err != nil {
		t.Skipf("covtestdb: could not start postgres container (Docker not available?): %v", err)
		return "", func() {}
	}

	host, err := container.Host(ctx)
	if err != nil {
		t.Fatalf("covtestdb: could not get container host: %v", err)
	}
	port, err := container.MappedPort(ctx, "5432")
	if err != nil {
		t.Fatalf("covtestdb: could not get container port: %v", err)
	}
	baseURL = fmt.Sprintf("postgres://aegisgate:aegisgate_test_password@%s:%s/", host, port.Port())

	cleanup = func() {
		if err := container.Terminate(ctx); err != nil {
			t.Logf("warning: failed to terminate postgres container: %v", err)
		}
	}
	return baseURL, cleanup
}

// covStartTestDB provisions an ISOLATED ephemeral PostgreSQL testcontainer,
// runs migrations, and returns the migrated store plus the container's
// base URL (postgres://user:pass@host:port/, no database segment) so tests
// can address auxiliary databases. The caller must register the returned
// cleanup function (typically via t.Cleanup).
func covStartTestDB(t *testing.T) (store *PostgresStore, baseURL string, cleanup func()) {
	t.Helper()
	ctx := context.Background()

	var rawCleanup func()
	baseURL, rawCleanup = covStartTestDBRaw(t)
	cleanup = rawCleanup
	if baseURL == "" {
		return nil, baseURL, cleanup
	}

	cfg := DefaultDatabaseConfig()
	cfg.URL = baseURL + "aegisgate_test?sslmode=disable"
	cfg.MaxConns = 5
	cfg.MinConns = 2

	store, err := NewPostgresStore(ctx, cfg)
	if err != nil {
		t.Fatalf("covtestdb: could not connect to postgres: %v", err)
	}

	cleanup = func() {
		if err := store.Close(); err != nil {
			t.Logf("warning: failed to close postgres connection: %v", err)
		}
		rawCleanup()
	}
	return store, baseURL, cleanup
}
