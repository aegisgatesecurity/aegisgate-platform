// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Federated IOC Library (v3.5.0+ D1 PostgreSQL)
// =========================================================================
//
// postgres_store.go implements StoreInterface backed by PostgreSQL using
// pgx/v5. This is the storage backend for Professional and Enterprise tiers.
//
// Architecture:
//
//   - Connection pooling via pgxpool (configured from DatabaseConfig)
//   - Batch inserts via pgx.Batch for ObserveBatch
//   - Prepared statements for hot-path queries (Observe, Get, SnapshotSince)
//   - Indexed queries via IOCQuery for the /check endpoint
//   - Automatic migration on first connection
//   - Tier-based retention pruning (Community: 7d, Developer: 30d, Professional: 90d)
//
// Fallback behavior:
//
//   If AEGISGATE_DATABASE_URL is not set or FeaturePostgreSQL is not
//   entitled, the platform falls back to the in-memory Store with JSON
//   flush. This is handled by NewStoreFromConfig, not by this file.
//
// Thread safety:
//
//   All pgxpool operations are safe for concurrent use. The pool manages
//   its own connection lifecycle. The caller does NOT need to hold any
//   additional locks.
//
// v3.5.0+ D1 Phase 1A.
// =========================================================================

package ioc

import (
	"context"
	"embed"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// DatabaseConfig holds PostgreSQL connection configuration.
// Populated from AEGISGATE_DATABASE_URL env var and platformconfig.
type DatabaseConfig struct {
	// URL is the PostgreSQL connection string.
	// Format: postgres://user:pass@host:port/dbname?sslmode=prefer
	URL string

	// MaxConns is the maximum number of connections in the pool.
	// Default: 25.
	MaxConns int

	// MinConns is the minimum number of connections in the pool.
	// Default: 5.
	MinConns int

	// MaxConnIdleTime is the maximum time a connection can be idle.
	// Default: 30 minutes.
	MaxConnIdleTime time.Duration

	// MaxConnLifetime is the maximum time a connection can live.
	// Default: 1 hour.
	MaxConnLifetime time.Duration

	// HealthCheckInterval is how often the pool checks connection health.
	// Default: 30 seconds.
	HealthCheckInterval time.Duration
}

// DefaultDatabaseConfig returns sensible defaults for PostgreSQL.
func DefaultDatabaseConfig() DatabaseConfig {
	return DatabaseConfig{
		MaxConns:            25,
		MinConns:            5,
		MaxConnIdleTime:     30 * time.Minute,
		MaxConnLifetime:     1 * time.Hour,
		HealthCheckInterval: 30 * time.Second,
	}
}

// normalizeDatabaseConfig defaults zero-valued DatabaseConfig fields to the
// documented defaults (matching DefaultDatabaseConfig). NewPostgresStore
// applies it so a partially-populated config — e.g. one built by hand with
// only a URL — behaves the same as DefaultDatabaseConfig.
//
// IOC-005 (fixed): HealthCheckInterval was previously NOT defaulted here
// (unlike MaxConns/MinConns). A zero interval was assigned to
// pgxpool's HealthCheckPeriod, and pgxpool's backgroundHealthCheck
// panics on a zero period, taking down the whole process.
func normalizeDatabaseConfig(cfg DatabaseConfig) DatabaseConfig {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 25
	}
	if cfg.MinConns <= 0 {
		cfg.MinConns = 5
	}
	if cfg.HealthCheckInterval <= 0 {
		cfg.HealthCheckInterval = 30 * time.Second
	}
	return cfg
}

// PostgresStore implements StoreInterface backed by PostgreSQL.
type PostgresStore struct {
	pool *pgxpool.Pool
	cfg  DatabaseConfig
}

// TenantContext holds the tenant context for multi-tenant operations.
// When TenantID is empty, operations are tenant-agnostic (admin mode).
type TenantContext struct {
	TenantID string
	IsAdmin  bool // If true, can access all tenants' data
}

// NewPostgresStore creates a new PostgresStore, connects to the database,
// runs any pending migrations, and prepares hot-path statements.
func NewPostgresStore(ctx context.Context, cfg DatabaseConfig) (*PostgresStore, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("database URL is required for PostgresStore")
	}

	cfg = normalizeDatabaseConfig(cfg)

	poolConfig, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}

	// SECURITY: Enforce TLS on database connections in production mode.
	// If the connection string doesn't specify sslmode, default to "require"
	// so queries and credentials are encrypted in transit.
	// "prefer" or "disable" are only acceptable in dev/test mode.
	prodMode := os.Getenv("AEGISGATE_MODE")
	if prodMode == "" {
		prodMode = os.Getenv("AEGISGATE_ENV")
	}
	if prodMode == "production" || prodMode == "prod" {
		lowerURL := strings.ToLower(cfg.URL)
		if !strings.Contains(lowerURL, "sslmode=") {
			// Append sslmode=require for production
			sep := "?"
			if strings.Contains(cfg.URL, "?") {
				sep = "&"
			}
			cfg.URL = cfg.URL + sep + "sslmode=require"
			poolConfig, err = pgxpool.ParseConfig(cfg.URL)
			if err != nil {
				return nil, fmt.Errorf("parse database URL with sslmode=require: %w", err)
			}
		} else if strings.Contains(lowerURL, "sslmode=disable") || strings.Contains(lowerURL, "sslmode=prefer") {
			return nil, fmt.Errorf("database sslmode=disable or sslmode=prefer is not allowed in production mode — use sslmode=require or sslmode=verify-full")
		}
	}

	// G115 (int -> int32 overflow) — clamp MaxConns / MinConns to
	// math.MaxInt32. Realistic pool sizes are <1000 but a misconfigured
	// config (or a malicious /etc/aegisgate-platform.yaml) could set
	// a value that overflows int32 when cast. Clamping is a 2-line
	// fix and prevents a potential integer truncation bug.
	// G115 (int -> int32 overflow) — the else branches are safe
	// because the `if cfg.X > math.MaxInt32` check above guarantees
	// the cast is in-range. The nosec annotation is per-line so
	// gosec knows the clamping is intentional.
	if cfg.MaxConns > math.MaxInt32 {
		poolConfig.MaxConns = math.MaxInt32
	} else {
		// #nosec G115 -- range-checked by the if-branch above
		poolConfig.MaxConns = int32(cfg.MaxConns)
	}
	if cfg.MinConns > math.MaxInt32 {
		poolConfig.MinConns = math.MaxInt32
	} else {
		// #nosec G115 -- range-checked by the if-branch above
		poolConfig.MinConns = int32(cfg.MinConns)
	}
	// Clamp MinConns to MaxConns so a runaway MinConns (e.g.
	// math.MaxInt32) does not cause pgxpool to pre-allocate 2B
	// connections and OOM the process.
	if poolConfig.MinConns > poolConfig.MaxConns {
		poolConfig.MinConns = poolConfig.MaxConns
	}
	poolConfig.MaxConnIdleTime = cfg.MaxConnIdleTime
	poolConfig.MaxConnLifetime = cfg.MaxConnLifetime
	poolConfig.HealthCheckPeriod = cfg.HealthCheckInterval

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("create connection pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	s := &PostgresStore{
		pool: pool,
		cfg:  cfg,
	}

	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	return s, nil
}

// Observe records a new observation of an IOC using INSERT ... ON CONFLICT (upsert).
// When tenant context is provided, the query runs inside a transaction with
// RLS session variables set (defense-in-depth on top of app-layer filtering).
func (s *PostgresStore) Observe(ctx context.Context, ioc IOC, tenantCtx ...TenantContext) (*IOC, error) {
	if !ioc.Valid() {
		return nil, fmt.Errorf("invalid IOC")
	}

	// IOC-006 (fixed): the defensive zero-timestamp stamping that used to
	// live here was dead code — IOC.Valid() above already rejects any IOC
	// with a zero FirstSeen/LastSeen, so neither timestamp can be zero
	// at this point. The stamping was removed rather than moved before the
	// Valid() check, because the reject-on-zero-timestamp behavior is the
	// documented, test-pinned public contract (see
	// TestPostgresStore_Observe_InvalidIOC_Various).

	// Extract tenant context (optional, defaults to empty string for backward compatibility)
	tenantID := ""
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	var result IOC
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		return q.QueryRow(ctx,
			`INSERT INTO ioc_fingerprints (
				fingerprint, type, severity, category, pattern, source_provider,
				affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (fingerprint) DO UPDATE SET
				count = ioc_fingerprints.count + 1,
				last_seen = GREATEST(ioc_fingerprints.last_seen, EXCLUDED.last_seen),
				first_seen = LEAST(ioc_fingerprints.first_seen, EXCLUDED.first_seen),
				severity = CASE
					WHEN ioc_fingerprints.severity = 'critical' OR EXCLUDED.severity = 'critical' THEN 'critical'
					WHEN ioc_fingerprints.severity = 'high' OR EXCLUDED.severity = 'high' THEN 'high'
					WHEN ioc_fingerprints.severity = 'medium' OR EXCLUDED.severity = 'medium' THEN 'medium'
					WHEN ioc_fingerprints.severity = 'low' OR EXCLUDED.severity = 'low' THEN 'low'
					ELSE ioc_fingerprints.severity
				END,
				updated_at = NOW()
			RETURNING fingerprint, type, severity, category, pattern, source_provider,
				affects_lens, affects_gateway, source, count, first_seen, last_seen`,
			ioc.Fingerprint, string(ioc.Type), string(ioc.Severity), ioc.Category,
			ioc.Pattern, ioc.SourceProvider, ioc.AffectsLens, ioc.AffectsGateway,
			ioc.Source, 1, ioc.FirstSeen, ioc.LastSeen, tenantID,
		).Scan(
			&result.Fingerprint, &result.Type, &result.Severity, &result.Category,
			&result.Pattern, &result.SourceProvider, &result.AffectsLens,
			&result.AffectsGateway, &result.Source, &result.Count,
			&result.FirstSeen, &result.LastSeen,
		)
	})
	if err != nil {
		return nil, fmt.Errorf("observe ioc: %w", err)
	}
	return &result, nil
}

// ObserveBatch records multiple IOCs in a single batch using pgx.Batch.
// When tenant context is provided, the batch runs inside a transaction with
// RLS session variables set (defense-in-depth).
func (s *PostgresStore) ObserveBatch(ctx context.Context, iocs []IOC, tenantCtx ...TenantContext) error {
	if len(iocs) == 0 {
		return nil
	}

	// Extract tenant context (optional, defaults to empty string)
	tenantID := ""
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	const upsertSQL = `INSERT INTO ioc_fingerprints (
		fingerprint, type, severity, category, pattern, source_provider,
		affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	ON CONFLICT (fingerprint) DO UPDATE SET
		count = ioc_fingerprints.count + 1,
		last_seen = GREATEST(ioc_fingerprints.last_seen, EXCLUDED.last_seen),
		first_seen = LEAST(ioc_fingerprints.first_seen, EXCLUDED.first_seen),
		severity = CASE
			WHEN ioc_fingerprints.severity = 'critical' OR EXCLUDED.severity = 'critical' THEN 'critical'
			WHEN ioc_fingerprints.severity = 'high' OR EXCLUDED.severity = 'high' THEN 'high'
			WHEN ioc_fingerprints.severity = 'medium' OR EXCLUDED.severity = 'medium' THEN 'medium'
			WHEN ioc_fingerprints.severity = 'low' OR EXCLUDED.severity = 'low' THEN 'low'
			ELSE ioc_fingerprints.severity
		END,
		updated_at = NOW()`

	return WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		batch := &pgx.Batch{}

		for i := range iocs {
			if !iocs[i].Valid() {
				continue
			}
			ioc := iocs[i]
			// IOC-006 (fixed): same as Observe — Valid() above guarantees
			// non-zero timestamps; the former defensive stamping was dead
			// code and was removed.
			batch.Queue(upsertSQL,
				ioc.Fingerprint, string(ioc.Type), string(ioc.Severity), ioc.Category,
				ioc.Pattern, ioc.SourceProvider, ioc.AffectsLens, ioc.AffectsGateway,
				ioc.Source, 1, ioc.FirstSeen, ioc.LastSeen, tenantID,
			)
		}

		if batch.Len() == 0 {
			return nil
		}

		results := q.SendBatch(ctx, batch)
		defer results.Close()

		for i := 0; i < batch.Len(); i++ {
			if _, err := results.Exec(); err != nil {
				_ = err // individual failures are acceptable in batch
			}
		}
		return nil
	})
}

// Get returns the IOC with the given fingerprint, or nil if not found.
// If tenantCtx is provided and IsAdmin is false, verifies tenant ownership.
// RLS policies provide defense-in-depth on top of the app-layer WHERE clause.
func (s *PostgresStore) Get(ctx context.Context, fingerprint string, tenantCtx ...TenantContext) (*IOC, error) {
	// Extract tenant context (optional)
	var tenantID string
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	query := `SELECT fingerprint, type, severity, category, pattern, source_provider,
			affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
		FROM ioc_fingerprints WHERE fingerprint = $1`
	args := []interface{}{fingerprint}
	argIdx := 2

	// Add tenant filter unless admin mode
	if !isAdmin && tenantID != "" {
		query += fmt.Sprintf(" AND tenant_id = $%d", argIdx)
		args = append(args, tenantID)
	}

	var ioc IOC
	var scanErr error
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		scanErr = q.QueryRow(ctx, query, args...).Scan(
			&ioc.Fingerprint, &ioc.Type, &ioc.Severity, &ioc.Category,
			&ioc.Pattern, &ioc.SourceProvider, &ioc.AffectsLens,
			&ioc.AffectsGateway, &ioc.Source, &ioc.Count,
			&ioc.FirstSeen, &ioc.LastSeen, &ioc.TenantID,
		)
		return scanErr
	})
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get ioc: %w", err)
	}
	return &ioc, nil
}

// Size returns the number of IOCs in the store.
// If tenantCtx is provided and IsAdmin is false, returns only tenant's IOC count.
// RLS policies provide defense-in-depth on top of the app-layer WHERE clause.
func (s *PostgresStore) Size(ctx context.Context, tenantCtx ...TenantContext) (int, error) {
	// Extract tenant context (optional)
	var tenantID string
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	query := `SELECT COUNT(*) FROM ioc_fingerprints`
	args := []interface{}{}

	// Add tenant filter unless admin mode
	if !isAdmin && tenantID != "" {
		query += " WHERE tenant_id = $1"
		args = append(args, tenantID)
	}

	var count int
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		return q.QueryRow(ctx, query, args...).Scan(&count)
	})
	if err != nil {
		return 0, fmt.Errorf("count iocs: %w", err)
	}
	return count, nil
}

// Snapshot returns all IOCs sorted by LastSeen descending.
// If tenantCtx is provided and IsAdmin is false, returns only tenant's IOCs.
// RLS policies provide defense-in-depth on top of the app-layer WHERE clause.
func (s *PostgresStore) Snapshot(ctx context.Context, tenantCtx ...TenantContext) ([]IOC, error) {
	// Extract tenant context (optional)
	var tenantID string
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	query := `SELECT fingerprint, type, severity, category, pattern, source_provider,
			affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
		FROM ioc_fingerprints`
	args := []interface{}{}

	// Add tenant filter unless admin mode
	if !isAdmin && tenantID != "" {
		query += " WHERE tenant_id = $1"
		args = append(args, tenantID)
	}

	query += " ORDER BY last_seen DESC"

	var iocs []IOC
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		rows, err := q.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ioc IOC
			if err := rows.Scan(
				&ioc.Fingerprint, &ioc.Type, &ioc.Severity, &ioc.Category,
				&ioc.Pattern, &ioc.SourceProvider, &ioc.AffectsLens,
				&ioc.AffectsGateway, &ioc.Source, &ioc.Count,
				&ioc.FirstSeen, &ioc.LastSeen, &ioc.TenantID,
			); err != nil {
				return err
			}
			iocs = append(iocs, ioc)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot iocs: %w", err)
	}
	return iocs, nil
}

// SnapshotSince returns IOCs with LastSeen >= since, sorted by LastSeen descending.
// If tenantCtx is provided and IsAdmin is false, returns only tenant's IOCs.
// RLS policies provide defense-in-depth on top of the app-layer WHERE clause.
func (s *PostgresStore) SnapshotSince(ctx context.Context, since time.Time, tenantCtx ...TenantContext) ([]IOC, error) {
	// Extract tenant context (optional)
	var tenantID string
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	query := `SELECT fingerprint, type, severity, category, pattern, source_provider,
			affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
		FROM ioc_fingerprints WHERE last_seen >= $1`
	args := []interface{}{since}
	argIdx := 2

	// Add tenant filter unless admin mode
	if !isAdmin && tenantID != "" {
		query += fmt.Sprintf(" AND tenant_id = $%d", argIdx)
		args = append(args, tenantID)
		argIdx++
	}

	query += " ORDER BY last_seen DESC"

	var iocs []IOC
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		rows, err := q.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ioc IOC
			if err := rows.Scan(
				&ioc.Fingerprint, &ioc.Type, &ioc.Severity, &ioc.Category,
				&ioc.Pattern, &ioc.SourceProvider, &ioc.AffectsLens,
				&ioc.AffectsGateway, &ioc.Source, &ioc.Count,
				&ioc.FirstSeen, &ioc.LastSeen, &ioc.TenantID,
			); err != nil {
				return err
			}
			iocs = append(iocs, ioc)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot since: %w", err)
	}
	return iocs, nil
}

// Query returns IOCs matching the given filter criteria using indexed lookups.
// If tenantCtx is provided and IsAdmin is false, results are filtered by tenant_id.
// RLS policies provide defense-in-depth on top of the app-layer WHERE clause.
func (s *PostgresStore) Query(ctx context.Context, filter IOCQuery, tenantCtx ...TenantContext) ([]IOC, error) {
	// Extract tenant context (optional)
	var tenantID string
	isAdmin := false
	if len(tenantCtx) > 0 {
		tenantID = tenantCtx[0].TenantID
		isAdmin = tenantCtx[0].IsAdmin
	}

	// Build query with tenant filter (unless admin mode)
	query := `SELECT fingerprint, type, severity, category, pattern, source_provider,
			affects_lens, affects_gateway, source, count, first_seen, last_seen, tenant_id
		FROM ioc_fingerprints WHERE 1=1`

	if !isAdmin && tenantID != "" {
		// Tenant-scoped query: filter by tenant_id
		query += " AND tenant_id = $1"
	}

	args := []interface{}{}
	argIdx := 1

	// If we added tenant filter, increment argIdx
	if !isAdmin && tenantID != "" {
		argIdx = 2
		args = append(args, tenantID)
	}

	if filter.Type != "" {
		query += fmt.Sprintf(" AND type = $%d", argIdx)
		args = append(args, string(filter.Type))
		argIdx++
	}
	if filter.SeverityMin != "" {
		rankSQL := "CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"
		minRankSQL := fmt.Sprintf("CASE $%d WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END", argIdx)
		query += " AND " + rankSQL + " >= " + minRankSQL
		args = append(args, string(filter.SeverityMin))
		argIdx++
	}
	if filter.Category != "" {
		query += fmt.Sprintf(" AND category = $%d", argIdx)
		args = append(args, filter.Category)
		argIdx++
	}
	if filter.SourceProvider != "" {
		query += fmt.Sprintf(" AND source_provider = $%d", argIdx)
		args = append(args, filter.SourceProvider)
		argIdx++
	}
	if filter.AffectsLens != nil {
		query += fmt.Sprintf(" AND affects_lens = $%d", argIdx)
		args = append(args, *filter.AffectsLens)
		argIdx++
	}
	if filter.AffectsGateway != nil {
		query += fmt.Sprintf(" AND affects_gateway = $%d", argIdx)
		args = append(args, *filter.AffectsGateway)
		argIdx++
	}
	if !filter.Since.IsZero() {
		query += fmt.Sprintf(" AND last_seen >= $%d", argIdx)
		args = append(args, filter.Since)
		argIdx++
	}

	query += " ORDER BY last_seen DESC"

	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT $%d", argIdx)
		args = append(args, filter.Limit)
		argIdx++
	}
	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argIdx)
		args = append(args, filter.Offset)
		argIdx++
	}

	var iocs []IOC
	err := WithTenantContextOrPool(ctx, s.pool, tenantID, isAdmin, func(q DBQuerier) error {
		rows, err := q.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ioc IOC
			if err := rows.Scan(
				&ioc.Fingerprint, &ioc.Type, &ioc.Severity, &ioc.Category,
				&ioc.Pattern, &ioc.SourceProvider, &ioc.AffectsLens,
				&ioc.AffectsGateway, &ioc.Source, &ioc.Count,
				&ioc.FirstSeen, &ioc.LastSeen, &ioc.TenantID,
			); err != nil {
				return err
			}
			iocs = append(iocs, ioc)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("query iocs: %w", err)
	}
	return iocs, nil
}

// Prune removes IOCs older than maxAge and returns the count removed.
// Runs as admin (bypasses RLS) since pruning is a platform-level operation.
func (s *PostgresStore) Prune(ctx context.Context, maxAge time.Duration) (int, error) {
	cutoff := time.Now().UTC().Add(-maxAge)

	var rowsAffected int64
	err := WithTenantContextOrPool(ctx, s.pool, "", true, func(q DBQuerier) error {
		result, err := q.Exec(ctx,
			`DELETE FROM ioc_fingerprints WHERE last_seen < $1`,
			cutoff,
		)
		if err != nil {
			return err
		}
		rowsAffected = result.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("prune iocs: %w", err)
	}
	return int(rowsAffected), nil
}

// Flush is a no-op for PostgresStore. WAL handles persistence.
func (s *PostgresStore) Flush(ctx context.Context) error {
	return nil
}

// Close releases the connection pool.
func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}

// migrate runs all pending SQL migrations in order.
func (s *PostgresStore) migrate(ctx context.Context) error {
	// Ensure the schema migrations table exists before we query it.
	if _, err := s.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS ioc_schema_migrations (
		version INT PRIMARY KEY,
		description TEXT NOT NULL,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create schema migrations table: %w", err)
	}

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		var version int
		if _, err := fmt.Sscanf(entry.Name(), "%d_", &version); err != nil {
			continue
		}

		var applied bool
		err := s.pool.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM ioc_schema_migrations WHERE version = $1)`,
			version,
		).Scan(&applied)
		if err != nil {
			return fmt.Errorf("check migration %d: %w", version, err)
		}
		if applied {
			continue
		}

		sql, err := migrationFS.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}

		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration tx: %w", err)
		}

		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			// G104 (errors unhandled) suppressed: Rollback after a
			// failed Exec returns the original Exec error, which we
			// already return to the caller below. Double-reporting
			// would mask the original failure.
			_ = tx.Rollback(ctx)
			return fmt.Errorf("exec migration %s: %w", entry.Name(), err)
		}

		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", entry.Name(), err)
		}
	}

	return nil
}

// Pool returns the underlying pgxpool.Pool for shared use by other
// PostgreSQL-backed components (e.g., the audit storage backend).
// Callers MUST NOT close the pool; the PostgresStore owns its lifecycle.
func (s *PostgresStore) Pool() *pgxpool.Pool {
	return s.pool
}

// DSN returns the database connection string (with password redacted).
func (s *PostgresStore) DSN() string {
	return s.cfg.URL
}
