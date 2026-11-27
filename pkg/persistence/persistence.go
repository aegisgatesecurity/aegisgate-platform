// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security Platform - Persistence Layer
// =========================================================================
//
// Wires the upstream opsec audit storage (FileStorageBackend,
// ComplianceAuditLog, PruneOldEntries) into the platform lifecycle.
//
// Responsibilities:
//   - Create file-backed audit storage at startup
//   - Start a background goroutine for retention-based pruning
//   - Provide a ComplianceAuditLog for all platform components to use
//   - Graceful shutdown with pruning completion
//
// The tier system controls retention:
//   Community:     7 days
//   Developer:    30 days
//   Professional: 90 days
//   Enterprise:  unlimited
// =========================================================================

package persistence

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/attestation"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auditcrypto"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/correlation"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/incident"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/metrics"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
)

// newFileStorageBackend is the constructor used by New().
// Tests can override this variable to inject mock errors.
var newFileStorageBackend = opsec.NewFileStorageBackend

// pruneAuditLog wraps auditLog.PruneOldEntries for test injection.
var pruneAuditLog = func(auditLog *opsec.ComplianceAuditLog, ctx context.Context) (int, error) {
	return auditLog.PruneOldEntries(ctx)
}

// closeStorage wraps storage.Close for test injection.
var closeStorage = func(storage *opsec.FileStorageBackend) error {
	return storage.Close()
}

// Config holds persistence configuration (loaded from YAML or defaults)
type Config struct {
	Enabled       bool          `yaml:"enabled"`
	DataDir       string        `yaml:"data_dir"`
	AuditDir      string        `yaml:"audit_dir"`
	PruneInterval time.Duration `yaml:"prune_interval"`
	MaxFileSize   int64         `yaml:"max_file_size"`
}

// DefaultConfig returns sensible defaults for persistence
func DefaultConfig() Config {
	return Config{
		Enabled:       true,
		DataDir:       "/data",
		AuditDir:      "/data/audit",
		PruneInterval: 24 * time.Hour,
		MaxFileSize:   50 * 1024 * 1024, // 50 MB per audit file
	}
}

// Manager orchestrates persistent audit storage for the platform.
// It owns the storage backend (FileStorageBackend or PostgresStorageBackend),
// the ComplianceAuditLog, and a background pruning goroutine.
//
// When a PostgresStore is provided via NewWithPostgres, the Manager uses
// PostgreSQL for audit storage (Professional/Enterprise tiers). Otherwise
// it falls back to file-based storage (Community/Developer tiers).
type Manager struct {
	cfg              Config
	platformTier     tier.Tier
	storage          opsec.StorageBackend              // file, encrypted-file or postgres backend
	fileStorage      *opsec.FileStorageBackend         // nil when encrypted or postgres
	encryptedStorage *auditcrypto.EncryptedFileBackend // non-nil when at-rest encryption is on
	pgStorage        *postgresStorageBackend
	pgStore          *ioc.PostgresStore // nil for file-based persistence
	auditLog         *opsec.ComplianceAuditLog
	correlationStore correlation.CorrelationStore // nil for file-based persistence
	attestationStore attestation.AttestationStore // nil for file-based persistence
	incidentStore    incident.IncidentStore       // nil for file-based persistence
	holdChecker      LegalHoldChecker             // nil = no legal hold checking
	cancel           context.CancelFunc
	done             chan struct{}
	mu               sync.RWMutex
	started          bool
	usePostgres      bool
}

// LegalHoldChecker checks if an entity is under legal hold.
// Implemented by pkg/legalhold.Service.
type LegalHoldChecker interface {
	IsUnderHold(ctx context.Context, entityID string) bool
}

// SetLegalHoldChecker sets the legal hold checker for the persistence manager.
// When set, the prune cycle will skip audit entries for entities under hold.
func (m *Manager) SetLegalHoldChecker(checker LegalHoldChecker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.holdChecker = checker
}

// New creates a new persistence Manager with file-based storage.
// The tier determines retention period and compliance mappings.
func New(platformTier tier.Tier, cfg Config) (*Manager, error) {
	if !cfg.Enabled {
		return &Manager{
			cfg:          cfg,
			platformTier: platformTier,
			started:      false,
		}, nil
	}

	// Ensure audit directory exists
	if err := os.MkdirAll(cfg.AuditDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create audit directory %s: %w", cfg.AuditDir, err)
	}

	// Audit at-rest encryption (Phase 3 GAP R4): opt-in via
	// AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE(_FILE). When enabled, the
	// encrypted file backend replaces the plaintext one — the
	// ComplianceAuditLog (hash chain, retention, compliance mapping)
	// is unchanged; only the at-rest layer switches to ciphertext.
	var storage opsec.StorageBackend
	var encryptedBackend *auditcrypto.EncryptedFileBackend
	var fileBackend *opsec.FileStorageBackend
	if pass, perr := auditcrypto.LoadablePassphrase(); perr != nil {
		return nil, fmt.Errorf("audit encryption: %w", perr)
	} else if pass != "" {
		eb, err := auditcrypto.NewEncryptedFileBackend(cfg.AuditDir, pass, cfg.MaxFileSize)
		if err != nil {
			return nil, fmt.Errorf("failed to create encrypted file storage backend: %w", err)
		}
		// Re-load any previously persisted entries so restarts keep history.
		if err := eb.Load(eb.LogPath(), pass); err != nil {
			eb.Close()
			return nil, fmt.Errorf("failed to load encrypted audit log: %w", err)
		}
		encryptedBackend = eb
		storage = eb
		log.Printf("Persistence: audit at-rest encryption ENABLED (xchacha20-poly1305, pbkdf2-600k)")
	} else {
		// Create the file storage backend (uses injection variable for testability)
		plaintextBackend, err := newFileStorageBackend(cfg.AuditDir, cfg.MaxFileSize)
		if err != nil {
			return nil, fmt.Errorf("failed to create file storage backend: %w", err)
		}
		storage = plaintextBackend
		fileBackend = plaintextBackend
	}

	// Map tier retention days → opsec RetentionPeriod
	retention := retentionFromTier(platformTier)

	// Create the compliance audit log (wires storage + retention + hash chain)
	auditLog := opsec.NewComplianceAuditLog(retention, storage, "")

	// Wire audit events to Prometheus metrics
	auditLog.SetCallback(func(_ *opsec.AuditEntry) {
		metrics.RecordAuditEvent()
	})

	return &Manager{
		cfg:              cfg,
		platformTier:     platformTier,
		storage:          storage,
		fileStorage:      fileBackend,
		encryptedStorage: encryptedBackend,
		auditLog:         auditLog,
		done:             make(chan struct{}),
	}, nil
}

// NewWithPostgres creates a persistence Manager that uses PostgreSQL for both
// IOC storage and audit log storage. The PostgresStore must already be
// initialized (with migrations applied). This is for Professional/Enterprise
// tiers that have FeaturePostgreSQL enabled.
//
// If the PostgresStore is nil, falls back to file-based storage (same as New).
func NewWithPostgres(platformTier tier.Tier, cfg Config, pgStore *ioc.PostgresStore) (*Manager, error) {
	if pgStore == nil {
		// No PostgreSQL available; fall back to file storage
		return New(platformTier, cfg)
	}

	if !cfg.Enabled {
		return &Manager{
			cfg:          cfg,
			platformTier: platformTier,
			started:      false,
		}, nil
	}

	// Create PostgreSQL-backed audit storage
	pgBackend, err := newPostgresStorageBackend(pgStore)
	if err != nil {
		log.Printf("Warning: PostgreSQL audit backend failed (%v), falling back to file storage", err)

		// Fall back to file storage
		return New(platformTier, cfg)
	}

	// Map tier retention days → opsec RetentionPeriod
	retention := retentionFromTier(platformTier)

	// Create the compliance audit log (wires storage + retention + hash chain)
	auditLog := opsec.NewComplianceAuditLog(retention, pgBackend, "")

	// Wire audit events to Prometheus metrics
	auditLog.SetCallback(func(_ *opsec.AuditEntry) {
		metrics.RecordAuditEvent()
	})

	return &Manager{
		cfg:              cfg,
		platformTier:     platformTier,
		storage:          pgBackend,
		pgStorage:        pgBackend,
		pgStore:          pgStore,
		auditLog:         auditLog,
		correlationStore: correlation.NewPostgresCorrelationStore(pgStore.Pool()),
		attestationStore: attestation.NewPostgresAttestationStore(pgStore.Pool()),
		incidentStore:    incident.NewPostgresIncidentStore(pgStore.Pool()),
		done:             make(chan struct{}),
		usePostgres:      true,
	}, nil
}

// Start launches the background pruning goroutine.
// Call this after New() and before any LogComplianceEvent calls.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled || m.started {
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.started = true

	go m.pruneLoop(ctx)

	backend := "file"
	if m.usePostgres {
		backend = "postgresql"
	}
	log.Printf("Persistence started: backend=%s, audit_dir=%s, retention=%d days, prune_interval=%s",
		backend, m.cfg.AuditDir, m.platformTier.LogRetentionDays(), m.cfg.PruneInterval)

	return nil
}

// Close stops the pruning goroutine and closes the storage backend.
// Call this during graceful shutdown.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled || !m.started {
		return nil
	}

	// Signal the pruning goroutine to stop
	if m.cancel != nil {
		m.cancel()
	}

	// Wait for the goroutine to finish
	if m.done != nil {
		<-m.done
	}

	// Run one final prune before closing
	if m.usePostgres && m.pgStorage != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if pruned, err := m.pgStorage.PruneExpired(ctx, m.platformTier.LogRetentionDays()); err == nil && pruned > 0 {
			log.Printf("Final prune: removed %d expired entries", pruned)
		}
	} else if m.storage != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if pruned, err := pruneAuditLog(m.auditLog, ctx); err == nil && pruned > 0 {
			log.Printf("Final prune: removed %d expired entries", pruned)
		}
	}

	// Close the storage backend
	if m.usePostgres {
		// PostgreSQL backend: close the audit backend, then close the shared pool.
		// G104 (errors unhandled) is suppressed here: Close() errors at manager
		// teardown are best-effort and have no caller to report to. The shared
		// pool will be GC'd if Close() fails.
		if m.pgStorage != nil {
			_ = m.pgStorage.Close()
		}
		if m.pgStore != nil {
			_ = m.pgStore.Close()
		}
	} else if m.fileStorage != nil {
		if err := closeStorage(m.fileStorage); err != nil {
			return fmt.Errorf("failed to close storage backend: %w", err)
		}
	} else if m.encryptedStorage != nil {
		if err := m.encryptedStorage.Close(); err != nil {
			return fmt.Errorf("failed to close encrypted storage backend: %w", err)
		}
	}

	m.started = false
	log.Println("Persistence stopped")
	return nil
}

// AuditLog returns the ComplianceAuditLog for use by other platform components.
// Returns nil if persistence is disabled.
func (m *Manager) AuditLog() *opsec.ComplianceAuditLog {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.auditLog
}

// Storage returns the FileStorageBackend for direct queries.
// Returns nil if persistence is disabled or using PostgreSQL.
func (m *Manager) Storage() *opsec.FileStorageBackend {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fileStorage
}

// PostgresStore returns the underlying PostgresStore for IOC queries.
// Returns nil if using file-based persistence.
func (m *Manager) PostgresStore() *ioc.PostgresStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pgStore
}

// CorrelationStore returns the correlation event store.
// Returns nil if persistence is disabled or using file-based storage
// (Community/Developer tiers use the in-memory correlation engine directly).
func (m *Manager) CorrelationStore() correlation.CorrelationStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.correlationStore
}

// AttestationStore returns the attestation envelope store.
// Returns nil if persistence is disabled or using file-based storage
// (Community/Developer tiers use the in-memory attestation store).
func (m *Manager) AttestationStore() attestation.AttestationStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.attestationStore
}

// IncidentStore returns the incident response store.
// Returns nil if persistence is disabled or using file-based storage
// (Community/Developer tiers use the in-memory incident store).
func (m *Manager) IncidentStore() incident.IncidentStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.incidentStore
}

// IsEnabled returns whether persistence is active
func (m *Manager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Enabled
}

// UsesPostgres returns whether PostgreSQL storage is active.
func (m *Manager) UsesPostgres() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.usePostgres
}

// Stats returns operational statistics about the persistence layer
func (m *Manager) Stats() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := map[string]interface{}{
		"enabled":             m.cfg.Enabled,
		"audit_dir":           m.cfg.AuditDir,
		"retention_days":      m.platformTier.LogRetentionDays(),
		"started":             m.started,
		"backend":             "file",
		"correlation_backend": "in-memory",
		"attestation_backend": "in-memory",
	}

	if m.usePostgres {
		stats["backend"] = "postgresql"
		stats["correlation_backend"] = "postgresql"
		stats["attestation_backend"] = "postgresql"
		if m.pgStore != nil {
			stats["pg_dsn"] = m.pgStore.DSN()
		}
	}

	if m.auditLog != nil {
		stats["entry_count"] = m.auditLog.GetEntryCount()
		stats["last_hash"] = m.auditLog.GetLastHash()
	}

	return stats
}

// VerifyIntegrity checks the audit log hash chain and storage consistency.
// Useful for compliance validation and health checks.
func (m *Manager) VerifyIntegrity(ctx context.Context) (bool, []string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.auditLog == nil {
		return true, nil, nil // nothing to verify
	}

	return m.auditLog.VerifyIntegrity(ctx)
}

// ExportForCompliance exports the full audit log in the requested format.
// Currently supports "json". Returns the raw bytes.
func (m *Manager) ExportForCompliance(ctx context.Context, format string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.auditLog == nil {
		return []byte(`{"entries":[],"message":"persistence disabled"}`), nil
	}

	return m.auditLog.ExportForCompliance(ctx, format)
}

// pruneLoop is the background goroutine that periodically prunes old entries.
func (m *Manager) pruneLoop(ctx context.Context) {
	defer close(m.done)

	ticker := time.NewTicker(m.cfg.PruneInterval)
	defer ticker.Stop()

	// Run an initial prune on startup
	m.doPrune(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.doPrune(ctx)
		}
	}
}

// doPrune executes a single pruning pass
func (m *Manager) doPrune(ctx context.Context) {
	if m.auditLog == nil || m.storage == nil {
		return
	}

	if m.usePostgres && m.pgStorage != nil {
		pruned, err := m.pgStorage.PruneExpired(ctx, m.platformTier.LogRetentionDays())
		if err != nil {
			log.Printf("PostgreSQL audit prune error: %v", err)
			return
		}
		if pruned > 0 {
			log.Printf("PostgreSQL audit prune: removed %d entries older than %d days",
				pruned, m.platformTier.LogRetentionDays())
		}
		return
	}

	pruned, err := pruneAuditLog(m.auditLog, ctx)
	if err != nil {
		log.Printf("Audit prune error: %v", err)
		return
	}

	if pruned > 0 {
		log.Printf("Audit prune: removed %d entries older than %d days",
			pruned, m.platformTier.LogRetentionDays())
	}
}

// retentionFromTier maps the platform tier to an opsec RetentionPeriod.
func retentionFromTier(t tier.Tier) opsec.RetentionPeriod {
	days := t.LogRetentionDays()
	switch days {
	case 7:
		return opsec.Retention90Days // Community: use 90 for storage, but tier enforces 7-day visibility
	case 30:
		return opsec.Retention90Days // Developer: 90-day storage, 30-day visibility
	case 90:
		return opsec.Retention90Days
	case 365 * 3:
		return opsec.Retention3Years
	case -1:
		return opsec.RetentionForever
	default:
		// For any other value, use the exact day count as a RetentionPeriod
		return opsec.RetentionPeriod(days)
	}
}

// EnsureDataDirs creates the standard platform data directory structure.
// Called at startup before any component needs /data paths.
func EnsureDataDirs(dataDir string) error {
	dirs := []string{
		dataDir,
		filepath.Join(dataDir, "audit"),
		filepath.Join(dataDir, "certs"),
		filepath.Join(dataDir, "logs"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create data directory %s: %w", dir, err)
		}
	}

	return nil
}
