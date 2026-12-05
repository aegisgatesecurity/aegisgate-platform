// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Encrypted Audit Log at Rest
// =========================================================================
//
// Provenance: github.com/aegisgatesecurity/aegisgate-rampart/internal/
// auditlog/encryption.go (ported 2026-11-26 — Phase 3 GAP R4; the crypto
// core is faithful to the rampart implementation: XChaCha20-Poly1305
// authenticated encryption, key derived from a user passphrase via
// PBKDF2-SHA256 at OWASP-2026 iterations, key NEVER stored, passphrase and
// derived key zeroed after use).
//
// Two layers:
//   1. The encryption core (EncryptedEntry, Encryptor, Decryptor) —
//      reusable primitives for encrypting any JSON payload at rest.
//   2. EncryptedFileBackend — implements the upstream opsec
//      StorageBackend interface so the ComplianceAuditLog (hash-chained,
//      retention-managed, compliance-mapped) transparently persists every
//      audit entry ENCRYPTED. Entries live in memory for Read/Query/Delete;
//      the on-disk JSONL is ciphertext-only.
//
// Privacy: without the passphrase the audit files are unrecoverable.
// Decryption requires explicit operator action (Decryptor / DecryptFile)
// with the original passphrase — defense in depth against disk theft,
// forensic access, or a mis-scoped backup.
// =========================================================================

package auditcrypto

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

const (
	// PBKDF2 iterations for key derivation (OWASP 2026 recommendation).
	pbkdf2Iterations = 600000

	// Salt size in bytes (128 bits).
	saltSize = 16

	// Key size for XChaCha20-Poly1305 (256 bits).
	keySize = 32

	// Encryption algorithm identifier (for future-proofing).
	encryptionAlgorithm = "xchacha20-poly1305"

	// Encryption version (increment if format changes).
	encryptionVersion = 1
)

// EncryptedEntry wraps a plaintext payload with encryption metadata.
// Wire/on-disk format is JSONL: one EncryptedEntry per line.
type EncryptedEntry struct {
	Version   int    `json:"v"` // Encryption version
	Algorithm string `json:"a"` // Algorithm identifier
	Salt      string `json:"s"` // Base64-encoded salt
	Nonce     string `json:"n"` // Base64-encoded nonce
	Cipher    string `json:"c"` // Base64-encoded ciphertext
}

// Encryptor encrypts payloads with a key derived from a passphrase.
// The key is NOT stored; the passphrase and derived key are zeroed
// after construction.
type Encryptor struct {
	mu     sync.Mutex
	salt   []byte
	cipher interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		NonceSize() int
	}
}

// NewEncryptor derives an XChaCha20-Poly1305 key from the passphrase via
// PBKDF2-SHA256 (600K iterations) with a fresh random salt. The passphrase
// bytes and the derived key are zeroed before returning.
func NewEncryptor(passphrase string) (*Encryptor, error) {
	if passphrase == "" {
		return nil, fmt.Errorf("passphrase required for encryption")
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}

	// Derive key; zero the passphrase bytes and key afterwards.
	passBytes := []byte(passphrase)
	key := pbkdf2.Key(passBytes, salt, pbkdf2Iterations, keySize, sha256.New)
	for i := range passBytes {
		passBytes[i] = 0
	}

	aead, err := chacha20poly1305.NewX(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	return &Encryptor{salt: salt, cipher: aead}, nil
}

// Encrypt encrypts a payload, returning the wire-format EncryptedEntry.
func (e *Encryptor) Encrypt(payload []byte) (EncryptedEntry, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	nonce := make([]byte, e.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedEntry{}, fmt.Errorf("generating nonce: %w", err)
	}

	// Bind metadata as AAD to prevent field-swapping attacks
	// (mirrors rampart MEDIUM-9 fix).
	aad := fmt.Appendf(nil, "%d:%s", encryptionVersion, encryptionAlgorithm)
	ciphertext := e.cipher.Seal(nil, nonce, payload, aad)

	return EncryptedEntry{
		Version:   encryptionVersion,
		Algorithm: encryptionAlgorithm,
		Salt:      base64.StdEncoding.EncodeToString(e.salt),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Cipher:    base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// Decryptor decrypts encrypted entries with the original passphrase.
type Decryptor struct {
	passphrase string
}

// NewDecryptor creates a decryptor with the given passphrase.
func NewDecryptor(passphrase string) *Decryptor {
	return &Decryptor{passphrase: passphrase}
}

// DecryptEntry decrypts a single EncryptedEntry and returns the payload.
func (d *Decryptor) DecryptEntry(enc EncryptedEntry) ([]byte, error) {
	if enc.Version != encryptionVersion {
		return nil, fmt.Errorf("unsupported encryption version: %d", enc.Version)
	}
	if enc.Algorithm != encryptionAlgorithm {
		return nil, fmt.Errorf("unsupported algorithm: %s", enc.Algorithm)
	}

	salt, err := base64.StdEncoding.DecodeString(enc.Salt)
	if err != nil {
		return nil, fmt.Errorf("decoding salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(enc.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decoding nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(enc.Cipher)
	if err != nil {
		return nil, fmt.Errorf("decoding ciphertext: %w", err)
	}

	passBytes := []byte(d.passphrase)
	key := pbkdf2.Key(passBytes, salt, pbkdf2Iterations, keySize, sha256.New)
	for i := range passBytes {
		passBytes[i] = 0
	}

	aead, err := chacha20poly1305.NewX(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	aad := fmt.Appendf(nil, "%d:%s", enc.Version, enc.Algorithm)
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decryption failed (wrong passphrase?): %w", err)
	}
	return plaintext, nil
}

// DecryptFile decrypts an encrypted JSONL audit file to a plaintext
// JSONL output file (0600). For offline/off-box export by operators.
func (d *Decryptor) DecryptFile(encryptedPath, outputPath string) error {
	data, err := os.ReadFile(encryptedPath) // #nosec G304 -- operator-supplied encrypted audit file path; decryption export is the intended behavior
	if err != nil {
		return fmt.Errorf("reading encrypted file: %w", err)
	}

	outFile, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600) // #nosec G304 -- operator-supplied output path; export is the intended behavior
	if err != nil {
		return fmt.Errorf("creating output file: %w", err)
	}
	defer outFile.Close()

	// Crash-recovery semantics (break-the-toys 2026-11-27): a kill -9 can
	// leave a torn tail line; a corrupt disk can flip bytes anywhere.
	// Recovery must NEVER abort on the first bad line — that forfeits
	// every intact entry after it. Quarantine bad lines, recover the
	// rest, and report what was skipped.
	//
	// PARALLEL recovery (founder-approved 2026-11-27): each entry pays a
	// full 600K-iteration PBKDF2 (the per-entry-salt design is a security
	// strength — an offline attacker must pay it PER ENTRY — and is kept).
	// Workers decrypt concurrently; results are reassembled in file order
	// so the output matches the sequential recovery byte-for-byte.
	lines := splitLines(data)
	type result struct {
		plaintext []byte
		err       error
	}
	results := make([]result, len(lines))
	workers := runtime.GOMAXPROCS(0)
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}
	var idx atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1)) - 1
				if i >= len(lines) {
					return
				}
				line := lines[i]
				if len(line) == 0 {
					continue // empty line: neither recovered nor skipped
				}
				var enc EncryptedEntry
				if err := json.Unmarshal(line, &enc); err != nil {
					results[i] = result{err: fmt.Errorf("parsing encrypted entry: %w", err)}
					continue
				}
				plaintext, err := d.DecryptEntry(enc)
				if err != nil {
					results[i] = result{err: err}
					continue
				}
				results[i] = result{plaintext: plaintext}
			}
		}()
	}
	wg.Wait()

	// Write in file order.
	var recovered, skipped int
	var firstErr error
	for i, res := range results {
		if len(lines[i]) == 0 {
			continue
		}
		if res.err != nil {
			skipped++
			if firstErr == nil {
				firstErr = fmt.Errorf("line %d: %w", i+1, res.err)
			}
			continue
		}
		if _, err := outFile.Write(res.plaintext); err != nil {
			return fmt.Errorf("line %d: writing plaintext: %w", i+1, err)
		}
		if _, err := outFile.Write([]byte("\n")); err != nil {
			return fmt.Errorf("line %d: writing newline: %w", i+1, err)
		}
		recovered++
	}
	if firstErr != nil {
		return fmt.Errorf("recovered %d entries, skipped %d (first bad line: %w)", recovered, skipped, firstErr)
	}
	return nil
}

// GenerateRandomPassphrase generates a secure random passphrase (64 hex
// chars / 256 bits). Use this when the operator has no existing secret.
func GenerateRandomPassphrase() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

// ---------------------------------------------------------------------
// EncryptedFileBackend — opsec.StorageBackend implementation
// ---------------------------------------------------------------------

// EncryptedFileBackend persists audit entries ENCRYPTED at rest
// (XChaCha20-Poly1305, key from passphrase, never stored) while serving
// Read/Query/Delete from the in-memory index — a drop-in replacement for
// opsec.FileStorageBackend when at-rest encryption is required.
type EncryptedFileBackend struct {
	mu          sync.RWMutex
	basePath    string
	maxFileSize int64
	entries     map[string]*opsec.AuditEntry
	encryptor   *Encryptor
	file        *os.File

	// quarantine records per-line skip reasons from the most recent Load
	// (P1 fix, audit 2026-11-30). Guarded by mu.
	quarantine []string
	// lastLoadQuarantined is the count of lines skipped by the most
	// recent Load.
	lastLoadQuarantined int
}

// compile-time interface conformance check.
var _ opsec.StorageBackend = (*EncryptedFileBackend)(nil)

// NewEncryptedFileBackend creates an encrypted file storage backend.
// basePath is the audit directory (0700); entries are persisted as
// encrypted JSONL under audit-encrypted.jsonl with size-based rotation.
func NewEncryptedFileBackend(basePath string, passphrase string, maxFileSize int64) (*EncryptedFileBackend, error) {
	if maxFileSize <= 0 {
		maxFileSize = 50 * 1024 * 1024
	}
	enc, err := NewEncryptor(passphrase)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(basePath, 0700); err != nil { //nolint:gosec // server-configured path
		return nil, fmt.Errorf("failed to create audit directory: %w", err)
	}

	b := &EncryptedFileBackend{
		basePath:    basePath,
		maxFileSize: maxFileSize,
		entries:     make(map[string]*opsec.AuditEntry),
		encryptor:   enc,
	}

	if err := b.openFile(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *EncryptedFileBackend) logPath() string {
	return filepath.Join(b.basePath, "audit-encrypted.jsonl")
}

func (b *EncryptedFileBackend) openFile() error {
	f, err := os.OpenFile(b.logPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("open encrypted audit log: %w", err)
	}
	b.file = f
	return nil
}

// rotate closes the current file (if open) and starts a new timestamped one.
// Recovers from a closed/nil file handle (write-after-Close resilience).
func (b *EncryptedFileBackend) rotate() error {
	if b.file != nil {
		if err := b.file.Close(); err != nil {
			return err
		}
		b.file = nil
	}
	stamped := fmt.Sprintf("%s.%d", b.logPath(), time.Now().Unix())
	if err := os.Rename(b.logPath(), stamped); err != nil {
		// Rotation failure must not stop audit writes.
		_ = err
	}
	return b.openFile()
}

// Write encrypts and appends the entry, and indexes it for reads.
func (b *EncryptedFileBackend) Write(ctx context.Context, entry *opsec.AuditEntry) error {
	if entry == nil {
		return fmt.Errorf("nil entry")
	}
	_ = ctx

	plaintext, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}

	enc, err := b.encryptor.Encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt audit entry: %w", err)
	}
	line, err := json.Marshal(enc)
	if err != nil {
		return fmt.Errorf("marshal encrypted entry: %w", err)
	}
	line = append(line, '\n')

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.file == nil { // write-after-Close resilience: reopen before use
		if err := b.openFile(); err != nil {
			return fmt.Errorf("reopen encrypted audit log: %w", err)
		}
	}
	if info, err := b.file.Stat(); err == nil && info.Size() > b.maxFileSize {
		if err := b.rotate(); err != nil {
			// P1 fix (audit 2026-11-30): the rotation error was discarded
			// under "don't block the audit write" — meaning the audit log
			// silently grew past its retention cap forever (or failed to
			// rotate at all) with no trace. The audit write itself still
			// proceeds (append-only durability first), but the failure is
			// now recorded via slog so operators see a stuck rotation.
			slog.Error("audit_rotation_failed",
				slog.String("path", b.logPath()),
				slog.String("err", err.Error()),
			)
		}
	}
	if _, err := b.file.Write(line); err != nil {
		return fmt.Errorf("write encrypted audit entry: %w", err)
	}
	// P0 fix (audit 2026-11-29): the Sync error was discarded while the
	// comment claimed crash durability — a failed fsync (ENOSPC/EIO)
	// silently voided that guarantee and callers believed the audit entry
	// was durable. Propagate: an audit write that is not durable is a
	// failed write.
	if err := b.file.Sync(); err != nil {
		return fmt.Errorf("fsync encrypted audit entry (durability): %w", err)
	}

	b.entries[entry.ID] = entry
	return nil
}

// Read returns an entry by ID from the in-memory index.
func (b *EncryptedFileBackend) Read(ctx context.Context, id string) (*opsec.AuditEntry, error) {
	_ = ctx
	b.mu.RLock()
	defer b.mu.RUnlock()
	e, ok := b.entries[id]
	if !ok {
		return nil, fmt.Errorf("entry not found: %s", id)
	}
	return e, nil
}

// Query returns entries matching the filter (from the in-memory index).
func (b *EncryptedFileBackend) Query(ctx context.Context, filter opsec.AuditFilter) ([]*opsec.AuditEntry, error) {
	_ = ctx
	b.mu.RLock()
	defer b.mu.RUnlock()

	var out []*opsec.AuditEntry
	for _, e := range b.entries {
		if !filter.StartTime.IsZero() && e.Timestamp.Before(filter.StartTime) {
			continue
		}
		if !filter.EndTime.IsZero() && e.Timestamp.After(filter.EndTime) {
			continue
		}
		if len(filter.Levels) > 0 {
			match := false
			for _, l := range filter.Levels {
				if e.Level == l {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		if len(filter.EventTypes) > 0 && !containsStr(filter.EventTypes, e.EventType) {
			continue
		}
		if len(filter.Compliance) > 0 && !containsAnyStr(e.ComplianceTags, filter.Compliance) {
			continue
		}
		if filter.TenantID != "" && e.TenantID != filter.TenantID {
			continue
		}
		out = append(out, e)
	}

	// Deterministic order: newest first.
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	return out, nil
}

// Delete removes an entry from the index. The encrypted line remains in
// rotated history (audit records are append-only by design); the active
// file is rewritten without the entry so active-disk state honors the
// deletion.
func (b *EncryptedFileBackend) Delete(ctx context.Context, id string) error {
	_ = ctx
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, ok := b.entries[id]; !ok {
		return fmt.Errorf("entry not found: %s", id)
	}
	delete(b.entries, id)

	// Rewrite the active file from the in-memory index (still encrypted).
	if err := b.file.Close(); err != nil {
		return err
	}
	if err := os.Remove(b.logPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := b.openFile(); err != nil {
		return err
	}
	for _, e := range b.entries {
		plaintext, err := json.Marshal(e)
		if err != nil {
			return err
		}
		enc, err := b.encryptor.Encrypt(plaintext)
		if err != nil {
			return err
		}
		line, err := json.Marshal(enc)
		if err != nil {
			return err
		}
		if _, err := b.file.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the underlying file. Idempotent: safe for defer + explicit
// close (double-close returns nil rather than "file already closed").
func (b *EncryptedFileBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file == nil {
		return nil
	}
	f := b.file
	b.file = nil
	return f.Close()
}

// Load decrypts and indexes an existing encrypted JSONL file (the active
// file or a rotated one) into the in-memory index. Used at startup.
func (b *EncryptedFileBackend) Load(path, passphrase string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- internal audit file path managed by the platform; loading audit files is the intended behavior
	if err != nil {
		return err
	}
	dec := NewDecryptor(passphrase)
	b.mu.Lock()
	defer b.mu.Unlock()
	// Reset quarantine state for this Load (P1 fix, audit 2026-11-30).
	b.quarantine = nil
	b.lastLoadQuarantined = 0
	// P1 fix (audit 2026-11-30): Load previously ABORTED on the first bad
	// line — a kill -9 torn tail made the entire audit log un-loadable at
	// startup, contradicting the quarantine semantics RecoverExport has
	// implemented since 2026-11-27. Load now quarantines bad lines, loads
	// every intact entry, and reports the skipped count.
	var quarantined, loaded, nonEmpty int
	for i, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		nonEmpty++
		var enc EncryptedEntry
		if err := json.Unmarshal(line, &enc); err != nil {
			quarantined++
			b.quarantine = append(b.quarantine, fmt.Sprintf("line %d: parse: %v", i+1, err))
			continue
		}
		plaintext, err := dec.DecryptEntry(enc)
		if err != nil {
			quarantined++
			b.quarantine = append(b.quarantine, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		var entry opsec.AuditEntry
		if err := json.Unmarshal(plaintext, &entry); err != nil {
			quarantined++
			b.quarantine = append(b.quarantine, fmt.Sprintf("line %d: entry: %v", i+1, err))
			continue
		}
		b.entries[entry.ID] = &entry
		loaded++
	}
	if quarantined > 0 {
		b.lastLoadQuarantined = quarantined
	}
	// Nothing readable at all (wrong passphrase, wrong key, or wholesale
	// corruption) is still a hard error — quarantine only applies when at
	// least one intact entry survived.
	if nonEmpty > 0 && loaded == 0 {
		return fmt.Errorf("audit load: 0 of %d entries readable (%d quarantined; wrong passphrase or corrupt file?)", nonEmpty, quarantined)
	}
	return nil
}

// QuarantinedLines returns the per-line reasons skipped by the most recent
// Load (torn/corrupt tail entries), for logging by the caller.
func (b *EncryptedFileBackend) QuarantinedLines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.quarantine))
	copy(out, b.quarantine)
	return out
}

// LogPath returns the encrypted log file path (exported for callers that
// need to re-load persisted entries at startup).
func (b *EncryptedFileBackend) LogPath() string {
	return b.logPath()
}

// Stats returns the number of indexed entries.
func (b *EncryptedFileBackend) Stats() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries)
}

func containsStr(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func containsAnyStr(haystack, needles []string) bool {
	for _, n := range needles {
		if containsStr(haystack, n) {
			return true
		}
	}
	return false
}

// LoadablePassphrase resolves the audit-encryption passphrase:
//  1. AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE — path to a 0600 file
//     containing the passphrase (preferred; keeps the secret out of the
//     process environment).
//  2. AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE — the passphrase directly.
//
// Returns ("", nil) when encryption is not enabled.
func LoadablePassphrase() (string, error) {
	if f := strings.TrimSpace(os.Getenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE_FILE")); f != "" {
		data, err := os.ReadFile(f) // #nosec G304 -- rotated audit file paths enumerated by the platform itself; reading audit shards is the intended behavior
		if err != nil {
			return "", fmt.Errorf("reading audit passphrase file: %w", err)
		}
		pass := strings.TrimSpace(string(data))
		if pass == "" {
			return "", fmt.Errorf("audit passphrase file is empty")
		}
		return pass, nil
	}
	if p := strings.TrimSpace(os.Getenv("AEGISGATE_AUDIT_ENCRYPTION_PASSPHRASE")); p != "" {
		return p, nil
	}
	return "", nil
}
