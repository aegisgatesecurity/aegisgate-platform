// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Encrypted Audit Log at Rest
// ========================================================================
//
// XChaCha20-Poly1305 encryption for audit logs at rest.
//
// Encryptor/Decryptor derive keys from a passphrase via Argon2id and produce
// wire-format EncryptedEntries. EncryptedFileBackend is an opsec.StorageBackend
// that persists audit entries as encrypted JSONL: writes encrypt per entry,
// reads/queries are served from a decrypted in-memory index, files rotate on a
// size cap, and Load re-indexes existing encrypted logs, quarantining
// unparseable lines instead of failing the whole file.
//
// =========================================================================

package auditcrypto
