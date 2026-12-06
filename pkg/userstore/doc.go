// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Local API User Store
// ========================================================================
//
// Local user accounts for SDK-BUILDS-SERVER (SDK wire compatible).
//
// Service manages accounts whose User type mirrors the SDK wire UserInfo;
// passwords are stored as salted PBKDF2 hashes, verified in constant time.
// Store is the persistence interface — in-memory by default, with an
// optional PostgresStore (pgxpool) that ensures its schema and maps unique
// violations to ErrDuplicateUsername.
//
// =========================================================================

package userstore
