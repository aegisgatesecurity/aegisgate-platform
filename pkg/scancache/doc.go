// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Content-Hash Result Cache
// ========================================================================
//
// Content-addressed cache of scan results.
//
// Findings for an artifact are keyed by the SHA-256 of its content, so
// unchanged files skip re-detection across runs. CacheHeader (scanner version,
// pattern-set hash) invalidates the whole cache when detection rules change.
// The on-disk JSON file enforces max entries/size/age with oldest-first and
// expiry eviction, and tracks hit/miss stats.
//
// =========================================================================

package scancache
