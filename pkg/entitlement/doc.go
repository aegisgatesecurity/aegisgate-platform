// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Lens Entitlement Attestations (Phase 4a)
// ========================================================================
//
// Signed statements of tenant/seat feature entitlements.
//
// EntitlementAttestation is a P-256-signed statement that a tenant or seat
// has unlocked a given lens/feature. Payload covers the canonical JSON
// bytes; Sign/SignWithKeyRing sign with an IOC key ring's current key;
// Verify is self-contained (embedded signature and key ID), and ValidAt
// adds a validity window with a configurable grace period. HasFeature checks
// the unlock list.
//
// =========================================================================

package entitlement
