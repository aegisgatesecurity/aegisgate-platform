// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Anonymized Metrics Collection
// ========================================================================
//
// Collects and reports privacy-preserving usage metrics for AegisGate.
//
// Metrics (detections, false-positive confirmations) are anonymized before
// leaving the deployment: domains are normalized and truncated SHA-256
// hashed, and no raw user content is ever included. Events are queued,
// batched, and posted to the configured endpoint; delivery failures drop
// the batch silently so telemetry can never break the scanner.
//
// =========================================================================

package anonmetrics
