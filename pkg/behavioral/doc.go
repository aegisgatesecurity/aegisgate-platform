// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Behavioral Anomaly Detection (Phase 4b v1)
// ========================================================================
//
// Statistical behavioral anomaly detection over per-agent feature vectors.
//
// v1 ships no ML training: an expert-defined Profile (pkg/behavioral,
// DefaultProfile) fixes the feature registry and thresholds. The Detector
// maintains per-agent EWMA baselines (BaselineLearn), scores observations as
// per-feature z-scores (Score, deterministic, no learning), and reports
// baseline confidence (warming/cold) with a bounded agent map for eviction.
//
// =========================================================================

package behavioral
