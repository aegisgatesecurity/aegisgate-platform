// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Baseline Suppression
// ========================================================================
//
// Baseline files for suppressing known, accepted findings.
//
// Load/Save round-trip a baseline file; FromFindings snapshots the current
// findings as the baseline. Filter removes findings that match baseline
// entries (rule ID, artifact, line number), so previously triaged results do
// not reappear in subsequent scans.
//
// =========================================================================

package baseline
