// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Artifact Scan Engine
// ========================================================================
//
// Orchestrates scanning of artifacts through the detector layers.
//
// Engine drives ScanArtifact/ScanArtifacts: it runs regex and Shannon-entropy
// detection layers over each artifact, optionally concurrent via a worker
// pool, then applies ScanOptions-based filtering (minimum severity, disabled
// rules, known-example suppression). Results are integrated with the
// content-hash cache (pkg/scancache) so unchanged artifacts skip re-scanning,
// and assembled into an output.Report.
//
// =========================================================================

package artifactscan
