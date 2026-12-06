// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Scan Report Output Formatters
// ========================================================================
//
// Renders scan results into every supported output format.
//
// All formatters consume the same Report (report.go: findings + ScanStats).
// Formats: human-readable Text (with ANSI color), self-contained HTML,
// JSON, JSONL (NDJSON), GitHub PR markdown comment, GitHub Actions workflow
// commands, SARIF 2.1.0 (with rule metadata for GitHub code scanning), and
// an SPDX 2.3 JSON SBOM that includes Go module dependency relations.
//
// =========================================================================

package output
