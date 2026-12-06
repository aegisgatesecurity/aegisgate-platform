// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Scanner Configuration (.aegisgate.yml)
// ========================================================================
//
// Parses .aegisgate.yml configuration for the scanner.
//
// Supports ignore-path globs, extension filters, max file size, max findings
// per file, output format selection, and minimum severity. Values are merged
// in priority order: CLI flags first, then .aegisgate.yml in the scan root,
// then built-in defaults.
//
// =========================================================================

package config
