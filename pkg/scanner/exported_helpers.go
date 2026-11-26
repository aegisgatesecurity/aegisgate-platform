// SPDX-License-Identifier: Apache-2.0
// Exported wrappers over pkg/scanner's internal helpers so the artifact
// scan orchestrator (pkg/artifactscan) can reuse the exact provenance
// logic without duplicating it (Phase 1D wiring, 2026-11-26).
// =========================================================================

package scanner

import (
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

// ByteOffsetToLineCol converts a byte offset in content to a 1-based
// line and column position. Exported wrapper over byteOffsetToLineCol.
func ByteOffsetToLineCol(content string, offset int) (line, col int) {
	return byteOffsetToLineCol(content, offset)
}

// TruncateMatchText shortens a matched-text snippet to maxLen characters.
// Exported wrapper over truncate.
func TruncateMatchText(s string, maxLen int) string {
	return truncate(s, maxLen)
}

// RemediationFor returns actionable remediation guidance for a finding.
// Exported wrapper over getRemediation.
func RemediationFor(category, ruleID string, severity platformdetectors.Severity) string {
	return getRemediation(category, ruleID, severity)
}

// FormatRegexMessage creates a human-readable message for a regex finding.
// Exported wrapper over formatRegexMessage.
func FormatRegexMessage(ruleID string, severity platformdetectors.Severity) string {
	return formatRegexMessage(ruleID, severity)
}
