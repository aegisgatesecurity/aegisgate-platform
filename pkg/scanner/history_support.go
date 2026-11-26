// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-scanner/pkg/scanner
// (byteOffsetToLineCol, getNewlinePositions, truncate, formatRegexMessage
// and the Finding field-set — ported 2026-11-25 to support the git history
// scanner; the scanner repo's richer Finding type is materialized here as
// GitFinding because pkg/scanner already defines its own Finding.)
// =========================================================================

package scanner

import (
	"fmt"
	"sort"
	"sync"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

// GitFinding represents a single security finding located by the git
// history / diff scanners. Field set mirrors the aegisgate-scanner
// Finding type (v0.5.0) so history/diff result consumers keep a stable,
// engine-shaped record (distinct from this package's hot-path Finding).
type GitFinding struct {
	// Artifact is the path of the file where the finding was detected.
	Artifact string

	// ArtifactClass is the classified type of the artifact.
	ArtifactClass platformartifacts.ArtifactClass

	// RuleID is the detection rule that triggered (e.g., "secret_aws_key").
	RuleID string

	// Category is the detection category (secrets, pii-us-core, etc.).
	Category string

	// Severity is the risk level (critical, high, medium, low).
	Severity platformdetectors.Severity

	// Confidence is a 0-1 confidence score.
	Confidence float64

	// Message is a human-readable description of the finding.
	Message string

	// Line is the 1-based line number where the finding starts.
	Line int

	// Column is the 1-based byte column where the finding starts.
	Column int

	// EndLine is the 1-based line number where the finding ends.
	EndLine int

	// EndColumn is the 1-based byte column where the finding ends.
	EndColumn int

	// MatchedText is the snippet that triggered the detection.
	// Truncated to 200 characters for safety.
	MatchedText string

	// DetectionLayer is the source layer ("regex" or "entropy").
	DetectionLayer string

	// MLScore is the raw ML threat score [0, 1], if ML was used.
	// ML detection is withdrawn (2026-11-23); this is always 0.
	MLScore float64

	// MLVariant is the normalization variant that triggered ML detection.
	// ML detection is withdrawn; this is always empty.
	MLVariant string

	// Remediation is actionable guidance for the finding.
	Remediation string
}

// byteOffsetToLineCol converts a byte offset to 1-based line/column.
// Binary search on precomputed newline positions for O(log n) lookup.
func byteOffsetToLineCol(content string, offset int) (line, col int) {
	if offset < 0 {
		return 1, 1
	}
	if offset > len(content) {
		offset = len(content)
	}

	newlines := getNewlinePositions(content)
	idx := sort.SearchInts(newlines, offset)
	line = idx + 1
	if idx == 0 {
		col = offset + 1
	} else {
		col = offset - newlines[idx-1]
	}
	return line, col
}

// newlineCache caches newline position slices by content to avoid
// recomputing for the same content (e.g., when called for both Index and End).
var newlineCache sync.Map

func getNewlinePositions(content string) []int {
	if v, ok := newlineCache.Load(content); ok {
		return v.([]int)
	}

	var positions []int
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			positions = append(positions, i)
		}
	}

	newlineCache.Store(content, positions)
	return positions
}

// truncate shortens a string to maxLen characters, appending "..." if truncated.
// Returns the original string if maxLen is negative (treated as no limit).
// Returns empty string if maxLen is 0.
func truncate(s string, maxLen int) string {
	if maxLen < 0 {
		return s
	}
	if maxLen == 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// formatRegexMessage creates a human-readable message for a regex finding.
func formatRegexMessage(ruleID string, severity platformdetectors.Severity) string {
	return fmt.Sprintf("%s: detected %s pattern", severity, ruleID)
}
