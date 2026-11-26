// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Output Report Types
// =========================================================================
//
// Adaptation layer for the ported output formatters (html/json/jsonl/text/
// pr_annotation/sbom). Scanner's formatters consumed scanner.ScanResult
// and scanner.Finding; Platform's equivalent finding type is
// scanner.GitFinding (built for the git-history port). Report mirrors
// the ScanResult shape: findings + stats + duration.
//
// Provenance: github.com/aegisgatesecurity/aegisgate-scanner/pkg/scanner
// (ScanResult / ScanStats structs).

package output

import (
	"time"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// Report is the input to all output formatters: the findings from a scan,
// summary statistics, and total scan duration.
type Report struct {
	Findings []scanner.GitFinding
	Stats    ScanStats
	Duration time.Duration
}

// ScanStats holds summary statistics from a scan.
type ScanStats struct {
	FilesScanned      int
	FilesWithFindings int
	TotalFindings     int
	BySeverity        map[platformdetectors.Severity]int
	ByCategory        map[string]int
	ByLayer           map[string]int
	MLInferences      int

	// CacheHits is the number of files served from cache (skipped scanning).
	// CacheMisses is the number of files that required a full scan.
	// Both are 0 when caching is not enabled.
	CacheHits   int
	CacheMisses int
}
