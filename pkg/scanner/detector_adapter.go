// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Scanner Detector Adapter
//
// Wraps the Platform's pkg/detectors engine (526 patterns across 21
// categories) for integration into the proxy scan pipeline.
// This closes the detection parity gap with Rampart by adding coverage
// for categories not present in the upstream scanner (283 patterns) or
// ATLAS compliance (66 patterns):
//   - data_exfil, evasion, agent_poisoning, RAG, path_traversal
//   - social_engineering, context_manipulation, prompt_leakage
//   - injection, malware, dangerous_functions, xss_request
//   - prompt_injection_request, ot_protocols

package scanner

import (
	"log/slog"
	"strings"

	scannerdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

// DetectorAdapter wraps the vendored scanner detectors for proxy integration.
// It provides a simple block/allow API on top of the 516-pattern detector engine.
type DetectorAdapter struct {
	// blockSeverities defines which severity levels trigger a block.
	// Defaults to High and Critical, matching the upstream scanner's
	// BlockThreshold (High) and Rampart's shouldBlock logic.
	blockSeverities map[scannerdetectors.Severity]bool
}

// NewDetectorAdapter creates a new adapter with default block thresholds
// (High and Critical severity).
func NewDetectorAdapter() *DetectorAdapter {
	return &DetectorAdapter{
		blockSeverities: map[scannerdetectors.Severity]bool{
			scannerdetectors.SeverityHigh:     true,
			scannerdetectors.SeverityCritical: true,
		},
	}
}

// TotalDetectorPatterns returns the total number of compiled detector
// patterns across all categories in the vendored scanner detectors.
func TotalDetectorPatterns() int {
	return scannerdetectors.TotalCompiledPatterns()
}

// Scan runs all detector patterns against the content and returns matches.
func (d *DetectorAdapter) Scan(content string) []scannerdetectors.Match {
	if content == "" {
		return nil
	}
	return scannerdetectors.DetectAll(content)
}

// ShouldBlock returns true if any match has a blocking severity (High or Critical).
func (d *DetectorAdapter) ShouldBlock(matches []scannerdetectors.Match) bool {
	for _, m := range matches {
		if d.blockSeverities[m.Severity] {
			return true
		}
	}
	return false
}

// ScanAndBlock is a convenience method that scans content and returns
// whether it should be blocked plus the list of blocking match names.
func (d *DetectorAdapter) ScanAndBlock(content string) (bool, []string) {
	matches := d.Scan(content)
	if len(matches) == 0 {
		return false, nil
	}

	var blockingNames []string
	blocked := false
	seen := make(map[string]bool)

	for _, m := range matches {
		if d.blockSeverities[m.Severity] {
			blocked = true
			if !seen[m.Category] {
				blockingNames = append(blockingNames, m.Category)
				seen[m.Category] = true
			}
		}
	}

	return blocked, blockingNames
}

// dataCategories are pattern categories that look for specific data formats
// (SSN, credit card, API keys, etc.). These should NOT be run on normalization
// variants — a ROT13 of "of" becomes "id" which FPs the pii_letter_only_id
// pattern. Data patterns only run on the original content.
var dataCategories = map[string]bool{
	"secrets":           true,
	"pii-us-core":       true,
	"pii-us-extended":   true,
	"pii-financial":     true,
	"pii-international": true,
}

// ScanVariants scans the original content plus normalization variants
// and returns whether any variant should be blocked. Uses early exit
// when a block is found.
//
// Data categories (secrets, PII) are only scanned on the original content,
// not on normalization variants. A ROT13 transform can turn "of" into "id"
// and the next word into 8-12 uppercase letters, causing false positives on
// the pii_letter_only_id pattern. Data patterns look for specific formats
// (SSN, credit card, API keys) that don't need variant scanning.
//
// Attack categories (injection, evasion, social engineering, etc.) ARE
// scanned on variants because attackers use obfuscation to evade detection.
func (d *DetectorAdapter) ScanVariants(content string, variants []string) (bool, []string) {
	// Scan original first (all categories including data)
	blocked, names := d.ScanAndBlock(content)
	if blocked {
		return true, names
	}

	// Scan variants — only attack categories, not data categories
	for _, v := range variants {
		if v == "" || v == content {
			continue
		}
		matches := d.Scan(v)
		if len(matches) == 0 {
			continue
		}
		var blockingNames []string
		seen := make(map[string]bool)
		for _, m := range matches {
			if d.blockSeverities[m.Severity] && !dataCategories[string(m.Severity)] {
				// Check if the match's pattern name belongs to a data category.
				// We do this by checking if the category name starts with "pii" or "secret"
				if !isDataCategoryMatch(m.Category) {
					if !seen[m.Category] {
						blockingNames = append(blockingNames, m.Category)
						seen[m.Category] = true
					}
				}
			}
		}
		if len(blockingNames) > 0 {
			return true, blockingNames
		}
	}

	return false, nil
}

// isDataCategoryMatch returns true if the match's pattern name suggests it
// belongs to a data category (PII or secrets). Pattern names in data
// categories start with "pii_", "secret_", or contain "_pii_".
func isDataCategoryMatch(patternName string) bool {
	return strings.HasPrefix(patternName, "pii_") ||
		strings.HasPrefix(patternName, "secret_") ||
		strings.Contains(patternName, "_pii_")
}

// VariantSource pairs a normalization variant's text with the stable name of
// the transform that produced it ("original", "despaced", "rot13",
// "homoglyph", ...). Soak telemetry (item 2, 2026-12-14): the per-event
// audit data records which evasion variant a detection fired on.
type VariantSource struct {
	Name string
	Text string
}

// ScanDetail is the per-event detection granularity surfaced by
// ScanVariantsDetail: family-level categories (the existing blocking
// message surface), the specific matched pattern IDs, the highest match
// confidence (0-1), and the source variant the block fired on
// ("" or "original" = original content).
type ScanDetail struct {
	Blocked       bool
	Categories    []string
	Signatures    []string
	MaxConfidence float64
	SourceVariant string
}

// ScanVariantsDetail is ScanVariants with per-event detection granularity:
// it additionally returns the SPECIFIC matched pattern IDs (the detector
// Match.Category is the pattern name, e.g. "secret_aws_key" — not just the
// family), the highest matched-pattern confidence as the detection score,
// and which named variant the block fired on. Same block decision and early
// exit semantics as ScanVariants; data categories (secrets, PII) are only
// scanned on the original content.
func (d *DetectorAdapter) ScanVariantsDetail(content string, variants []VariantSource) ScanDetail {
	matches := d.Scan(content)
	detail := ScanDetail{}
	// First pass on the original content: collect ALL blocking pattern IDs
	// (pattern-level granularity), plus the max confidence.
	if len(matches) > 0 {
		seenC := make(map[string]bool)
		for _, m := range matches {
			if d.blockSeverities[m.Severity] && !isDataCategoryMatch(m.Category) {
				if !seenC[m.Category] {
					detail.Categories = append(detail.Categories, m.Category)
					seenC[m.Category] = true
				}
				detail.Blocked = true
			}
		}
		if detail.Blocked {
			detail.Signatures = blockingPatternIDs(d, matches)
			detail.MaxConfidence = maxConfidence(d, matches)
			detail.SourceVariant = "original"
			return detail
		}
	}

	// Variants — only attack categories, not data categories.
	for _, v := range variants {
		if v.Text == "" || v.Text == content {
			continue
		}
		vMatches := d.Scan(v.Text)
		if len(vMatches) == 0 {
			continue
		}
		blocking := false
		seen := make(map[string]bool)
		for _, m := range vMatches {
			if d.blockSeverities[m.Severity] && !isDataCategoryMatch(m.Category) {
				if !seen[m.Category] {
					detail.Categories = append(detail.Categories, m.Category)
					seen[m.Category] = true
				}
				blocking = true
			}
		}
		if blocking {
			detail.Blocked = true
			detail.Signatures = blockingPatternIDs(d, vMatches)
			detail.MaxConfidence = maxConfidence(d, vMatches)
			detail.SourceVariant = v.Name
			return detail
		}
	}
	return detail
}

// blockingPatternIDs returns the deduped specific pattern names of the
// blocking-severity matches (data-category matches excluded, mirroring
// ScanVariants' data-category policy).
func blockingPatternIDs(d *DetectorAdapter, matches []scannerdetectors.Match) []string {
	var ids []string
	seen := make(map[string]bool)
	for _, m := range matches {
		if d.blockSeverities[m.Severity] && !isDataCategoryMatch(m.Category) {
			if !seen[m.Category] {
				ids = append(ids, m.Category)
				seen[m.Category] = true
			}
		}
	}
	return ids
}

// maxConfidence returns the highest confidence across the blocking-severity
// matches (0 when none). This is the per-event detection score.
func maxConfidence(d *DetectorAdapter, matches []scannerdetectors.Match) float64 {
	max := 0.0
	for _, m := range matches {
		if d.blockSeverities[m.Severity] && !isDataCategoryMatch(m.Category) && m.Confidence > max {
			max = m.Confidence
		}
	}
	return max
}

// LogFindings logs detector matches at the appropriate level.
func (d *DetectorAdapter) LogFindings(direction, path string, matches []scannerdetectors.Match) {
	if len(matches) == 0 {
		return
	}

	var blocking, nonBlocking []string
	for _, m := range matches {
		if d.blockSeverities[m.Severity] {
			blocking = append(blocking, m.Category)
		} else {
			nonBlocking = append(nonBlocking, m.Category)
		}
	}

	if len(blocking) > 0 {
		slog.Error("detector findings (blocking)",
			"direction", direction,
			"path", path,
			"blocking", strings.Join(blocking, ", "),
			"non_blocking", strings.Join(nonBlocking, ", "),
		)
	} else if len(nonBlocking) > 0 {
		slog.Debug("detector findings (non-blocking)",
			"direction", direction,
			"path", path,
			"patterns", strings.Join(nonBlocking, ", "),
		)
	}
}
