// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Position-Based Response Redaction
//
// Redacts sensitive data from AI responses using byte-offset positions
// from scan results. This is more precise than strings.ReplaceAll because
// it replaces exact ranges rather than all occurrences of a matched string,
// avoiding partial-match and substring issues.
//
// Ported from standalone aegisgate-mcp ContentScanner.Redact() — the
// approach of collecting ranges, sorting in reverse order, and applying
// from end-to-start to preserve byte offsets.
//
// Integration: Called by MCPResponseGuard.GuardResponse() after scanning
// when RedactEnabled is true and the response was not blocked.

package response

import (
	"fmt"
	"sort"
	"strings"
)

// redactRange represents a byte range to redact.
type redactRange struct {
	start int
	end   int
}

// RedactFromScanResult redacts sensitive data from text using the positions
// from a ResponseScanResult. It collects all PII and secret threat ranges
// (using MatchStart and MatchEnd fields), then applies position-based
// replacement in reverse order to preserve byte offsets.
//
// This is the position-based redaction approach ported from the standalone
// aegisgate-mcp ContentScanner.Redact() method, adapted to use Platform's
// existing ResponseScanResult which already contains MatchStart/MatchEnd
// for each threat.
//
// Parameters:
//   - text: the original response text
//   - result: the scan result containing threats with positions
//   - redactPII: whether to redact PII threats
//   - redactSecrets: whether to redact secret/credential threats
//   - placeholder: replacement text (default "[REDACTED]")
//
// Returns the redacted text.
func RedactFromScanResult(text string, result *ResponseScanResult, redactPII, redactSecrets bool, placeholder string) string {
	if result == nil || text == "" {
		return text
	}

	if placeholder == "" {
		placeholder = "[REDACTED]"
	}

	// Collect ranges to redact from threat positions
	var ranges []redactRange
	for _, threat := range result.Threats {
		shouldRedact := false
		if redactPII && threat.Type == "pii" {
			shouldRedact = true
		}
		if redactSecrets && threat.Type == "secret" {
			shouldRedact = true
		}
		if shouldRedact && threat.MatchStart >= 0 && threat.MatchEnd > threat.MatchStart && threat.MatchEnd <= len(text) {
			ranges = append(ranges, redactRange{
				start: threat.MatchStart,
				end:   threat.MatchEnd,
			})
		}
	}

	if len(ranges) == 0 {
		return text
	}

	return applyRedaction(text, ranges, placeholder)
}

// RedactPIIFromMatches redacts PII from text using PIIMatch positions.
// This is a lower-level API for when you have PII matches directly
// (e.g., from PIIScanner.FindPII) rather than a full scan result.
func RedactPIIFromMatches(text string, matches []PIIMatch, placeholder string) string {
	if text == "" || len(matches) == 0 {
		return text
	}

	if placeholder == "" {
		placeholder = "[REDACTED]"
	}

	var ranges []redactRange
	for _, m := range matches {
		if m.Start >= 0 && m.End > m.Start && m.End <= len(text) {
			ranges = append(ranges, redactRange{start: m.Start, end: m.End})
		}
	}

	return applyRedaction(text, ranges, placeholder)
}

// RedactSecretsFromMatches redacts secrets from text using SecretMatch positions.
func RedactSecretsFromMatches(text string, matches []SecretMatch, placeholder string) string {
	if text == "" || len(matches) == 0 {
		return text
	}

	if placeholder == "" {
		placeholder = "[REDACTED]"
	}

	var ranges []redactRange
	for _, m := range matches {
		if m.Start >= 0 && m.End > m.Start && m.End <= len(text) {
			ranges = append(ranges, redactRange{start: m.Start, end: m.End})
		}
	}

	return applyRedaction(text, ranges, placeholder)
}

// applyRedaction applies position-based redaction using the given ranges.
// Ranges are first merged (overlapping/contained ranges combined), then
// applied from end-to-start to preserve byte offsets.
func applyRedaction(text string, ranges []redactRange, placeholder string) string {
	if len(ranges) == 0 {
		return text
	}

	// Merge overlapping and contained ranges first.
	// Sort by start ascending, then end descending (larger ranges first
	// so contained ranges are absorbed).
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end > ranges[j].end
	})

	merged := []redactRange{ranges[0]}
	for i := 1; i < len(ranges); i++ {
		last := &merged[len(merged)-1]
		if ranges[i].start <= last.end {
			// Overlaps or touches — extend if needed
			if ranges[i].end > last.end {
				last.end = ranges[i].end
			}
			// Otherwise it's contained within the last range — skip
		} else {
			merged = append(merged, ranges[i])
		}
	}

	// Apply in reverse order (end-to-start) to preserve byte offsets
	for i := len(merged) - 1; i >= 0; i-- {
		r := merged[i]
		text = text[:r.start] + placeholder + text[r.end:]
	}

	return text
}

// RedactAll uses both the PIIScanner and SecretDetector to find and redact
// all sensitive data in text. This is a convenience function that combines
// PII and secret redaction in a single pass using position-based replacement.
//
// Unlike the Redactor type (which uses strings.ReplaceAll), this function
// uses position-based replacement for precision.
func RedactAll(text string, redactPII, redactSecrets bool, placeholder string) string {
	if text == "" {
		return text
	}

	if placeholder == "" {
		placeholder = "[REDACTED]"
	}

	var ranges []redactRange

	if redactPII {
		scanner := NewPIIScanner()
		for _, m := range scanner.FindPII(text) {
			if m.Start >= 0 && m.End > m.Start && m.End <= len(text) {
				ranges = append(ranges, redactRange{start: m.Start, end: m.End})
			}
		}
	}

	if redactSecrets {
		detector := NewSecretDetector()
		for _, m := range detector.FindSecrets(text) {
			if m.Start >= 0 && m.End > m.Start && m.End <= len(text) {
				ranges = append(ranges, redactRange{start: m.Start, end: m.End})
			}
		}
	}

	return applyRedaction(text, ranges, placeholder)
}

// CountRedactions returns the number of distinct ranges that would be
// redacted from text given a scan result. Useful for logging/metrics.
func CountRedactions(result *ResponseScanResult, redactPII, redactSecrets bool) int {
	if result == nil {
		return 0
	}
	count := 0
	for _, threat := range result.Threats {
		if redactPII && threat.Type == "pii" {
			count++
		}
		if redactSecrets && threat.Type == "secret" {
			count++
		}
	}
	return count
}

// HasRedactableContent returns true if the scan result contains any
// PII or secret findings that would be redacted.
func HasRedactableContent(result *ResponseScanResult, redactPII, redactSecrets bool) bool {
	return CountRedactions(result, redactPII, redactSecrets) > 0
}

// RedactSummary returns a human-readable summary of what was redacted.
func RedactSummary(result *ResponseScanResult, redactPII, redactSecrets bool) string {
	if result == nil {
		return "no scan result"
	}

	var parts []string
	piiCount := 0
	secretCount := 0
	for _, threat := range result.Threats {
		if threat.Type == "pii" && redactPII {
			piiCount++
		}
		if threat.Type == "secret" && redactSecrets {
			secretCount++
		}
	}

	if piiCount > 0 {
		parts = append(parts, strings.TrimSpace(piiCount_plural(piiCount)))
	}
	if secretCount > 0 {
		parts = append(parts, strings.TrimSpace(secretCount_plural(secretCount)))
	}

	if len(parts) == 0 {
		return "nothing redacted"
	}

	return "redacted: " + strings.Join(parts, ", ")
}

func piiCount_plural(n int) string {
	if n == 1 {
		return "1 PII finding"
	}
	return fmt.Sprintf("%d PII findings", n)
}

func secretCount_plural(n int) string {
	if n == 1 {
		return "1 secret"
	}
	return fmt.Sprintf("%d secrets", n)
}
