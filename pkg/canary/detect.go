// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Canary Token Detection
// =========================================================================
//
// Detection scans content for any registered canary token. This is a
// deterministic string match — no regex, no ML, no scoring.
//
// A canary token is a 32-char hex string. For small registries (<10,000
// canaries), linear scan with strings.Contains is O(n*k) where k is the
// number of canaries, which is fast enough for real-time tool call scanning.
//
// For larger deployments, an Aho-Corasick automaton could be built from
// all tokens, but that's a future optimization.
//
// =========================================================================

package canary

import (
	"strings"
	"time"
)

// DetectResult holds the result of scanning content for canary tokens.
type DetectResult struct {
	Found   bool          // true if at least one canary was detected
	Alerts  []CanaryAlert // alerts for each detected canary
	Scanned int           // number of canaries checked
}

// Detect scans content for any registered canary tokens.
// source describes where the content came from (e.g., "tool:read_file",
// "response", "egress:POST https://pastebin.com").
func (r *Registry) Detect(content string, source string) DetectResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := DetectResult{
		Scanned: len(r.tokenIndex),
	}

	if len(content) == 0 || len(r.tokenIndex) == 0 {
		return result
	}

	for token, canaryID := range r.tokenIndex {
		idx := strings.Index(content, token)
		if idx == -1 {
			continue
		}

		// Found a canary — build the alert with redacted context
		c := r.canaries[canaryID]
		alert := CanaryAlert{
			CanaryID:  canaryID,
			Type:      c.Type,
			Source:    source,
			Timestamp: time.Now(),
		}

		// Extract context around the match (redacted — token replaced with ***)
		ctxStart := idx - 50
		if ctxStart < 0 {
			ctxStart = 0
		}
		ctxEnd := idx + len(token) + 50
		if ctxEnd > len(content) {
			ctxEnd = len(content)
		}
		context := content[ctxStart:ctxEnd]
		alert.Content = strings.Replace(context, token, "***CANARY***", 1)

		result.Alerts = append(result.Alerts, alert)
		result.Found = true
	}

	return result
}

// DetectInArgs is a convenience method for scanning tool call arguments.
// It checks each argument value for canary tokens.
// args is a map of argument name to stringified value.
func (r *Registry) DetectInArgs(args map[string]string, toolName string) DetectResult {
	source := "tool:" + toolName + "/args"
	var values []string
	for _, v := range args {
		values = append(values, v)
	}
	combined := strings.Join(values, "\n")
	return r.Detect(combined, source)
}

// DetectInOutput is a convenience method for scanning tool output.
func (r *Registry) DetectInOutput(output string, toolName string) DetectResult {
	source := "tool:" + toolName + "/output"
	return r.Detect(output, source)
}

// DetectInResponse is a convenience method for scanning AI response content.
func (r *Registry) DetectInResponse(response string) DetectResult {
	source := "response"
	return r.Detect(response, source)
}

// ShouldBlock returns true if any canary was detected, indicating the
// content should be blocked from proceeding.
func (d DetectResult) ShouldBlock() bool {
	return d.Found
}

// Summary returns a human-readable summary of the detection result.
func (d DetectResult) Summary() string {
	if !d.Found {
		return "no canaries detected"
	}
	var parts []string
	for _, a := range d.Alerts {
		parts = append(parts, string(a.Type)+":"+a.CanaryID[:8])
	}
	return "CANARY TRIPPED: " + strings.Join(parts, ", ")
}
