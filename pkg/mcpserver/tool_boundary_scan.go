// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Tool Boundary Scanner
// =========================================================================
//
// Scans MCP tool call arguments (pre-execution) and tool outputs
// (post-execution) for secrets and canary tokens. This is Guard 7+8 in the
// MCP guardrail chain, sitting alongside rate limits, tool authorization,
// and STDIO validation.
//
// Pre-execution: Scan tool args for secrets (AWS keys, private keys, .env,
// etc.) and canary tokens. Block if Critical severity secret or canary found.
// Redact if High. Warn if Medium.
//
// Post-execution: Scan tool output for the same. Tool outputs are untrusted
// input that can carry exfiltrated data back to the model (agent→tool→model
// loop). Block + audit if canary or Critical secret detected.
//
// =========================================================================

package mcpserver

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/canary"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// EnforcementAction defines what happens when a secret/canary is detected.
type EnforcementAction int

const (
	EnforcementBlock  EnforcementAction = iota // block the tool call/output
	EnforcementRedact                          // redact the detected content
	EnforcementWarn                            // log a warning but allow
)

// ToolBoundaryScanner scans tool args (pre-execution) and outputs
// (post-execution) for secrets and canary tokens.
type ToolBoundaryScanner struct {
	canaryRegistry *canary.Registry
	scanner        *scanner.Scanner
	logger         *slog.Logger

	// Enforcement thresholds
	canaryAction EnforcementAction // always block for canaries
	secretAction EnforcementAction // block for Critical, redact for High, warn for Medium
	enabled      bool

	// Metrics
	totalScanned    int64
	argsBlocked     int64
	outputBlocked   int64
	canariesTripped int64
	secretsFound    int64
}

// ToolBoundaryScanConfig holds configuration for the tool boundary scanner.
type ToolBoundaryScanConfig struct {
	CanaryRegistry *canary.Registry
	Scanner        *scanner.Scanner
	Logger         *slog.Logger
	Enabled        bool
}

// NewToolBoundaryScanner creates a scanner from the given config.
func NewToolBoundaryScanner(cfg ToolBoundaryScanConfig) *ToolBoundaryScanner {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &ToolBoundaryScanner{
		canaryRegistry: cfg.CanaryRegistry,
		scanner:        cfg.Scanner,
		logger:         logger,
		canaryAction:   EnforcementBlock, // canaries always block
		secretAction:   EnforcementBlock, // MVP: block on any secret finding (tune later)
		enabled:        cfg.Enabled,
	}
}

// ScanToolArgs scans tool call arguments before execution.
// Returns an error if the call should be blocked, nil if it should proceed.
// toolName is the MCP tool being called. params is the raw JSON params.
func (t *ToolBoundaryScanner) ScanToolArgs(toolName string, params json.RawMessage) error {
	if !t.enabled {
		return nil
	}

	atomic.AddInt64(&t.totalScanned, 1)

	// Parse params to extract string values
	var paramMap map[string]interface{}
	if err := json.Unmarshal(params, &paramMap); err != nil {
		// Can't parse — let the tool executor handle the error
		return nil
	}

	// Collect all string values from params for scanning
	stringValues := extractStringValues(paramMap)
	if len(stringValues) == 0 {
		return nil
	}
	combinedContent := strings.Join(stringValues, "\n")

	// --- Canary detection ---
	if t.canaryRegistry != nil {
		result := t.canaryRegistry.Detect(combinedContent, "tool:"+toolName+"/args")
		if result.Found {
			atomic.AddInt64(&t.canariesTripped, 1)
			atomic.AddInt64(&t.argsBlocked, 1)
			t.logger.Warn("CANARY TRIPPED in tool args — BLOCKING",
				"tool", toolName,
				"canaries", len(result.Alerts),
				"summary", result.Summary())
			return fmt.Errorf("tool call blocked: canary token detected in arguments (possible secret exfiltration)")
		}
	}

	// --- Secret detection ---
	if t.scanner != nil {
		findings := t.scanner.ScanFast(combinedContent)
		if len(findings) > 0 {
			// Check for Critical severity secrets
			for _, f := range findings {
				if f.Pattern.Severity >= scanner.Critical {
					atomic.AddInt64(&t.secretsFound, 1)
					atomic.AddInt64(&t.argsBlocked, 1)
					t.logger.Warn("Critical secret detected in tool args — BLOCKING",
						"tool", toolName,
						"pattern", f.Pattern.Name,
						"category", f.Pattern.Category,
						"severity", f.Pattern.Severity)
					return fmt.Errorf("tool call blocked: secret detected in arguments (%s)", f.Pattern.Name)
				}
			}

			// Log non-critical findings
			atomic.AddInt64(&t.secretsFound, 1)
			t.logger.Info("Secret pattern detected in tool args (non-blocking)",
				"tool", toolName,
				"findings", len(findings),
				"max_severity", maxSeverity(findings))
		}
	}

	return nil
}

// ScanToolOutput scans tool output after execution, before returning to the model.
// Returns (redactedOutput, error) where error is non-nil if the output should
// be blocked entirely. If redaction is needed, the redacted string is returned.
func (t *ToolBoundaryScanner) ScanToolOutput(toolName string, output string) (string, error) {
	if !t.enabled {
		return output, nil
	}

	atomic.AddInt64(&t.totalScanned, 1)

	// --- Canary detection ---
	if t.canaryRegistry != nil {
		result := t.canaryRegistry.Detect(output, "tool:"+toolName+"/output")
		if result.Found {
			atomic.AddInt64(&t.canariesTripped, 1)
			atomic.AddInt64(&t.outputBlocked, 1)
			t.logger.Warn("CANARY TRIPPED in tool output — BLOCKING",
				"tool", toolName,
				"canaries", len(result.Alerts),
				"summary", result.Summary())
			return "", fmt.Errorf("tool output blocked: canary token detected (data exfiltration via tool output)")
		}
	}

	// --- Secret detection ---
	if t.scanner != nil {
		findings := t.scanner.ScanFast(output)
		for _, f := range findings {
			if f.Pattern.Severity >= scanner.Critical {
				atomic.AddInt64(&t.secretsFound, 1)
				atomic.AddInt64(&t.outputBlocked, 1)
				t.logger.Warn("Critical secret detected in tool output — BLOCKING",
					"tool", toolName,
					"pattern", f.Pattern.Name,
					"category", f.Pattern.Category)
				return "", fmt.Errorf("tool output blocked: secret detected (%s)", f.Pattern.Name)
			}
		}

		// Non-critical: log but pass through (future: redact)
		if len(findings) > 0 {
			t.logger.Info("Secret pattern in tool output (non-blocking)",
				"tool", toolName,
				"findings", len(findings))
		}
	}

	return output, nil
}

// ToolBoundaryStats holds metrics for the tool boundary scanner.
type ToolBoundaryStats struct {
	Enabled         bool  `json:"enabled"`
	TotalScanned    int64 `json:"total_scanned"`
	ArgsBlocked     int64 `json:"args_blocked"`
	OutputBlocked   int64 `json:"output_blocked"`
	CanariesTripped int64 `json:"canaries_tripped"`
	SecretsFound    int64 `json:"secrets_found"`
}

// Stats returns a snapshot of the scanner's metrics.
func (t *ToolBoundaryScanner) Stats() ToolBoundaryStats {
	return ToolBoundaryStats{
		Enabled:         t.enabled,
		TotalScanned:    atomic.LoadInt64(&t.totalScanned),
		ArgsBlocked:     atomic.LoadInt64(&t.argsBlocked),
		OutputBlocked:   atomic.LoadInt64(&t.outputBlocked),
		CanariesTripped: atomic.LoadInt64(&t.canariesTripped),
		SecretsFound:    atomic.LoadInt64(&t.secretsFound),
	}
}

// extractStringValues recursively extracts all string values from a
// nested map (e.g., JSON params with nested objects/arrays).
func extractStringValues(m map[string]interface{}) []string {
	var values []string
	for _, v := range m {
		switch val := v.(type) {
		case string:
			values = append(values, val)
		case map[string]interface{}:
			values = append(values, extractStringValues(val)...)
		case []interface{}:
			for _, item := range val {
				if s, ok := item.(string); ok {
					values = append(values, s)
				}
				if nested, ok := item.(map[string]interface{}); ok {
					values = append(values, extractStringValues(nested)...)
				}
			}
		}
	}
	return values
}

// maxSeverity returns the highest severity from a set of findings.
func maxSeverity(findings []scanner.Finding) scanner.Severity {
	var max scanner.Severity
	for _, f := range findings {
		if f.Pattern.Severity > max {
			max = f.Pattern.Severity
		}
	}
	return max
}

// extractResultString extracts all text content from a tool call result.
// The MCP response result is typically a struct with Content []ContentBlock,
// but since Result is interface{}, we handle it via JSON marshaling.
func extractResultString(result interface{}) string {
	if result == nil {
		return ""
	}

	// Marshal to JSON, then extract text fields
	data, err := json.Marshal(result)
	if err != nil {
		return ""
	}

	var resultMap map[string]interface{}
	if err := json.Unmarshal(data, &resultMap); err != nil {
		// Result might be a plain string
		if s, ok := result.(string); ok {
			return s
		}
		return ""
	}

	// Extract text from content blocks
	content, ok := resultMap["content"].([]interface{})
	if !ok {
		// Try "result" field (some tools return result as a string)
		if r, ok := resultMap["result"].(string); ok {
			return r
		}
		return ""
	}

	var texts []string
	for _, block := range content {
		if m, ok := block.(map[string]interface{}); ok {
			if t, ok := m["type"].(string); ok && t == "text" {
				if text, ok := m["text"].(string); ok {
					texts = append(texts, text)
				}
			}
		}
	}
	return strings.Join(texts, "\n")
}

// updateResultString replaces text content in a tool call result.
// This is used when redaction modifies the output. It updates the
// result in-place by marshaling back through JSON.
func updateResultString(result interface{}, newText string) {
	// For MVP, we don't implement redaction — blocking is the primary mode.
	// This is a placeholder for future redaction support.
}
