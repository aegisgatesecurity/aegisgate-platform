// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Tool Code Scanner
//
// Scans MCP tool handler source code for dangerous functions, prompt
// injection, hardcoded credentials, XSS, PII, and other security issues.
// This extends the tool description screening (ToolDescriptionScanner) to
// also screen the actual implementation code, not just the metadata.
//
// Whereas ToolDescriptionScanner checks tool name/description/input schema
// at registration time, ToolCodeScanner checks the raw source code of the
// tool handler itself — catching dangerous functions (eval, exec, os.system),
// hardcoded secrets, prompt injection embedded in code strings, and more.
//
// Uses Platform's existing scannerdetectors patterns (same pattern pool as
// the tool description scanner). Zero external dependencies.
//
// Integration point: can be called during tool registration if source code
// is available, or as a separate audit step.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

package mcpserver

import (
	"fmt"
	"log/slog"
	"strings"
)

// ToolCodeFinding represents a security issue found in tool source code.
type ToolCodeFinding struct {
	ToolName   string `json:"tool_name"`
	RuleName   string `json:"rule_name"`
	Category   string `json:"category"`
	Severity   string `json:"severity"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

// ToolCodeScanResult contains the results of scanning a tool's source code.
type ToolCodeScanResult struct {
	ToolName string            `json:"tool_name"`
	Passed   bool              `json:"passed"`
	Findings []ToolCodeFinding `json:"findings,omitempty"`
}

// ScanToolCode scans the source code of an MCP tool handler for security issues.
// sourceCode is the raw Go (or other language) source of the tool handler.
// toolName is the name of the tool being scanned.
// scanner is a ToolDescriptionScanner whose compiled patterns are reused.
//
// This function uses the scanner's existing patterns (prompt injection,
// dangerous functions, secrets, PII, XSS, compliance) to detect issues in
// the implementation code itself — not just the description.
//
// Returns a ToolCodeScanResult with all findings at or above high severity.
func ScanToolCode(scanner *ToolDescriptionScanner, toolName, sourceCode string) *ToolCodeScanResult {
	result := &ToolCodeScanResult{
		ToolName: toolName,
		Passed:   true,
	}

	if scanner == nil {
		return result
	}

	if sourceCode == "" {
		return result
	}

	// Run all compiled patterns against the source code
	allPatterns := scanner.allPatterns()
	for _, p := range allPatterns {
		// Only flag high/critical severity — same filter as description scanning
		if p.severity != "critical" && p.severity != "high" {
			continue
		}

		// FindStringIndex returns [start, end] byte offsets
		loc := p.regex.FindStringIndex(sourceCode)
		if loc == nil {
			continue
		}

		line, col := positionToLineCol(sourceCode, loc[0])

		// Extract the matched text for the message context (truncate for safety)
		matchedText := sourceCode[loc[0]:loc[1]]
		if len(matchedText) > 80 {
			matchedText = matchedText[:77] + "..."
		}

		finding := ToolCodeFinding{
			ToolName:   toolName,
			RuleName:   p.name,
			Category:   p.category,
			Severity:   p.severity,
			Line:       line,
			Column:     col,
			Message:    fmt.Sprintf("%s (matched: %q)", p.description, matchedText),
			Suggestion: getCodeScanSuggestion(p.category),
		}
		result.Findings = append(result.Findings, finding)
	}

	if len(result.Findings) > 0 {
		result.Passed = false
		lineCount := strings.Count(sourceCode, "\n") + 1
		slog.Warn("tool code scan failed",
			"tool", toolName,
			"findings", len(result.Findings),
			"lines_scanned", lineCount,
		)
	}

	return result
}

// positionToLineCol converts a byte offset into a 1-based line and column.
func positionToLineCol(s string, pos int) (line, col int) {
	line = 1
	col = 1
	for i := 0; i < pos && i < len(s); i++ {
		if s[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return
}

// ScanToolCodeBatch scans multiple tool source files in a single call.
// Returns a slice of ToolCodeScanResult, one per tool.
func ScanToolCodeBatch(scanner *ToolDescriptionScanner, tools map[string]string) []*ToolCodeScanResult {
	results := make([]*ToolCodeScanResult, 0, len(tools))
	for name, source := range tools {
		results = append(results, ScanToolCode(scanner, name, source))
	}
	return results
}

// ScanToolCodeFile reads a file and scans its contents.
// This is a convenience function for scanning tool handler files on disk.
// The readFile function is injected for testability.
func ScanToolCodeFile(scanner *ToolDescriptionScanner, toolName string, readFile func(string) (string, error), filePath string) (*ToolCodeScanResult, error) {
	source, err := readFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read tool source file %s: %w", filePath, err)
	}
	return ScanToolCode(scanner, toolName, source), nil
}

// HasCriticalFindings returns true if any finding is critical severity.
func (r *ToolCodeScanResult) HasCriticalFindings() bool {
	for _, f := range r.Findings {
		if f.Severity == "critical" {
			return true
		}
	}
	return false
}

// HasDangerousFunctions returns true if any finding is in the dangerous-function category.
func (r *ToolCodeScanResult) HasDangerousFunctions() bool {
	for _, f := range r.Findings {
		if f.Category == "dangerous-function" {
			return true
		}
	}
	return false
}

// Summary returns a human-readable summary of the scan results.
func (r *ToolCodeScanResult) Summary() string {
	if r.Passed {
		return fmt.Sprintf("tool %q: passed (no high-severity findings)", r.ToolName)
	}
	critical := 0
	high := 0
	for _, f := range r.Findings {
		if f.Severity == "critical" {
			critical++
		} else if f.Severity == "high" {
			high++
		}
	}
	return fmt.Sprintf("tool %q: FAILED (%d critical, %d high, %d total findings)",
		r.ToolName, critical, high, len(r.Findings))
}

// getCodeScanSuggestion returns a remediation suggestion for a given category.
func getCodeScanSuggestion(category string) string {
	switch category {
	case "dangerous-function":
		return "Avoid eval/exec/system calls. Use safe alternatives or sandboxed execution."
	case "prompt-leakage":
		return "Remove prompt injection patterns from tool code. Tools should not contain instructions for the LLM."
	case "rag-attack":
		return "Remove RAG manipulation patterns from tool code. Tools should not attempt to poison retrieval systems."
	case "path-traversal":
		return "Sanitize file paths in tool code. Use filepath.Clean and validate against a base directory."
	case "secrets":
		return "Do not hardcode credentials in tool source. Use environment variables or a secrets manager."
	case "xss":
		return "Sanitize output to prevent XSS. Use proper HTML escaping."
	case "pii":
		return "Do not expose PII in tool code. Implement data minimization."
	case "compliance":
		return "Review for compliance violations. Ensure regulatory requirements are met."
	default:
		return "Review the finding and remediate according to your security policy."
	}
}
