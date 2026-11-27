// SPDX-License-Identifier: Apache-2.0
//
// ToolPoisoningError — typed error for blocked tool registrations.
// Ported from standalone aegisgate-mcp types.go (2026-11-27, MCP
// residual set): callers of registerTool can distinguish "blocked by
// security screening" (poisoned tool definition) from a successful
// registration, and report it to the audit log as a distinct cause.

package mcpserver

import "fmt"

// ToolPoisoningError describes a tool poisoning detection result at
// registration time: the tool's description or inputSchema contained
// malicious patterns (prompt injection, exfiltration, hidden
// instructions) and was rejected before entering the registry.
type ToolPoisoningError struct {
	ToolName string
	Reason   string
	RuleIDs  []string
}

// Error implements the error interface.
func (e *ToolPoisoningError) Error() string {
	return fmt.Sprintf("tool poisoning detected for %q: %s (rules: %v)", e.ToolName, e.Reason, e.RuleIDs)
}
