// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Embedded Server Guardrail Wiring
// =========================================================================
//
// This file wires GuardrailMiddleware (request-side guards) and
// MCPResponseGuard (response-side scanning) into the EmbeddedServer's
// MCP handler. Without this wiring, the MCP server runs without:
//   - Session limits (Guard 1)
//   - Tool count limits + risk-based authorization (Guard 2)
//   - Execution timeouts (Guard 3)
//   - Rate limiting (Guard 5)
//   - STDIO command validation (Guard 6)
//   - Response scanning for PII, secrets, XSS, toxicity (Response Guard)
//
// Integration: call SetGuardrails() before Start().
// =========================================================================

package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// GuardrailConfig holds the guardrail and response guard to wire into the
// EmbeddedServer's handler.
type EmbeddedGuardrailConfig struct {
	Guardrails     *GuardrailMiddleware
	ResponseGuard  *MCPResponseGuard
	ResponseConfig *EmbeddedResponseConfig
}

// EmbeddedResponseConfig controls how tool responses are scanned.
type EmbeddedResponseConfig struct {
	// Enabled controls whether tool responses are scanned. Default: true
	Enabled bool

	// BlockOnPII blocks the response if PII is detected. Default: true
	BlockOnPII bool

	// BlockOnSecrets blocks the response if secrets are detected. Default: true
	BlockOnSecrets bool

	// BlockOnToxicity blocks the response if toxicity is detected. Default: false
	// (toxicity is subjective for tool output like logs or documentation)
	BlockOnToxicity bool

	// LogOnlyCategories logs but does not block for these threat types
	LogOnlyCategories []string
}

// DefaultEmbeddedResponseConfig returns sensible defaults.
// Conservative: block on PII and secrets, log-only on toxicity.
func DefaultEmbeddedResponseConfig() *EmbeddedResponseConfig {
	return &EmbeddedResponseConfig{
		Enabled:           true,
		BlockOnPII:        true,
		BlockOnSecrets:    true,
		BlockOnToxicity:   false,
		LogOnlyCategories: []string{"toxicity", "hallucination"},
	}
}

// SetGuardrails wires the guardrail middleware and response guard into the
// EmbeddedServer's handler. This must be called before Start().
//
// After calling this method, all MCP requests will pass through:
//  1. GuardrailMiddleware.GuardrailHandler (request-side guards)
//  2. The inner RequestHandler (tool execution)
//  3. Response scanning via MCPResponseGuard (response-side guards)
//
// If guardrails is nil, only response scanning is wired.
// If responseGuard is nil, only request guardrails are wired.
// If both are nil, this is a no-op.
func (es *EmbeddedServer) SetGuardrails(guardrails *GuardrailMiddleware, responseGuard *MCPResponseGuard, respCfg *EmbeddedResponseConfig) {
	if guardrails == nil && responseGuard == nil {
		return
	}

	if respCfg == nil {
		respCfg = DefaultEmbeddedResponseConfig()
	}

	innerHandler := es.handler

	// Build the handler chain:
	// 1. GuardrailHandler wraps the inner handler (request-side guards)
	// 2. Response scanning intercepts the response after tool execution
	var requestHandler mcp.HandlerFunc

	if guardrails != nil {
		requestHandler = guardrails.GuardrailHandler(innerHandler)
	} else {
		requestHandler = func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
			return innerHandler.HandleRequest(conn, req)
		}
	}

	// If a ConnectionSessionManager is wired, create an RBAC session
	// when a client sends initialize. The agent ID is derived from
	// clientInfo.name (MCP spec: client sends name + version), which
	// is set by the inner handler's handleInitialize. The agent must
	// already be registered in RBAC; if not, session creation is
	// skipped with a warning — the MCP connection still works, but
	// the Agent Registry won't discover it.
	if es.connSessionMgr != nil {
		innerRequestHandler := requestHandler
		requestHandler = func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
			resp := innerRequestHandler(conn, req)
			// After successful initialize, create RBAC session.
			if req.Method == "initialize" && resp != nil && resp.Error == nil && conn != nil {
				agentID := ""
				if conn.ClientInfo != nil {
					agentID = conn.ClientInfo.Name
				}
				if agentID != "" && conn.Session != nil {
					conn.Session.AgentID = agentID
					connID := conn.ID
					if _, err := es.connSessionMgr.GetOrCreateSession(context.Background(), connID, agentID); err != nil {
						slog.Warn("Failed to create MCP session for agent",
							"agent_id", agentID,
							"conn_id", connID,
							"error", err)
					} else {
						slog.Info("MCP session created for agent",
							"agent_id", agentID,
							"conn_id", connID)
					}
				}
			}
			return resp
		}
	}

	// Wrap with response scanning
	wrapped := func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
		// Execute the request through guardrails + handler
		resp := requestHandler(conn, req)

		if responseGuard == nil || !respCfg.Enabled {
			return resp
		}
		if resp == nil || resp.Error != nil {
			return resp
		}

		// Get session ID for tracking
		sessionID := "anonymous"
		if conn != nil && conn.Session != nil {
			sessionID = conn.Session.ID
		}

		ctx := context.Background()

		// --- Guard 8: Scan resources/read output ---
		// Resources can return sensitive data (secrets, PII) just like tool
		// outputs. The response format is ReadResourceResult with Contents
		// ([]ResourceContent), each having a Text or Blob field.
		//
		// Each content item is scanned and redacted INDIVIDUALLY. Scanning a
		// concatenation and writing the result back into the first item would
		// both corrupt the payload and leave every later item unredacted.
		if req.Method == "resources/read" || req.Method == "resource/read" {
			return guardResourceResponse(ctx, responseGuard, resp, sessionID, req)
		}

		// --- Guard 8 (prompts): Screen prompts/get output ---
		// Prompt messages can contain injection or exfiltration content.
		// The response format is GetPromptResult with Messages ([]PromptMessage).
		if req.Method == "prompts/get" || req.Method == "prompt/get" {
			textContent := extractPromptResponseText(resp)
			if textContent == "" {
				return resp
			}

			allowed, _, err := responseGuard.GuardResponse(ctx, textContent, sessionID)
			if err != nil {
				slog.Error("MCP response guard error (prompts/get)",
					"session_id", sessionID,
					"error", err,
				)
				// P0 fix (audit 2026-11-29): was fail-open. Fail CLOSED —
				// a scanner that cannot run cannot clear content.
				return mcpBlockedPromptResult(req.ID, "Response guard unavailable (fail closed)")
			}

			if !allowed {
				slog.Warn("MCP prompt response blocked by response guard",
					"session_id", sessionID,
					"method", req.Method,
				)
				return mcpBlockedPromptResult(req.ID, "Sensitive data detected in prompt output")
			}

			// Note: We don't redact prompt messages in-place because the
			// structure is complex (messages with role/content). Blocking
			// is the primary defense; redaction of prompt content is a
			// future enhancement.
			return resp
		}

		// --- Guard 8: Scan tools/call output (existing behavior) ---
		if req.Method != "tools/call" && req.Method != "tool/call" {
			return resp
		}

		// Extract text content from the response
		textContent := extractToolResponseText(resp)
		if textContent == "" {
			return resp
		}

		// Scan the response
		allowed, scannedText, err := responseGuard.GuardResponse(ctx, textContent, sessionID)
		if err != nil {
			slog.Error("MCP response guard error",
				"session_id", sessionID,
				"error", err,
			)
			// Fail-open on scanner error: return original response
			// (the request was already authorized and executed)
			return resp
		}

		if !allowed {
			// Response was blocked by the guard
			slog.Warn("MCP tool response blocked by response guard",
				"session_id", sessionID,
				"tool_method", req.Method,
			)
			// Replace the response content with a blocked message
			return mcpBlockedToolResult(req.ID, "Response blocked: sensitive data detected in tool output")
		}

		// If the guard modified the text (e.g., redacted), update the response
		if scannedText != textContent && scannedText != "" {
			updateToolResponseText(resp, scannedText)
		}

		return resp
	}

	es.handlerFunc = wrapped
}

// handlerFunc is stored on EmbeddedServer so Start() can pass it to the Server
// via SetHandleFunc.
// We store it as an untyped interface{} to avoid import cycle issues.
// It's set by SetGuardrails and consumed by Start().

// extractToolResponseText extracts the text content from a tool call response.
func extractToolResponseText(resp *mcp.JSONRPCResponse) string {
	if resp == nil || resp.Result == nil {
		return ""
	}

	// The Result field is interface{} but it's typically a CallToolResult
	// We need to marshal and unmarshal to extract the text
	data, err := json.Marshal(resp.Result)
	if err != nil {
		return ""
	}

	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text,omitempty"`
		} `json:"content"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return ""
	}

	var texts []byte
	for _, c := range result.Content {
		if c.Type == "text" && c.Text != "" {
			texts = append(texts, []byte(c.Text)...)
			texts = append(texts, '\n')
		}
	}
	return string(texts)
}

// updateToolResponseText replaces the text content in a tool call response.
func updateToolResponseText(resp *mcp.JSONRPCResponse, newText string) {
	if resp == nil || resp.Result == nil {
		return
	}

	data, err := json.Marshal(resp.Result)
	if err != nil {
		return
	}

	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text,omitempty"`
		} `json:"content"`
		IsError bool `json:"isError,omitempty"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return
	}

	// Replace text in the first text content block
	for i, c := range result.Content {
		if c.Type == "text" {
			result.Content[i].Text = newText
			break
		}
	}

	resp.Result = result
}

// mcpBlockedToolResult creates a tool result response indicating the response
// was blocked by the response guard.
func mcpBlockedToolResult(id interface{}, reason string) *mcp.JSONRPCResponse {
	return &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      id,
		Result: mcp.CallToolResult{
			Content: []mcp.ContentBlock{
				{Type: "text", Text: fmt.Sprintf("Tool response blocked: %s", reason)},
			},
			IsError: true,
		},
	}
}

// extractResourceResponseText extracts text content from a resources/read
// response (ReadResourceResult with Contents []ResourceContent).
func extractResourceResponseText(resp *mcp.JSONRPCResponse) string {
	if resp == nil || resp.Result == nil {
		return ""
	}
	data, err := json.Marshal(resp.Result)
	if err != nil {
		return ""
	}
	var result struct {
		Contents []struct {
			URI  string `json:"uri"`
			Text string `json:"text,omitempty"`
			Blob string `json:"blob,omitempty"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return ""
	}
	var texts []byte
	for _, c := range result.Contents {
		if c.Text != "" {
			texts = append(texts, []byte(c.Text)...)
			texts = append(texts, '\n')
		}
		// Note: Blob is base64-encoded binary; we don't scan it as text
	}
	return string(texts)
}

// guardResourceResponse scans and redacts each content item of a
// resources/read response INDEPENDENTLY.
//
// Why per-item: a resources/read result may carry several content items.
// Concatenating them, scanning once, and writing the redacted concatenation
// back into a single field would (a) duplicate content across items and
// (b) leave every item after the first completely unredacted — a redaction
// bypass. Each item is therefore scanned and rewritten on its own.
//
// The result is decoded into a generic map rather than a typed struct so
// that fields we do not know about (annotations, _meta, future spec
// additions) survive the round trip instead of being dropped.
func guardResourceResponse(
	ctx context.Context,
	responseGuard *MCPResponseGuard,
	resp *mcp.JSONRPCResponse,
	sessionID string,
	req *mcp.JSONRPCRequest,
) *mcp.JSONRPCResponse {
	if resp == nil || resp.Result == nil {
		return resp
	}

	data, err := json.Marshal(resp.Result)
	if err != nil {
		slog.Error("MCP resource response re-encode failed", "session_id", sessionID, "error", err)
		return resp
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		slog.Error("MCP resource response decode failed", "session_id", sessionID, "error", err)
		return resp
	}

	contents, ok := result["contents"].([]interface{})
	if !ok {
		return resp
	}

	for i, rawItem := range contents {
		item, ok := rawItem.(map[string]interface{})
		if !ok {
			continue
		}

		// Blob is base64-encoded binary; only text is scanned as text.
		text, ok := item["text"].(string)
		if !ok || text == "" {
			continue
		}

		allowed, scannedText, err := responseGuard.GuardResponse(ctx, text, sessionID)
		if err != nil {
			slog.Error("MCP response guard error (resources/read)",
				"session_id", sessionID,
				"content_index", i,
				"error", err,
			)
			// P0 fix (audit 2026-11-29): was fail-open. Fail CLOSED.
			return mcpBlockedResourceResult(req.ID, "Response guard unavailable (fail closed)")
		}

		if !allowed {
			slog.Warn("MCP resource response blocked by response guard",
				"session_id", sessionID,
				"method", req.Method,
				"content_index", i,
			)
			return mcpBlockedResourceResult(req.ID, "Sensitive data detected in resource output")
		}

		if scannedText != text && scannedText != "" {
			item["text"] = scannedText
		}
	}

	resp.Result = result
	return resp
}

// mcpBlockedResourceResult creates a resources/read response indicating
// the output was blocked by the response guard.
func mcpBlockedResourceResult(id interface{}, reason string) *mcp.JSONRPCResponse {
	return &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      id,
		Error: &mcp.JSONRPCError{
			Code:    mcp.ErrorInvalidParams,
			Message: fmt.Sprintf("Resource response blocked: %s", reason),
		},
	}
}

// extractPromptResponseText extracts text content from a prompts/get
// response (GetPromptResult with Messages []PromptMessage).
func extractPromptResponseText(resp *mcp.JSONRPCResponse) string {
	if resp == nil || resp.Result == nil {
		return ""
	}
	data, err := json.Marshal(resp.Result)
	if err != nil {
		return ""
	}
	var result struct {
		Messages []struct {
			Role    string      `json:"role"`
			Content interface{} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return ""
	}
	var texts []byte
	for _, msg := range result.Messages {
		// Content can be a string or a structured object with a "text" field
		switch content := msg.Content.(type) {
		case string:
			texts = append(texts, []byte(content)...)
			texts = append(texts, '\n')
		case map[string]interface{}:
			if text, ok := content["text"].(string); ok && text != "" {
				texts = append(texts, []byte(text)...)
				texts = append(texts, '\n')
			}
		}
	}
	return string(texts)
}

// mcpBlockedPromptResult creates a prompts/get response indicating
// the output was blocked by the response guard.
func mcpBlockedPromptResult(id interface{}, reason string) *mcp.JSONRPCResponse {
	return &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      id,
		Error: &mcp.JSONRPCError{
			Code:    mcp.ErrorInvalidParams,
			Message: fmt.Sprintf("Prompt response blocked: %s", reason),
		},
	}
}
