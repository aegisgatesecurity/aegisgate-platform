// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security

// =========================================================================
//
// Package mcp - AegisGuard MCP Protocol Handler
// Handles MCP protocol requests with RBAC integration
// =========================================================================

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
)

// RequestHandler handles MCP protocol requests
type RequestHandler struct {
	Authorizer  ToolAuthorizer
	AuditLogger AuditLoggerImpl
	SessionMgr  SessionManager
	Registry    *ToolRegistry

	// ResourceReg manages MCP resources (resources/list, resources/read,
	// resources/subscribe). MCP Spec 2025-06-18.
	ResourceReg *ResourceRegistry

	// PromptReg manages MCP prompts (prompts/list, prompts/get).
	// MCP Spec 2025-06-18.
	PromptReg *PromptRegistry

	// NotifyCallback is called when the server needs to push a
	// broadcast notification to connected clients (e.g. tools/list_changed).
	// If nil, notifications are silently dropped.
	NotifyCallback NotificationCallback

	// SessionNotifyCallback delivers a notification to ONE session. It is
	// used for session-scoped notifications such as
	// notifications/resources/updated, which must not be broadcast: a
	// subscription in one session says nothing about any other session.
	// The transport sets this; if nil, such notifications fall back to the
	// broadcast callback.
	SessionNotifyCallback SessionNotifyCallback

	// ElicitationCallback is called when a tool handler needs to request
	// information from the client via elicitation/create. If nil,
	// ElicitInput returns an error.
	ElicitationCallback ElicitationCallback

	// Subscriptions tracks which sessions are subscribed to which
	// resource URIs. Key: session ID → set of URIs.
	subscriptions map[string]map[string]bool
	subMu         sync.RWMutex
}

// AuditLoggerImpl is the interface for audit logging
type AuditLoggerImpl interface {
	Log(ctx context.Context, entry *AuditEntry) error
}

// NewRequestHandler creates a new request handler
func NewRequestHandler(authorizer ToolAuthorizer, auditLogger AuditLoggerImpl, sessionMgr SessionManager) *RequestHandler {
	return &RequestHandler{
		Authorizer:    authorizer,
		AuditLogger:   auditLogger,
		SessionMgr:    sessionMgr,
		Registry:      NewToolRegistry(),
		ResourceReg:   NewResourceRegistry(),
		PromptReg:     NewPromptRegistry(),
		subscriptions: make(map[string]map[string]bool),
	}
}

// HandleRequest handles an MCP JSON-RPC request
func (h *RequestHandler) HandleRequest(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
	ctx := context.Background()

	switch req.Method {
	case "initialize":
		return h.handleInitialize(ctx, req)
	case "tools/list", "tool/list":
		return h.handleListTools(ctx, req)
	case "tools/call", "tool/call":
		return h.handleCallTool(ctx, conn, req)
	case "resources/list", "resource/list":
		return h.handleListResources(ctx, req)
	case "resources/read", "resource/read":
		return h.handleReadResource(ctx, req)
	case "resources/templates/list", "resource/templates/list":
		return h.handleListResourceTemplates(req)
	case "resources/subscribe", "resource/subscribe":
		return h.handleSubscribe(conn, req)
	case "resources/unsubscribe", "resource/unsubscribe":
		return h.handleUnsubscribe(conn, req)
	case "prompts/list", "prompt/list":
		return h.handleListPrompts(ctx, req)
	case "prompts/get", "prompt/get":
		return h.handleGetPrompt(ctx, req)
	case "ping":
		return h.handlePing(req)
	default:
		return h.handleError(req.ID, ErrorMethodNotFound, "Method not found: "+req.Method)
	}
}

func (h *RequestHandler) handleInitialize(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	if h.AuditLogger != nil {
		h.AuditLogger.Log(ctx, &AuditEntry{Type: "initialize"})
	}
	return h.handleSuccess(req.ID, NewInitializeResult())
}

func (h *RequestHandler) handleListTools(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	names := h.Registry.ListTools()
	tools := make([]Tool, len(names))
	for i, name := range names {
		tools[i] = Tool{Name: name, Description: "Tool: " + name}
	}
	return h.handleSuccess(req.ID, ListToolsResult{Tools: tools})
}

func (h *RequestHandler) handleCallTool(ctx context.Context, conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
	toolName := ""
	toolParams := make(map[string]interface{})
	if req.Params != nil {
		var params map[string]interface{}
		if err := json.Unmarshal(req.Params, &params); err == nil {
			if n, ok := params["name"].(string); ok {
				toolName = n
			}
			if p, ok := params["arguments"].(map[string]interface{}); ok {
				toolParams = p
			}
		}
	}

	sessionID := "anonymous"
	agentID := ""
	if conn != nil && conn.Session != nil {
		sessionID = conn.Session.ID
		agentID = conn.Session.AgentID
	}

	// Authorize if we have an authorizer
	if h.Authorizer != nil {
		authz, err := h.Authorizer.Authorize(ctx, &AuthorizationCall{
			Name:       toolName,
			Parameters: toolParams,
			SessionID:  sessionID,
			AgentID:    agentID,
		})
		if err != nil {
			slog.Error("authorization error", "error", err)
			return h.handleToolResult(req.ID, "Authorization error", true)
		}
		if !authz.Allowed {
			if h.AuditLogger != nil {
				h.AuditLogger.Log(ctx, &AuditEntry{
					Type: "tool_denied", SessionID: sessionID, AgentID: agentID, ToolName: toolName, Error: authz.Reason,
				})
			}
			msg := "Tool call denied"
			if authz.Reason != "" {
				msg = msg + ": " + authz.Reason
			}
			return h.handleToolResult(req.ID, msg, true)
		}
	}

	// Get and execute handler
	handler, ok := h.Registry.GetHandler(toolName)
	if !ok {
		return h.handleToolResult(req.ID, "Tool not found: "+toolName, true)
	}

	result, err := handler(ctx, toolParams)
	if err != nil {
		if h.AuditLogger != nil {
			h.AuditLogger.Log(ctx, &AuditEntry{
				Type: "tool_error", SessionID: sessionID, AgentID: agentID, ToolName: toolName, Error: err.Error(),
			})
		}
		return h.handleToolResult(req.ID, err.Error(), true)
	}

	if h.AuditLogger != nil {
		h.AuditLogger.Log(ctx, &AuditEntry{
			Type: "tool_success", SessionID: sessionID, AgentID: agentID, ToolName: toolName,
		})
	}

	content := formatResult(result)
	return h.handleToolResult(req.ID, content, false)
}

func (h *RequestHandler) handleListResources(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	resources := h.ResourceReg.List()
	return h.handleSuccess(req.ID, ListResourcesResult{Resources: resources})
}

func (h *RequestHandler) handleReadResource(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	var params struct {
		URI string `json:"uri"`
	}
	if req.Params != nil {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return h.handleError(req.ID, ErrorInvalidParams, "invalid params: "+err.Error())
		}
	}
	if params.URI == "" {
		return h.handleError(req.ID, ErrorInvalidParams, "uri is required")
	}
	content, err := h.ResourceReg.Read(ctx, params.URI)
	if err != nil {
		return h.handleError(req.ID, ErrorInvalidParams, err.Error())
	}
	return h.handleSuccess(req.ID, ReadResourceResult{Contents: []ResourceContent{*content}})
}

func (h *RequestHandler) handleListResourceTemplates(req *JSONRPCRequest) *JSONRPCResponse {
	templates := h.ResourceReg.ListTemplates()
	return h.handleSuccess(req.ID, ListResourceTemplatesResult{
		ResourceTemplates: templates,
	})
}

func (h *RequestHandler) handleSubscribe(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return h.handleError(req.ID, ErrorInvalidParams, "invalid params: "+err.Error())
	}
	if params.URI == "" {
		return h.handleError(req.ID, ErrorInvalidParams, "uri is required")
	}
	// Verify the resource exists without executing its reader.
	if !h.ResourceReg.Exists(params.URI) {
		return h.handleError(req.ID, ErrorInvalidParams, "resource not found: "+params.URI)
	}
	sessionKey := sessionIDFromConn(conn)
	h.subMu.Lock()
	if h.subscriptions[sessionKey] == nil {
		h.subscriptions[sessionKey] = make(map[string]bool)
	}
	h.subscriptions[sessionKey][params.URI] = true
	h.subMu.Unlock()
	return h.handleSuccess(req.ID, map[string]interface{}{"subscribed": true})
}

func (h *RequestHandler) handleUnsubscribe(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return h.handleError(req.ID, ErrorInvalidParams, "invalid params: "+err.Error())
	}
	if params.URI == "" {
		return h.handleError(req.ID, ErrorInvalidParams, "uri is required")
	}
	sessionKey := sessionIDFromConn(conn)
	h.subMu.Lock()
	if uris, ok := h.subscriptions[sessionKey]; ok {
		delete(uris, params.URI)
		if len(uris) == 0 {
			delete(h.subscriptions, sessionKey)
		}
	}
	h.subMu.Unlock()
	return h.handleSuccess(req.ID, map[string]interface{}{"unsubscribed": true})
}

// sessionIDFromConn returns the connection's session ID, or a stable
// anonymous key when the connection carries no session. Subscriptions are
// per-session; a hardcoded shared key would make one client's subscribe
// visible to, and cancellable by, every other client.
func sessionIDFromConn(conn *Connection) string {
	if conn != nil && conn.Session != nil && conn.Session.ID != "" {
		return conn.Session.ID
	}
	return "anonymous"
}

// Subscribers returns the session IDs subscribed to the given URI.
func (h *RequestHandler) Subscribers(uri string) []string {
	h.subMu.RLock()
	defer h.subMu.RUnlock()
	var sessions []string
	for sessionKey, uris := range h.subscriptions {
		if uris[uri] {
			sessions = append(sessions, sessionKey)
		}
	}
	return sessions
}

// NotifyResourceUpdated sends notifications/resources/updated to the
// sessions subscribed to the given URI. Delivery is scoped per session
// when the transport supports it; otherwise it degrades to a broadcast.
func (h *RequestHandler) NotifyResourceUpdated(uri string) {
	params := map[string]interface{}{"uri": uri}
	const method = "notifications/resources/updated"

	subscribers := h.Subscribers(uri)
	if len(subscribers) == 0 {
		return
	}

	if h.SessionNotifyCallback != nil {
		for _, sessionID := range subscribers {
			h.SessionNotifyCallback(sessionID, method, params)
		}
		return
	}

	// No per-session delivery available: fall back to broadcast rather than
	// dropping the notification.
	slog.Debug("per-session notify unavailable, broadcasting", "method", method, "uri", uri)
	h.sendNotification(method, params)
}

// NotifySession delivers a notification to a single session when the
// transport supports per-session delivery, falling back to broadcast.
func (h *RequestHandler) NotifySession(sessionID, method string, params interface{}) {
	if h.SessionNotifyCallback != nil && sessionID != "" {
		h.SessionNotifyCallback(sessionID, method, params)
		return
	}
	h.sendNotification(method, params)
}

// NotifyListChanged sends a notifications/*/list_changed notification
// to connected clients.
func (h *RequestHandler) NotifyListChanged(resourceType string) {
	method := fmt.Sprintf("notifications/%s/list_changed", resourceType)
	h.sendNotification(method, nil)
}

// sendNotification delivers a notification via the NotifyCallback if set.
// Returns true if the notification was delivered.
func (h *RequestHandler) sendNotification(method string, params interface{}) bool {
	if h.NotifyCallback != nil {
		h.NotifyCallback(method, params)
		return true
	}
	slog.Debug("notification dropped (no callback)", "method", method)
	return false
}

// ElicitInput sends an elicitation/create request to the client to request
// information from the user. Returns the user's response or an error if no
// elicitation callback is wired or the client declines/cancels.
func (h *RequestHandler) ElicitInput(params *ElicitationParams) (*ElicitationResult, error) {
	if h.ElicitationCallback == nil {
		return nil, fmt.Errorf("elicitation not available: no callback wired")
	}
	return h.ElicitationCallback(params)
}

func (h *RequestHandler) handlePing(req *JSONRPCRequest) *JSONRPCResponse {
	return h.handleSuccess(req.ID, nil)
}

// ============================================================
// MCP Spec: Prompts
// ============================================================

func (h *RequestHandler) handleListPrompts(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	prompts := h.PromptReg.List()
	return h.handleSuccess(req.ID, ListPromptsResult{Prompts: prompts})
}

func (h *RequestHandler) handleGetPrompt(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	var params struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if req.Params != nil {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return h.handleError(req.ID, ErrorInvalidParams, "invalid params: "+err.Error())
		}
	}
	if params.Name == "" {
		return h.handleError(req.ID, ErrorInvalidParams, "name is required")
	}
	result, err := h.PromptReg.Get(ctx, params.Name, params.Arguments)
	if err != nil {
		return h.handleError(req.ID, ErrorInvalidParams, err.Error())
	}
	return h.handleSuccess(req.ID, result)
}

func (h *RequestHandler) handleSuccess(id interface{}, result interface{}) *JSONRPCResponse {
	return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: id, Result: result}
}

func (h *RequestHandler) handleError(id interface{}, code int, message string) *JSONRPCResponse {
	return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: id, Error: &JSONRPCError{Code: code, Message: message}}
}

func (h *RequestHandler) handleToolResult(id interface{}, text string, isError bool) *JSONRPCResponse {
	content := []ContentBlock{{Type: "text", Text: text}}
	return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: id, Result: CallToolResult{Content: content, IsError: isError}}
}

// =============================================================================
// INTERFACES
// =============================================================================

// ToolAuthorizer defines the interface for tool authorization
type ToolAuthorizer interface {
	Authorize(ctx context.Context, call *AuthorizationCall) (*AuthorizationDecision, error)
}

// AuthorizationCall represents a tool authorization request
type AuthorizationCall struct {
	ID         string
	Name       string
	Parameters map[string]interface{}
	SessionID  string
	AgentID    string
}

// AuthorizationDecision represents an authorization decision
type AuthorizationDecision struct {
	Allowed     bool
	Reason      string
	RiskScore   int
	MatchedRule string
}

// PolicyEngine defines the interface for policy evaluation
type PolicyEngine interface {
	Evaluate(ctx context.Context, eval *PolicyEvalContext) (*PolicyEvalResult, error)
}

// PolicyEvalContext represents policy evaluation context
type PolicyEvalContext struct {
	ToolName   string
	SessionID  string
	AgentID    string
	Parameters map[string]interface{}
}

// PolicyEvalResult represents policy evaluation result
type PolicyEvalResult struct {
	Allowed      bool
	Reason       string
	MatchedRules []string
	ModifiedRisk int
}

// SessionManager defines the interface for session management
type SessionManager interface {
	CreateSession(ctx context.Context, agentID string) (*Session, error)
	GetSession(ctx context.Context, sessionID string) (*Session, error)
	DeleteSession(ctx context.Context, sessionID string) error
}

// Session represents an MCP session
type Session struct {
	ID      string
	AgentID string
}

// ToolHandler is a function that executes a tool
type ToolHandler func(ctx context.Context, params map[string]interface{}) (interface{}, error)
