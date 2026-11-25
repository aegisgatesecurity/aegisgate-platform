// Package mcp - Model Context Protocol Server Implementation
// Based on MCP Specification 2024-11-05
package mcp

import (
	"context"
	"encoding/json"
	"time"
)

const ProtocolVersion = "2024-11-05"
const JSONRPCVersion = "2.0"

const (
	ErrorParseError     = -32700
	ErrorInvalidRequest = -32600
	ErrorMethodNotFound = -32601
	ErrorInvalidParams  = -32602
	ErrorInternal       = -32603
)

type ServerInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

type ClientInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

type ServerCapabilities struct {
	Tools        *ToolCapabilities      `json:"tools,omitempty"`
	Resources    *ResourceCapabilities  `json:"resources,omitempty"`
	Prompts      *PromptCapabilities    `json:"prompts,omitempty"`
	Logging      *LoggingCapabilities   `json:"logging,omitempty"`
	Experimental map[string]interface{} `json:"experimental,omitempty"`
}

type ToolCapabilities struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type ResourceCapabilities struct {
	Subscribe   bool `json:"subscribe,omitempty"`
	ListChanged bool `json:"listChanged,omitempty"`
}

type PromptCapabilities struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type LoggingCapabilities struct{}

type ClientCapabilities struct {
	Roots       *RootsCapability       `json:"roots,omitempty"`
	Sampling    *SamplingCapability    `json:"sampling,omitempty"`
	Elicitation *ElicitationCapability `json:"elicitation,omitempty"`
}

type RootsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type SamplingCapability struct{}

type ElicitationCapability struct {
	Form *struct{} `json:"form,omitempty"`
	URL  *struct{} `json:"url,omitempty"`
}

type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ServerInfo         `json:"serverInfo"`
}

type Tool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	InputSchema map[string]interface{} `json:"inputSchema,omitempty"`
}

type CallToolResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

type ResourceContents struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// ResourceContent holds the content returned from a resource read.
// This is the per-item content type used by ResourceHandlerFunc and
// ReadResourceResult (MCP Spec 2025-06-18).
type ResourceContent struct {
	URI      string `json:"uri"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// ReadResourceResult is the response for resources/read.
type ReadResourceResult struct {
	Contents []ResourceContent `json:"contents"`
}

// ResourceHandlerFunc reads a resource by URI and returns its content.
type ResourceHandlerFunc func(ctx context.Context, uri string) (*ResourceContent, error)

// ResourceTemplate represents a URI template for parameterized resources
// (MCP Spec 2025-06-18).
type ResourceTemplate struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ListResourceTemplatesResult is the response for resources/templates/list.
type ListResourceTemplatesResult struct {
	ResourceTemplates []ResourceTemplate `json:"resourceTemplates"`
	NextCursor        string             `json:"nextCursor,omitempty"`
}

// PromptMessage is a single message in a prompt result.
type PromptMessage struct {
	Role    string      `json:"role"`
	Content interface{} `json:"content"`
}

// GetPromptResult is the response for prompts/get.
type GetPromptResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

// PromptHandlerFunc generates a prompt from the given arguments.
type PromptHandlerFunc func(ctx context.Context, args map[string]string) (*GetPromptResult, error)

// NotificationCallback is called when the server needs to send a
// notification to connected clients (e.g. tools/list_changed).
// The notification is delivered as a JSON-RPC notification (no ID).
type NotificationCallback func(method string, params interface{})

// SessionNotifyCallback delivers a notification to a single session.
// Transports implement it so that session-scoped notifications (e.g.
// notifications/resources/updated) are not broadcast to every client.
type SessionNotifyCallback func(sessionID, method string, params interface{})

// ElicitationCallback is called when a tool handler needs to request
// information from the client/user via elicitation/create (MCP Spec
// 2025-06-18). The transport layer wires this to send an elicitation
// request to the connected client and return the response.
type ElicitationCallback func(params *ElicitationParams) (*ElicitationResult, error)

// ElicitationParams holds the parameters for an elicitation/create request
// sent from server to client per MCP spec 2025-06-18.
type ElicitationParams struct {
	Message         string                 `json:"message"`
	RequestedSchema map[string]interface{} `json:"requestedSchema,omitempty"`
}

// ElicitationResult holds the client's response to an elicitation request.
type ElicitationResult struct {
	Action  string                 `json:"action"` // "accept", "decline", or "cancel"
	Content map[string]interface{} `json:"content,omitempty"`
}

type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

type Prompt struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// ExcludedTool describes a tool that was excluded from the tools/list
// response due to an integrity violation (hash mismatch). Only the tool
// name and a fixed reason string are included — never the changed content,
// which could itself be an injection payload.
type ExcludedTool struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type ListToolsResult struct {
	Tools         []Tool         `json:"tools"`
	ExcludedTools []ExcludedTool `json:"excludedTools,omitempty"`
}

type ListResourcesResult struct {
	Resources  []Resource `json:"resources"`
	NextCursor string     `json:"nextCursor,omitempty"`
}

type ListPromptsResult struct {
	Prompts    []Prompt `json:"prompts"`
	NextCursor string   `json:"nextCursor,omitempty"`
}

type JSONRPCRequest struct {
	JSONRPC   string          `json:"jsonrpc"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params,omitempty"`
	ID        interface{}     `json:"id,omitempty"`
	KeyID     string          `json:"keyId,omitempty"`     // AegisGate extension: ECDSA P-256 key identifier
	Signature string          `json:"signature,omitempty"` // AegisGate extension: hex-encoded ECDSA P-256 signature (ASN.1 DER)
}

type JSONRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	Result  interface{}   `json:"result,omitempty"`
	Error   *JSONRPCError `json:"error,omitempty"`
	ID      interface{}   `json:"id,omitempty"`
}

type JSONRPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// JSONRPCNotification represents a JSON-RPC 2.0 notification (no ID, no
// response expected). Used for server-initiated messages like
// notifications/tools/list_changed.
type JSONRPCNotification struct {
	JSONRPC string      `json:"jsonrpc"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

func NewServerInfo() ServerInfo {
	return ServerInfo{
		Name:        "aegisguard",
		Version:     "0.1.0",
		Description: "AI Agent Security Platform",
	}
}

func NewServerCapabilities() ServerCapabilities {
	return ServerCapabilities{
		Tools:     &ToolCapabilities{ListChanged: true},
		Resources: &ResourceCapabilities{Subscribe: true, ListChanged: true},
		Prompts:   &PromptCapabilities{ListChanged: true},
		Logging:   &LoggingCapabilities{},
	}
}

func NewInitializeResult() InitializeResult {
	return InitializeResult{
		ProtocolVersion: ProtocolVersion,
		Capabilities:    NewServerCapabilities(),
		ServerInfo:      NewServerInfo(),
	}
}

func Now() time.Time {
	return time.Now()
}
