// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Embedded MCP Server
// =========================================================================
//
// Wraps AegisGuard's MCP server for in-process use in the unified platform.
// When the platform runs in "standalone" mode, it starts the MCP server
// directly so agents can connect without a separate AegisGuard process.
//
// When AegisGuard is already running externally, the platform just uses
// the scanner client to connect to it.
// =========================================================================

package mcpserver

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
	"github.com/aegisgatesecurity/aegisguard/pkg/audit"
	"github.com/aegisgatesecurity/aegisguard/pkg/authorization"
	"github.com/aegisgatesecurity/aegisguard/pkg/context-isolator"
	"github.com/aegisgatesecurity/aegisguard/pkg/policy"
)

// Config holds configuration for the embedded MCP server
type Config struct {
	// Address to listen on (e.g., ":8081")
	Address string

	// Read timeout for MCP connections
	ReadTimeout time.Duration

	// Write timeout for MCP connections
	WriteTimeout time.Duration

	// Idle timeout for MCP connections
	IdleTimeout time.Duration
}

// DefaultConfig returns default MCP server configuration
func DefaultConfig() *Config {
	return &Config{
		// P1 fix (audit 2026-11-30): loopback by default; binding an
		// MCP server to all interfaces is an explicit operator decision.
		Address:      "127.0.0.1:8081",
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  5 * time.Minute,
	}
}

// EmbeddedServer wraps AegisGuard's MCP server for in-process use
type EmbeddedServer struct {
	config         *Config
	server         *mcp.Server
	handler        *mcp.RequestHandler
	handlerFunc    mcp.HandlerFunc           // set by SetGuardrails, used by Start()
	connSessionMgr *ConnectionSessionManager // wired by SetConnectionSessionManager
	policyEngine   *policy.Engine            // fine-grained policy rules
	auditLogger    *audit.Logger             // MCP action audit log (QueryAudit API)
	logger         *slog.Logger
	ctx            context.Context
	cancel         context.CancelFunc
}

// QueryAudit returns audit-log entries matching the filter (ported
// standalone AuditFilter semantics: session, agent, tool, action type,
// allowed, time range, risk threshold). Admin/API surface for the MCP
// audit trail.
func (es *EmbeddedServer) QueryAudit(filter *audit.QueryFilter) []audit.Action {
	if es.auditLogger == nil {
		return nil
	}
	return es.auditLogger.Query(filter)
}

// SetConnectionSessionManager wires the MCP session manager so that
// MCP connections are tracked as RBAC sessions and visible to the
// Agent Registry for discovery. This must be called before Start().
func (es *EmbeddedServer) SetConnectionSessionManager(sm *ConnectionSessionManager) {
	es.connSessionMgr = sm
}

// NewEmbeddedServer creates a new embedded MCP server
func NewEmbeddedServer(cfg *Config) *EmbeddedServer {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Create the platform-adapted handler components
	authz := authorization.NewAuthorizer()
	auditLogger := audit.NewLogger()
	sessionMgr := contextisolator.NewSessionManager()
	policyEngine := policy.NewEngine()

	// Deliberately NO default policy rules. policy.CommonRules() denies any
	// tool literally named shell/bash/exec/cmd/rm/unlink/file_delete, which
	// are common names in third-party MCP servers — loading them implicitly
	// would silently break legitimate customer tooling. Callers opt in with
	// EnableCommonPolicies() or add their own rules.

	// Create adapters that implement MCP handler interfaces
	authzAdapter := &authorizerAdapter{authz: authz}
	auditAdapter := &auditLoggerAdapter{logger: auditLogger}
	sessionAdapter := &sessionManagerAdapter{mgr: sessionMgr}

	// Wrap the role-based authorizer with the policy engine for
	// fine-grained rules (time windows, param patterns, risk modifiers).
	policyAuthz := NewPolicyAuthorizer(policyEngine, authzAdapter)

	// Create the MCP request handler
	handler := mcp.NewRequestHandler(policyAuthz, auditAdapter, sessionAdapter)

	return &EmbeddedServer{
		config:       cfg,
		handler:      handler,
		policyEngine: policyEngine,
		auditLogger:  auditLogger,
		logger:       slog.Default(),
		ctx:          ctx,
		cancel:       cancel,
	}
}

// Handler returns the MCP request handler for tool registration
func (es *EmbeddedServer) Handler() *mcp.RequestHandler {
	return es.handler
}

// PolicyEngine returns the policy engine for direct rule manipulation.
// Callers can add custom rules, policies, enable/disable rules, etc.
func (es *EmbeddedServer) PolicyEngine() *policy.Engine {
	return es.policyEngine
}

// AddPolicyRule adds a security policy rule to the engine.
func (es *EmbeddedServer) AddPolicyRule(rule policy.Rule) {
	es.policyEngine.AddRule(rule)
}

// AddPolicy adds a named policy (collection of rules) to the engine.
func (es *EmbeddedServer) AddPolicy(p policy.Policy) {
	es.policyEngine.AddPolicy(p)
}

// EnableCommonPolicies loads policy.CommonRules() into the engine.
//
// This is OPT-IN and is not applied by default. Those rules deny any tool
// named shell, bash, exec, cmd, rm, unlink or file_delete — names that are
// common in third-party MCP servers — so enabling them will reject
// legitimate tool calls unless the deployment really does reserve those
// names for dangerous operations.
func (es *EmbeddedServer) EnableCommonPolicies() {
	rules := policy.CommonRules()
	for _, rule := range rules {
		es.policyEngine.AddRule(rule)
	}
	es.logger.Warn("common policy rules enabled — tools named shell/bash/exec/cmd/rm/unlink/file_delete will be denied",
		"rules", len(rules))
}

// RegisterResource registers an MCP resource with a handler function.
// Resources are server-side data that clients can read via resources/read.
// MCP Spec 2025-06-18.
func (es *EmbeddedServer) RegisterResource(uri, name, description, mimeType string, handler mcp.ResourceHandlerFunc) error {
	return es.handler.ResourceReg.Register(uri, name, description, mimeType, handler)
}

// RegisterPrompt registers an MCP prompt template with a handler function.
// Prompts are server-side templates that clients can invoke via prompts/get.
// MCP Spec 2025-06-18.
func (es *EmbeddedServer) RegisterPrompt(name, description string, args []mcp.PromptArgument, handler mcp.PromptHandlerFunc) error {
	return es.handler.PromptReg.Register(name, description, args, handler)
}

// RegisterResourceTemplate registers a URI template for parameterized resources.
func (es *EmbeddedServer) RegisterResourceTemplate(uriTemplate, name, description, mimeType string) error {
	return es.handler.ResourceReg.RegisterTemplate(uriTemplate, name, description, mimeType)
}

// NotifyToolsListChanged sends a notifications/tools/list_changed to
// connected clients.
func (es *EmbeddedServer) NotifyToolsListChanged() {
	es.handler.NotifyListChanged("tools")
}

// NotifyResourcesListChanged sends a notifications/resources/list_changed.
func (es *EmbeddedServer) NotifyResourcesListChanged() {
	es.handler.NotifyListChanged("resources")
}

// NotifyPromptsListChanged sends a notifications/prompts/list_changed.
func (es *EmbeddedServer) NotifyPromptsListChanged() {
	es.handler.NotifyListChanged("prompts")
}

// NotifyResourceUpdated sends a notifications/resources/updated to all
// sessions subscribed to the given URI.
func (es *EmbeddedServer) NotifyResourceUpdated(uri string) {
	es.handler.NotifyResourceUpdated(uri)
}

// SetNotifyCallback sets the notification delivery callback. The transport
// layer calls this to wire server-initiated notifications to active
// connections.
func (es *EmbeddedServer) SetNotifyCallback(cb mcp.NotificationCallback) {
	es.handler.NotifyCallback = cb
}

// SetSessionNotifyCallback sets the per-session notification delivery
// callback. When set, session-scoped notifications (resources/updated) are
// routed only to the subscribed session instead of being broadcast.
func (es *EmbeddedServer) SetSessionNotifyCallback(cb mcp.SessionNotifyCallback) {
	es.handler.SessionNotifyCallback = cb
}

// SetElicitationCallback sets the elicitation callback. The transport layer
// calls this to wire elicitation/create requests to the client connection.
func (es *EmbeddedServer) SetElicitationCallback(cb mcp.ElicitationCallback) {
	es.handler.ElicitationCallback = cb
}

// ElicitInput sends an elicitation/create request to the client, asking the
// user for input. Returns the user's response or an error if elicitation
// is not available or the client declines.
func (es *EmbeddedServer) ElicitInput(message string, requestedSchema map[string]interface{}) (*mcp.ElicitationResult, error) {
	return es.handler.ElicitInput(&mcp.ElicitationParams{
		Message:         message,
		RequestedSchema: requestedSchema,
	})
}

// ResourceCount returns the number of registered resources.
func (es *EmbeddedServer) ResourceCount() int {
	return es.handler.ResourceReg.Count()
}

// PromptCount returns the number of registered prompts.
func (es *EmbeddedServer) PromptCount() int {
	return es.handler.PromptReg.Count()
}

// StartStreamableHTTP starts the embedded MCP server using the Streamable
// HTTP transport (MCP Spec 2025-06-18) instead of the default TCP transport.
// The handler chain (guardrails, response scanning, policy engine) is the
// same — only the transport differs. Call after SetGuardrails() if guardrails
// are needed. Returns the transport for notification callback wiring.
func (es *EmbeddedServer) StartStreamableHTTP() (*StreamableHTTPTransport, error) {
	handlerFunc := es.handlerFunc
	if handlerFunc == nil {
		// No guardrails wired — use the raw handler
		handlerFunc = func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
			return es.handler.HandleRequest(conn, req)
		}
	}

	transport := NewStreamableHTTPTransport(es.config.Address, handlerFunc)

	// Wire notification callback so server-initiated notifications
	// (list_changed, resources/updated) are delivered to active SSE
	// connections via the transport's broadcast mechanism.
	es.SetNotifyCallback(transport.BroadcastNotification)
	// Session-scoped notifications (resources/updated) are routed to the
	// subscribing session only; broadcast would leak resource URIs across
	// tenants sharing one MCP endpoint.
	es.SetSessionNotifyCallback(transport.SendToSession)

	if err := transport.Start(es.ctx); err != nil {
		return nil, fmt.Errorf("failed to start streamable HTTP transport: %w", err)
	}

	es.logger.Info("Embedded MCP server listening (Streamable HTTP)", "address", es.config.Address, "endpoint", "/mcp")
	return transport, nil
}

// Start begins listening for MCP connections
func (es *EmbeddedServer) Start() error {
	serverCfg := &mcp.ServerConfig{
		Address:      es.config.Address,
		Handler:      es.handler,
		HandleFunc:   es.handlerFunc, // nil unless SetGuardrails was called
		ReadTimeout:  es.config.ReadTimeout,
		WriteTimeout: es.config.WriteTimeout,
		IdleTimeout:  es.config.IdleTimeout,
	}

	es.server = mcp.NewServer(serverCfg)

	// Wire connection close callback so that session state is cleaned up
	// when connections end. This prevents activeSessions counter drift
	// in the guardrail middleware.
	if es.connSessionMgr != nil {
		es.server.SetOnClose(func(connID string) {
			if err := es.connSessionMgr.CloseSession(connID); err != nil {
				// ErrSessionNotFound is expected for connections that never
				// completed initialize (e.g., rate-limited). Log at debug only.
				es.logger.Debug("MCP connection close cleanup", "conn_id", connID, "error", err)
			}
		})
	}

	es.logger.Info("Starting embedded MCP server", "address", es.config.Address)

	if err := es.server.StartContext(es.ctx); err != nil {
		return fmt.Errorf("failed to start MCP server: %w", err)
	}

	es.logger.Info("Embedded MCP server listening", "address", es.config.Address)
	return nil
}

func (es *EmbeddedServer) Stop() error {
	es.cancel() // cancel is void, context cancel never fails
	if es.server != nil {
		if err := es.server.Stop(); err != nil {
			return err //nolint:gosec G104
		}
	}
	es.logger.Info("Embedded MCP server stopped")
	return nil
}

// ============================================================================
// Adapter types — bridge platform components to MCP handler interfaces
// ============================================================================

// authorizerAdapter adapts authorization.Authorizer to mcp.ToolAuthorizer
type authorizerAdapter struct {
	authz *authorization.Authorizer
}

func (a *authorizerAdapter) Authorize(ctx context.Context, call *mcp.AuthorizationCall) (*mcp.AuthorizationDecision, error) {
	if call == nil {
		return nil, fmt.Errorf("authorization call is nil")
	}

	authzCall := &authorization.ToolCallRequest{
		ID:         call.ID,
		Name:       call.Name,
		Parameters: call.Parameters,
		SessionID:  call.SessionID,
		AgentID:    call.AgentID,
	}

	result, err := a.authz.Authorize(ctx, authzCall)
	if err != nil {
		return nil, err
	}

	return &mcp.AuthorizationDecision{
		Allowed:     result.Allow,
		Reason:      result.Reason,
		RiskScore:   result.RiskScore,
		MatchedRule: result.MatchedRule,
	}, nil
}

// auditLoggerAdapter adapts audit.Logger to mcp.AuditLoggerImpl
type auditLoggerAdapter struct {
	logger *audit.Logger
}

func (a *auditLoggerAdapter) Log(ctx context.Context, entry *mcp.AuditEntry) error {
	allowed := entry.Error == "" && entry.Type != "tool_denied" && entry.Type != "tool_error"
	reason := entry.Error
	if reason == "" && entry.Type == "tool_denied" {
		reason = "Tool denied by policy"
	}

	return a.logger.LogAction(ctx, &audit.Action{
		Type:      entry.Type,
		SessionID: entry.SessionID,
		AgentID:   entry.AgentID,
		ToolName:  entry.ToolName,
		Allowed:   allowed,
		Reason:    reason,
		RiskScore: entry.RiskScore,
	})
}

// sessionManagerAdapter adapts contextisolator.SessionManager to mcp.SessionManager
type sessionManagerAdapter struct {
	mgr *contextisolator.SessionManager
}

func (s *sessionManagerAdapter) CreateSession(ctx context.Context, agentID string) (*mcp.Session, error) {
	session, err := s.mgr.CreateSession(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return &mcp.Session{
		ID:      session.ID,
		AgentID: session.AgentID,
	}, nil
}

func (s *sessionManagerAdapter) GetSession(ctx context.Context, sessionID string) (*mcp.Session, error) {
	session, err := s.mgr.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return &mcp.Session{
		ID:      session.ID,
		AgentID: session.AgentID,
	}, nil
}

func (s *sessionManagerAdapter) DeleteSession(ctx context.Context, sessionID string) error {
	return s.mgr.DeleteSession(ctx, sessionID)
}
