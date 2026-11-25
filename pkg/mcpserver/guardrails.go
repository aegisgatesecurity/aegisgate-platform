// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - MCP Guardrail Middleware
// =========================================================================
//
// Enforces tier-based limits on MCP sessions and tool execution:
//   - MaxConcurrentMCP:  maximum simultaneous MCP sessions
//   - MaxMCPToolsPerSession: maximum tool calls within a single session
//   - MCPExecTimeoutSeconds: maximum execution time per tool call
//   - MaxMCPSandboxMemoryMB: advisory memory limit (logged, not enforced at MVP)
//
// Implementation: wraps RequestHandler.HandleRequest with pre-check hooks.
// When a limit is exceeded, returns a JSON-RPC error response immediately.
// =========================================================================

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/egress"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/metrics"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/toolauth"
	"github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// --------------------------------------------------------------------------
// Guardrail error codes (JSON-RPC application-specific)
// --------------------------------------------------------------------------

const (
	ErrMaxSessions       = "max_sessions_reached"
	ErrSessionToolLimit  = "session_tool_limit_reached"
	ErrExecTimeout       = "execution_timeout"
	ErrMemoryLimit       = "sandbox_memory_limit"
	ErrRateLimitExceeded = "rate_limit_exceeded"
	ErrSignatureInvalid  = "signature_verification_failed"
	ErrUnsignedRejected  = "unsigned_request_rejected"
)

// hasFeature checks if a feature flag is present in the features list.
// Used for tier-specific behavior without adding new tier constants.
func hasFeature(features []string, target string) bool {
	if len(features) == 0 {
		return false
	}
	for _, f := range features {
		if f == target {
			return true
		}
	}
	return false
}

// --------------------------------------------------------------------------
// sessionState tracks per-session guardrail counters
// --------------------------------------------------------------------------

type sessionState struct {
	ID         string
	AgentID    string
	ToolCount  int64
	MemoryMB   int64
	CreatedAt  time.Time
	LastSeen   time.Time
	ClientAddr string // Client IP address for logging
}

// --------------------------------------------------------------------------
// GuardrailConfig holds configuration for the guardrail middleware
// --------------------------------------------------------------------------

type GuardrailConfig struct {
	// Enabled controls whether guardrails are enforced
	Enabled bool

	// PlatformTier determines the limits
	PlatformTier tier.Tier

	// LogViolations controls whether limit violations are logged at warn level
	LogViolations bool

	// AuditViolations controls whether limit violations are sent to the audit log
	AuditViolations bool

	// Features contains optional feature flags for tier-specific behavior.
	// Reserved for future use; v3.5.0: Starter tier removed. No starter_mode flag exists.
	Features []string

	// ToolRateOverrides sets per-tool RPM overrides. Tools not in this
	// map use the global rate limit RPM (from tier). Keys are tool names,
	// values are RPM limits. Example: {"exec": 5, "read_file": 120}
	// Ported from standalone aegisgate-mcp.
	ToolRateOverrides map[string]int

	// MaxCallsPerToolPerSession limits the number of calls to a single
	// tool per session. 0 = unlimited. Useful for restricting high-risk
	// tools (e.g., exec) while allowing generous limits on read-only tools.
	// Ported from standalone aegisgate-mcp.
	MaxCallsPerToolPerSession int

	// SignatureVerification enables ECDSA P-256 request signature
	// verification (Guard 0). When true, signed requests are verified
	// against trusted keys. Unsigned requests pass through unless
	// RequireSignatures is also true.
	// Ported from standalone aegisgate-mcp.
	SignatureVerification bool

	// RequireSignatures puts the verifier in strict mode: all requests
	// must carry a valid ECDSA signature from a trusted key.
	RequireSignatures bool
}

// DefaultGuardrailConfig returns sensible defaults for the given tier
func DefaultGuardrailConfig(t tier.Tier) GuardrailConfig {
	return GuardrailConfig{
		Enabled:         true,
		PlatformTier:    t,
		LogViolations:   true,
		AuditViolations: true,
	}
}

// --------------------------------------------------------------------------
// GuardrailMiddleware enforces tier-based MCP limits
// --------------------------------------------------------------------------

// mcpClientBucket is a token-bucket rate limiter for a single client.
// It tracks requests per minute in a sliding 60-second window.
type mcpClientBucket struct {
	count   int64
	resetAt time.Time
}

// GuardrailMiddleware wraps an MCP RequestHandler and enforces tier-based
// limits before delegating to the inner handler.
type GuardrailMiddleware struct {
	config   GuardrailConfig
	logger   *slog.Logger
	toolAuth *toolauth.Matrix
	serverID string // Server identifier for MCP registration logging

	// Chain analysis (v4.5.0 P2): tracks tool call sequences per session
	// to detect escalation, exfiltration, and recon-to-exploit chains.
	chainAnalyzer *toolauth.ChainAnalyzer

	// Session tracking
	mu             sync.RWMutex
	sessions       map[string]*sessionState // sessionID -> state
	activeSessions int64                    // atomic counter for fast concurrent-session checks

	// Rate limiting (Guard 5: per-client RPM)
	rateMu       sync.Mutex
	rateLimits   map[string]*mcpClientBucket // sanitized clientAddr -> bucket
	rateLimitRPM int                         // cached from tier.RateLimitMCP()

	// STDIO command validation (Guard 6: prevents shell metacharacter injection via MCP STDIO)
	stdioValidator *STDIOValidator

	// Tool boundary scanning (Guard 7+8: canary/secret detection in tool args and outputs)
	toolBoundaryScanner *ToolBoundaryScanner

	// Egress destination policy (Guard 9: block exfil endpoints + content patterns)
	egressChecker *egress.EgressChecker

	// Per-tool rate limiting (Guard 2c: token bucket per tool per session)
	// Ported from standalone aegisgate-mcp. Allows per-tool RPM overrides
	// and MaxCallsPerToolPerSession limits.
	toolRateLimiter *ToolRateLimiter

	// ECDSA signature verification (Guard 0: anti-forgery)
	// Ported from standalone aegisgate-mcp. Verifies ECDSA P-256
	// signatures on incoming requests when SignatureVerification is enabled.
	signatureVerifier *SignatureVerifier

	// Metrics
	totalRequests   int64
	blockedRequests int64
	timeoutRequests int64
	rateLimitedReqs int64
}

// NewGuardrailMiddleware creates a new guardrail middleware for the given tier
func NewGuardrailMiddleware(cfg GuardrailConfig, serverID string) *GuardrailMiddleware {
	// Tier-based RPM now reads directly from tier.Tier.RateLimitMCP().
	// No starter_mode shim — Starter tier was removed in v3.5.0 (footgun: customers could buy Starter but get Community for free).
	rpm := cfg.PlatformTier.RateLimitMCP()

	// Initialize tool authorizer matrix with default policies
	toolAuth := toolauth.NewMatrix()
	toolAuth.RegisterDefaultPolicies()

	// Initialize chain analyzer (v4.5.0 P2)
	chainAnalyzer := toolauth.NewChainAnalyzer()

	// Initialize per-tool rate limiter (Guard 2c)
	// Ported from standalone aegisgate-mcp. Uses tier RPM as default,
	// with optional per-tool overrides from config.
	toolRateLimiter := NewToolRateLimiter(rpm, cfg.ToolRateOverrides, cfg.MaxCallsPerToolPerSession)

	// Initialize signature verifier (Guard 0)
	// Ported from standalone aegisgate-mcp. ECDSA P-256 request signing.
	var sigVerifier *SignatureVerifier
	if cfg.SignatureVerification {
		sigVerifier = NewSignatureVerifier()
		if cfg.RequireSignatures {
			sigVerifier.SetRequireSigned(true)
		}
	}

	if !cfg.Enabled {
		return &GuardrailMiddleware{
			config:            cfg,
			logger:            slog.Default().With("component", "mcp-guardrails"),
			serverID:          serverID,
			sessions:          make(map[string]*sessionState),
			rateLimits:        make(map[string]*mcpClientBucket),
			rateLimitRPM:      rpm,
			toolAuth:          toolAuth,
			chainAnalyzer:     chainAnalyzer,
			toolRateLimiter:   toolRateLimiter,
			signatureVerifier: sigVerifier,
		}
	}

	return &GuardrailMiddleware{
		config:            cfg,
		logger:            slog.Default().With("component", "mcp-guardrails", "tier", cfg.PlatformTier.String()),
		serverID:          serverID,
		sessions:          make(map[string]*sessionState),
		rateLimits:        make(map[string]*mcpClientBucket),
		rateLimitRPM:      rpm,
		toolAuth:          toolAuth,
		chainAnalyzer:     chainAnalyzer,
		toolRateLimiter:   toolRateLimiter,
		signatureVerifier: sigVerifier,
		stdioValidator:    NewSTDIOValidator(DefaultSTDIOValidationConfig()),
	}
}

// --------------------------------------------------------------------------
// Session lifecycle
// --------------------------------------------------------------------------

// OnSessionCreate is called when a new MCP session is initialized.
// Returns an error if the concurrent session limit has been reached
// or if the session registration contains a dangerous STDIO command.
func (g *GuardrailMiddleware) OnSessionCreate(sessionID, agentID, clientAddr string) error {
	if !g.config.Enabled {
		return nil
	}

	maxSessions := g.config.PlatformTier.MaxConcurrentMCP()
	if maxSessions < 0 {
		// Unlimited (-1)
		g.trackSession(sessionID, agentID, clientAddr)
		return nil
	}

	current := atomic.LoadInt64(&g.activeSessions)
	if current >= int64(maxSessions) {
		atomic.AddInt64(&g.blockedRequests, 1)
		err := fmt.Errorf("maximum concurrent MCP sessions reached (%d/%d for %s tier)",
			current, maxSessions, g.config.PlatformTier.DisplayName())
		if g.config.LogViolations {
			g.logger.Warn("Session blocked", "session_id", sessionID, "reason", ErrMaxSessions, "error", err)
		}
		return err
	}

	g.trackSession(sessionID, agentID, clientAddr)
	return nil
}

// ValidateSessionCommand validates a command string that will be used to
// start an MCP server via STDIO transport. This is Guard 6 of the MCP
// guardrails, preventing shell metacharacter injection at session creation.
//
// This should be called by the MCP server registration path before
// a new STDIO-based server subprocess is launched.
func (g *GuardrailMiddleware) ValidateSessionCommand(cmd string) error {
	// FAIL-CLOSED: If STDIO validation subsystem is unavailable, deny by default.
	// Shell metacharacter injection is a critical security risk — we must validate.
	if g.stdioValidator == nil {
		g.logger.Error("STDIO validation unavailable — DENYING command by default",
			"cmd", cmd)
		return fmt.Errorf("STDIO validation unavailable: command denied by default")
	}
	return g.stdioValidator.ValidateCommand(cmd)
}

// SetToolBoundaryScanner configures the tool boundary scanner for
// canary/secret detection in tool args and outputs (Guard 7+8).
func (g *GuardrailMiddleware) SetToolBoundaryScanner(tbs *ToolBoundaryScanner) {
	g.toolBoundaryScanner = tbs
}

// SetEgressChecker configures the egress destination policy checker
// for blocking exfil endpoints and detecting exfil patterns (Guard 9).
func (g *GuardrailMiddleware) SetEgressChecker(ec *egress.EgressChecker) {
	g.egressChecker = ec
}

// SetToolRateLimiter configures the per-tool rate limiter (Guard 2c).
// If not called, the middleware uses the default rate limiter created
// in NewGuardrailMiddleware from the config's ToolRateOverrides and
// MaxCallsPerToolPerSession fields.
func (g *GuardrailMiddleware) SetToolRateLimiter(trl *ToolRateLimiter) {
	g.toolRateLimiter = trl
}

// ToolRateLimiterStats returns the per-tool rate limiter statistics,
// or nil if the rate limiter is not configured.
func (g *GuardrailMiddleware) ToolRateLimiterStats() *ToolRateLimiterStats {
	if g.toolRateLimiter == nil {
		return nil
	}
	stats := g.toolRateLimiter.Stats()
	return &stats
}

// SetSignatureVerifier replaces the signature verifier. Pass nil to disable.
func (g *GuardrailMiddleware) SetSignatureVerifier(sv *SignatureVerifier) {
	g.signatureVerifier = sv
}

// SignatureVerifierStats returns the signature verifier statistics,
// or nil if the verifier is not configured.
func (g *GuardrailMiddleware) SignatureVerifierStats() *SignatureVerifierStats {
	if g.signatureVerifier == nil {
		return nil
	}
	stats := g.signatureVerifier.Stats()
	return &stats
}

// AddTrustedSigningKey adds a trusted public key for ECDSA signature
// verification. The keyID must match the KeyID the client uses when
// signing. pubKeySEC1 should be the SEC 1 uncompressed encoding.
// Returns false if signature verification is not enabled.
func (g *GuardrailMiddleware) AddTrustedSigningKey(keyID string, pubKeySEC1 []byte) bool {
	if g.signatureVerifier == nil {
		return false
	}
	g.signatureVerifier.AddTrustedKey(keyID, pubKeySEC1)
	return true
}

// OnSessionDestroy is called when an MCP session ends.
func (g *GuardrailMiddleware) OnSessionDestroy(sessionID string) {
	if !g.config.Enabled {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if _, exists := g.sessions[sessionID]; exists {
		delete(g.sessions, sessionID)
		atomic.AddInt64(&g.activeSessions, -1)
		metrics.DecActiveConnections(metrics.ServiceMCP)
		metrics.SetMCPConnections(int(atomic.LoadInt64(&g.activeSessions)))
		g.logger.Debug("Session destroyed", "session_id", sessionID)
	}

	// Clean up per-tool rate limiter state for this session
	if g.toolRateLimiter != nil {
		g.toolRateLimiter.CleanupSession(sessionID)
	}
}

// trackSession registers a new session in the tracking map
func (g *GuardrailMiddleware) trackSession(sessionID, agentID, clientAddr string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.sessions[sessionID] = &sessionState{
		ID:         sessionID,
		AgentID:    agentID,
		CreatedAt:  time.Now(),
		LastSeen:   time.Now(),
		ClientAddr: clientAddr, // Add clientAddr for logging
	}
	atomic.AddInt64(&g.activeSessions, 1)
	metrics.IncActiveConnections(metrics.ServiceMCP)
	metrics.SetMCPConnections(int(atomic.LoadInt64(&g.activeSessions)))

	// MCP server registration logging
	g.logger.Info("MCP server registration",
		"session_id", sessionID,
		"agent_id", agentID,
		"client_ip", clientAddr,
		"server_id", g.serverID,
		"timestamp", time.Now().Format(time.RFC3339),
		"active", atomic.LoadInt64(&g.activeSessions),
		"max", g.config.PlatformTier.MaxConcurrentMCP())
}

// --------------------------------------------------------------------------
// Tool call enforcement
// --------------------------------------------------------------------------

// OnToolCall is called before each tool invocation within a session.
// Returns an error if the session's tool count limit has been reached.
func (g *GuardrailMiddleware) OnToolCall(sessionID, toolName string) error {
	if !g.config.Enabled {
		return nil
	}

	maxTools := g.config.PlatformTier.MaxMCPToolsPerSession()
	if maxTools < 0 {
		// Unlimited
		g.incrementToolCount(sessionID, toolName)
		return nil
	}

	g.mu.RLock()
	state, exists := g.sessions[sessionID]
	g.mu.RUnlock()

	if !exists {
		// FAIL-CLOSED: Untracked sessions are denied by default.
		// This can happen due to race conditions, memory eviction, or session tracking bugs.
		// In a security product, unknown sessions MUST NOT be allowed to execute tools.
		atomic.AddInt64(&g.blockedRequests, 1)
		g.logger.Warn("Tool call from UNTRACKED session — DENYING by default",
			"session_id", sessionID, "tool", toolName)
		logging.Record(logging.Event{
			Type:       "mcp_tool_call",
			Severity:   logging.SeverityHigh,
			Message:    "untracked session denied",
			User:       sessionID,
			ThreatType: "untracked_session",
		})
		return fmt.Errorf("tool call denied: session %s not tracked (possible race condition or session expiry)", sessionID)
	}

	currentCount := atomic.LoadInt64(&state.ToolCount)
	if currentCount >= int64(maxTools) {
		atomic.AddInt64(&g.blockedRequests, 1)
		err := fmt.Errorf("session tool limit reached (%d/%d for %s tier, session %s)",
			currentCount, maxTools, g.config.PlatformTier.DisplayName(), sessionID)
		if g.config.LogViolations {
			g.logger.Warn("Tool call blocked",
				"session_id", sessionID,
				"tool", toolName,
				"reason", ErrSessionToolLimit,
				"error", err)
		}
		logging.Record(logging.Event{
			Type:       "mcp_tool_call",
			Severity:   logging.SeverityMedium,
			Message:    "session tool limit reached",
			User:       sessionID,
			ThreatType: "session_tool_limit",
		})
		return err
	}

	g.incrementToolCount(sessionID, toolName)
	return nil
}

// OnToolCallWithAuth checks tool authorization using the Tool Authorizer matrix.
// Returns an error if the tool call is denied by policy or requires approval.
// This integrates risk-based tool authorization into the MCP guardrails.
func (g *GuardrailMiddleware) OnToolCallWithAuth(sessionID, agentID, toolName string) error {
	if !g.config.Enabled {
		return nil // intentional bypass: guardrails disabled
	}
	// FAIL-CLOSED: If tool authorization subsystem is unavailable, deny by default.
	if g.toolAuth == nil {
		atomic.AddInt64(&g.blockedRequests, 1)
		g.logger.Error("tool authorization unavailable — DENYING by default",
			"session_id", sessionID, "tool", toolName)
		return fmt.Errorf("tool authorization unavailable: request denied by default")
	}

	// Create tool call for authorization check
	toolCall := &toolauth.ToolCall{
		ID:      sessionID + "-" + toolName,
		Name:    toolName,
		AgentID: agentID,
	}

	// Authorize the tool call
	decision, err := g.toolAuth.Authorize(context.Background(), toolCall)
	if err != nil {
		atomic.AddInt64(&g.blockedRequests, 1)
		g.logger.Error("Tool authorization error",
			"session_id", sessionID,
			"tool", toolName,
			"error", err)
		return fmt.Errorf("tool authorization failed: %w", err)
	}

	// Log the authorization decision
	g.logger.Debug("Tool authorization decision",
		"session_id", sessionID,
		"tool", toolName,
		"allow", decision.Allow,
		"reason", decision.Reason,
		"risk_score", decision.RiskScore)

	// Check if tool is denied
	if !decision.Allow {
		atomic.AddInt64(&g.blockedRequests, 1)

		// Record metric for blocked tool call
		tool := metrics.SanitizeToolName(toolName, nil)
		metrics.RecordMCPRequest(tool, metrics.ResultFailure)

		if g.config.LogViolations {
			g.logger.Warn("Tool call blocked by authorization",
				"session_id", sessionID,
				"tool", toolName,
				"reason", decision.Reason,
				"risk_score", decision.RiskScore)
		}
		return fmt.Errorf("tool %s blocked: %s", toolName, decision.Reason)
	}

	// v4.5.0 P2: Record this call in the chain analyzer and evaluate
	// the session's tool call sequence for chained attack patterns.
	if g.chainAnalyzer != nil {
		riskLevel := g.toolAuth.GetRiskLevel(toolName)
		g.chainAnalyzer.RecordCall(sessionID, toolauth.ChainEntry{
			ToolName:  toolName,
			RiskLevel: riskLevel,
			Decision:  "allow",
			DataType:  g.inferDataType(toolName),
			Target:    agentID,
		})

		chainResult := g.chainAnalyzer.AnalyzeChain(sessionID)
		if chainResult.EscalationChain || chainResult.ExfilChain {
			atomic.AddInt64(&g.blockedRequests, 1)
			tool := metrics.SanitizeToolName(toolName, nil)
			metrics.RecordMCPRequest(tool, metrics.ResultFailure)

			if g.config.LogViolations {
				g.logger.Warn("Tool call blocked by chain analysis",
					"session_id", sessionID,
					"tool", toolName,
					"flags", chainResult.Flags,
					"overall_risk", chainResult.OverallRisk.String(),
					"call_count", chainResult.CallCount)
			}
			return fmt.Errorf("tool %s blocked: chained attack pattern detected (%s)",
				toolName, strings.Join(chainResult.Flags, ", "))
		}

		if chainResult.ReconChain {
			g.logger.Warn("Recon-to-exploit chain detected (monitoring)",
				"session_id", sessionID,
				"tool", toolName,
				"call_count", chainResult.CallCount)
		}
	}

	// Tool is authorized, record success metric
	tool := metrics.SanitizeToolName(toolName, nil)
	metrics.RecordMCPRequest(tool, metrics.ResultSuccess)

	return nil
}

// inferDataType classifies a tool call's data type for chain analysis.
// It uses the tool name to infer whether the call is a read, write,
// execute, or network operation. This is a heuristic — operators can
// override by extending the chain analyzer with custom classifications.
func (g *GuardrailMiddleware) inferDataType(toolName string) string {
	switch {
	case strings.Contains(toolName, "write") || strings.Contains(toolName, "create") || strings.Contains(toolName, "update") || strings.Contains(toolName, "delete") || strings.Contains(toolName, "file_write"):
		return "write"
	case strings.Contains(toolName, "exec") || strings.Contains(toolName, "run") || strings.Contains(toolName, "shell") || strings.Contains(toolName, "process") || strings.Contains(toolName, "command"):
		return "execute"
	case strings.Contains(toolName, "http") || strings.Contains(toolName, "fetch") || strings.Contains(toolName, "request") || strings.Contains(toolName, "web_search") || strings.Contains(toolName, "url"):
		return "network"
	default:
		return "read"
	}
}

// OnToolCallWithContext wraps a tool call with a timeout context.
// Returns the context (with deadline) and a cancel function.
// If the tier timeout is -1 (unlimited), returns the original context.
func (g *GuardrailMiddleware) OnToolCallWithContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if !g.config.Enabled {
		return ctx, func() {}
	}

	timeoutSec := g.config.PlatformTier.MCPExecTimeoutSeconds()
	if timeoutSec < 0 {
		// Unlimited
		return ctx, func() {}
	}

	timeout := time.Duration(timeoutSec) * time.Second
	return context.WithTimeout(ctx, timeout)
}

// incrementToolCount atomically increments the tool counter for a session
func (g *GuardrailMiddleware) incrementToolCount(sessionID, toolName string) {
	g.mu.RLock()
	state, exists := g.sessions[sessionID]
	g.mu.RUnlock()

	if exists {
		newCount := atomic.AddInt64(&state.ToolCount, 1)
		state.LastSeen = time.Now()
		g.logger.Debug("Tool call counted",
			"session_id", sessionID,
			"tool", toolName,
			"count", newCount,
			"max", g.config.PlatformTier.MaxMCPToolsPerSession())
	}

	atomic.AddInt64(&g.totalRequests, 1)

	// Record MCP tool call metric
	tool := metrics.SanitizeToolName(toolName, nil)
	metrics.RecordMCPRequest(tool, metrics.ResultSuccess)
}

// --------------------------------------------------------------------------
// Memory advisory (Community tier: logged warning, not hard-enforced)
// --------------------------------------------------------------------------

// OnMemoryUsage is called after a tool execution to report memory usage.
// At MVP (with S3b-05), this hard-enforces memory limits at Community tier
// by killing sessions that exceed their quota.
func (g *GuardrailMiddleware) OnMemoryUsage(sessionID string, memoryMB int64) {
	if !g.config.Enabled {
		return
	}

	limitMB := g.config.PlatformTier.MaxMCPSandboxMemoryMB()
	if limitMB < 0 {
		// Unlimited
		return
	}

	g.mu.RLock()
	state, exists := g.sessions[sessionID]
	g.mu.RUnlock()

	if exists {
		state.MemoryMB = memoryMB
		state.LastSeen = time.Now()
	}

	if memoryMB > int64(limitMB) {
		// Hard enforcement: kill session that exceeds limit
		g.logger.Error("Memory limit exceeded - HARD ENFORCEMENT (killing session)",
			"session_id", sessionID,
			"used_mb", memoryMB,
			"limit_mb", limitMB,
			"tier", g.config.PlatformTier.DisplayName())

		// Remove the session from tracking
		g.mu.Lock()
		delete(g.sessions, sessionID)
		g.mu.Unlock()
	}
}

// --------------------------------------------------------------------------
// Guard 5: Per-client RPM rate limiting
// --------------------------------------------------------------------------

// OnRateLimitCheck enforces per-client requests-per-minute limits.
// Returns an error if the client has exceeded their tier's RPM allowance.
// A return of nil means the request is allowed.
func (g *GuardrailMiddleware) OnRateLimitCheck(clientAddr string) error {
	if !g.config.Enabled {
		return nil
	}

	rpm := g.rateLimitRPM
	if rpm < 0 {
		// Unlimited (-1 from Enterprise tier)
		return nil
	}

	sanitized := metrics.SanitizeClientID(clientAddr)

	g.rateMu.Lock()
	defer g.rateMu.Unlock()

	now := time.Now()
	bucket, exists := g.rateLimits[sanitized]
	if !exists || now.After(bucket.resetAt) {
		// New window: reset or create bucket
		bucket = &mcpClientBucket{
			count:   0,
			resetAt: now.Add(time.Minute),
		}
		g.rateLimits[sanitized] = bucket
	}

	bucket.count++
	if bucket.count > int64(rpm) {
		atomic.AddInt64(&g.blockedRequests, 1)
		atomic.AddInt64(&g.rateLimitedReqs, 1)
		metrics.RecordRateLimitHit(metrics.ServiceMCP, sanitized)
		err := fmt.Errorf("MCP rate limit exceeded (%d/%d RPM for %s tier, client %s)",
			bucket.count, rpm, g.config.PlatformTier.DisplayName(), sanitized)
		if g.config.LogViolations {
			g.logger.Warn("MCP request rate-limited",
				"client", sanitized,
				"reason", ErrRateLimitExceeded,
				"count", bucket.count,
				"limit", rpm,
				"error", err)
		}
		return err
	}

	return nil
}

// RateLimitCleanup removes stale rate limit entries for clients whose
// window has expired. Call periodically (e.g., every 5 minutes).
func (g *GuardrailMiddleware) RateLimitCleanup() {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()

	now := time.Now()
	for addr, bucket := range g.rateLimits {
		if now.After(bucket.resetAt) {
			delete(g.rateLimits, addr)
		}
	}
}

// ExpireRateLimitBuckets is a test helper that forces all rate limit
// buckets to expire immediately. This allows integration tests to verify
// window-reset behavior without waiting for the full 60-second window.
func (g *GuardrailMiddleware) ExpireRateLimitBuckets() {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()

	past := time.Now().Add(-time.Second)
	for _, bucket := range g.rateLimits {
		bucket.resetAt = past
	}
}

// --------------------------------------------------------------------------
// GuardrailHandler wraps HandleRequest with guardrail enforcement
// --------------------------------------------------------------------------

// GuardrailHandler returns a function that wraps the inner RequestHandler's
// HandleRequest with all four guardrail checks. This is the main integration
// point: replace direct HandleRequest calls with this wrapper.
func (g *GuardrailMiddleware) GuardrailHandler(inner *mcp.RequestHandler) func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
	return func(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
		// Skip guardrails if disabled
		if !g.config.Enabled {
			return inner.HandleRequest(conn, req)
		}

		// --- Guard 0: ECDSA signature verification (anti-forgery) ---
		// Ported from standalone aegisgate-mcp. Verifies ECDSA P-256
		// signatures on incoming requests when enabled. This runs first
		// to reject forged/tampered requests before any processing.
		if g.signatureVerifier != nil {
			sigClientAddr := "unknown"
			if conn != nil && conn.Conn != nil {
				sigClientAddr = conn.Conn.RemoteAddr().String()
			}
			if err := g.signatureVerifier.VerifyRequest(req, stringAddr(sigClientAddr)); err != nil {
				atomic.AddInt64(&g.blockedRequests, 1)
				if g.config.LogViolations {
					g.logger.Warn("Request blocked by signature verification",
						"method", req.Method,
						"error", err)
				}
				// Classify by sentinel error, never by message text.
				errCode := ErrSignatureInvalid
				if errors.Is(err, ErrUnsignedRequest) {
					errCode = ErrUnsignedRejected
				}
				return guardrailErrorResponse(req.ID, errCode, err.Error())
			}
		}

		// --- Guard 5: Per-client RPM rate limiting ---
		// Applies to ALL incoming MCP requests, not just tool calls.
		// FAIL-CLOSED: If client address cannot be determined, apply rate limiting
		// with an anonymous bucket to prevent bypass via nil connections.
		clientAddr := "unknown"
		if conn != nil && conn.Conn != nil {
			clientAddr = conn.Conn.RemoteAddr().String()
		}
		if err := g.OnRateLimitCheck(clientAddr); err != nil {
			return guardrailErrorResponse(req.ID, ErrRateLimitExceeded, err.Error())
		}

		// --- Guard 1: Concurrent session limit ---
		// Use clientAddr from line 519 if conn is available, otherwise use empty string
		clientAddrForSession := ""
		if conn != nil && conn.Conn != nil {
			clientAddrForSession = conn.Conn.RemoteAddr().String()
		}
		if req.Method == "initialize" {
			sessionID := "pending"
			agentID := ""
			if conn != nil && conn.Session != nil {
				sessionID = conn.Session.ID
				agentID = conn.Session.AgentID
			}
			if err := g.OnSessionCreate(sessionID, agentID, clientAddrForSession); err != nil {
				return guardrailErrorResponse(req.ID, ErrMaxSessions, err.Error())
			}
		}

		// --- Guard 2: Per-session tool count limit ---
		if req.Method == "tools/call" || req.Method == "tool/call" {
			sessionID := "anonymous"
			agentID := ""
			toolName := ""
			if conn != nil && conn.Session != nil {
				sessionID = conn.Session.ID
				agentID = conn.Session.AgentID
			}
			// Extract tool name from params for logging
			if req.Params != nil {
				var params map[string]interface{}
				if err := parseJSONParams(req.Params, &params); err == nil {
					if n, ok := params["name"].(string); ok {
						toolName = n
					}
				}
			}

			if err := g.OnToolCall(sessionID, toolName); err != nil {
				return guardrailErrorResponse(req.ID, ErrSessionToolLimit, err.Error())
			}

			// --- Guard 2b: Tool authorization (role-based AND policy) ---
			// Runs BEFORE the per-tool rate limiter so that a request which
			// is not authorized never consumes another tool's rate budget.
			if err := g.OnToolCallWithAuth(sessionID, agentID, toolName); err != nil {
				return guardrailErrorResponse(req.ID, "tool_authorization_denied", err.Error())
			}

			// --- Guard 2c: Per-tool rate limiting (token bucket) ---
			// Ported from standalone aegisgate-mcp. Enforces per-tool RPM
			// overrides and MaxCallsPerToolPerSession limits using a token
			// bucket algorithm that allows bursts up to capacity.
			if g.toolRateLimiter != nil && toolName != "" {
				if err := g.toolRateLimiter.Check(sessionID, toolName); err != nil {
					atomic.AddInt64(&g.blockedRequests, 1)
					if g.config.LogViolations {
						g.logger.Warn("Tool call blocked by per-tool rate limit",
							"session_id", sessionID,
							"tool", toolName,
							"error", err)
					}
					// Classify by sentinel error, never by message text.
					errCode := ErrPerToolRateLimit
					if errors.Is(err, ErrPerToolSessionLimitErr) {
						errCode = ErrPerToolSessionLimit
					}
					return guardrailErrorResponse(req.ID, errCode, err.Error())
				}
			}

			// --- Guard 6: STDIO command validation ---
			// Validate command-like parameters in tool calls to prevent
			// shell metacharacter injection via MCP STDIO transport.
			if g.stdioValidator != nil && g.stdioValidator.IsEnabled() && req.Params != nil {
				var params map[string]interface{}
				if err := parseJSONParams(req.Params, &params); err == nil {
					for paramName, paramValue := range params {
						if strVal, ok := paramValue.(string); ok {
							if err := g.stdioValidator.ValidateToolParameter(toolName, paramName, strVal); err != nil {
								atomic.AddInt64(&g.blockedRequests, 1)
								if g.config.LogViolations {
									dangerousPatterns := g.stdioValidator.IdentifyDangerousPatterns(strVal)
									g.logger.Warn("Tool parameter blocked by STDIO validation",
										"session_id", sessionID,
										"tool", toolName,
										"param", paramName,
										"patterns", strings.Join(dangerousPatterns, ", "),
										"error", err,
									)
								}
								return guardrailErrorResponse(req.ID, ErrCommandBlocked, err.Error())
							}
						}
					}
				}
			}

			// --- Guard 7: Tool boundary scan (pre-execution) ---
			// Scan tool arguments for canary tokens and secrets before execution.
			if g.toolBoundaryScanner != nil && req.Params != nil {
				if err := g.toolBoundaryScanner.ScanToolArgs(toolName, req.Params); err != nil {
					atomic.AddInt64(&g.blockedRequests, 1)
					if g.config.LogViolations {
						g.logger.Warn("Tool call blocked by boundary scanner",
							"session_id", sessionID,
							"tool", toolName,
							"error", err)
					}
					return guardrailErrorResponse(req.ID, "tool_boundary_scan_denied", err.Error())
				}
			}

			// --- Guard 9: Egress destination policy ---
			// Check outbound URLs in tool args against the egress deny list
			// and scan content for exfil patterns (base64 blobs, DNS exfil).
			if g.egressChecker != nil && req.Params != nil {
				var egressParams map[string]interface{}
				if err := parseJSONParams(req.Params, &egressParams); err == nil {
					stringVals := extractStringValues(egressParams)
					for _, sv := range stringVals {
						if strings.HasPrefix(sv, "http://") || strings.HasPrefix(sv, "https://") {
							egressResult := g.egressChecker.CheckDestination(sv)
							if egressResult.Blocked {
								atomic.AddInt64(&g.blockedRequests, 1)
								if g.config.LogViolations {
									g.logger.Warn("Tool call blocked by egress policy",
										"session_id", sessionID,
										"tool", toolName,
										"destination", egressResult.Destination,
										"reason", egressResult.Reason,
										"flags", egressResult.Flags)
								}
								return guardrailErrorResponse(req.ID, "egress_policy_denied", egressResult.Reason)
							}
						}
						contentResult := g.egressChecker.CheckContent(sv)
						if contentResult.Blocked {
							atomic.AddInt64(&g.blockedRequests, 1)
							if g.config.LogViolations {
								g.logger.Warn("Tool call blocked by egress content pattern",
									"session_id", sessionID,
									"tool", toolName,
									"reason", contentResult.Reason,
									"flags", contentResult.Flags)
							}
							return guardrailErrorResponse(req.ID, "egress_pattern_denied", contentResult.Reason)
						}
					}
				}
			}
		}

		// --- Guard 3: Execution timeout ---
		// Applied by wrapping the tool handler's context. We set it here
		// and the actual handler picks it up via the connection's context.
		if req.Method == "tools/call" || req.Method == "tool/call" {
			timeoutSec := g.config.PlatformTier.MCPExecTimeoutSeconds()
			if timeoutSec > 0 {
				// The timeout is enforced by the tool executor context.
				// We log the configured timeout here for audit purposes.
				g.logger.Debug("Tool call with timeout",
					"timeout_sec", timeoutSec,
					"method", req.Method)
			}
		}

		// --- Guard 4: Memory (advisory) ---
		// Memory is checked after execution in OnMemoryUsage().
		// No pre-check needed here.

		// Delegate to the inner handler
		resp := inner.HandleRequest(conn, req)

		// --- Guard 8: Tool boundary scan (post-execution) ---
		// Scan tool output for canary tokens and secrets before returning to the model.
		if g.toolBoundaryScanner != nil && (req.Method == "tools/call" || req.Method == "tool/call") && resp != nil && resp.Result != nil {
			// Re-extract tool name for logging (variables from the pre-execution block are out of scope)
			postToolName := ""
			if req.Params != nil {
				var params map[string]interface{}
				if err := parseJSONParams(req.Params, &params); err == nil {
					if n, ok := params["name"].(string); ok {
						postToolName = n
					}
				}
			}
			outputStr := extractResultString(resp.Result)
			if outputStr != "" {
				cleanOutput, err := g.toolBoundaryScanner.ScanToolOutput(postToolName, outputStr)
				if err != nil {
					atomic.AddInt64(&g.blockedRequests, 1)
					if g.config.LogViolations {
						g.logger.Warn("Tool output blocked by boundary scanner",
							"tool", postToolName,
							"error", err)
					}
					return guardrailErrorResponse(req.ID, "tool_output_scan_denied", err.Error())
				}
				// If output was modified (redaction), update the response
				if cleanOutput != outputStr {
					updateResultString(resp.Result, cleanOutput)
				}
			}
		}

		return resp
	}
}

// --------------------------------------------------------------------------
// Metrics & status
// --------------------------------------------------------------------------

// GuardrailStats returns current guardrail statistics
type GuardrailStats struct {
	Tier                string `json:"tier"`
	ActiveSessions      int64  `json:"active_sessions"`
	MaxSessions         int    `json:"max_sessions"`
	TotalRequests       int64  `json:"total_requests"`
	BlockedRequests     int64  `json:"blocked_requests"`
	TimeoutRequests     int64  `json:"timeout_requests"`
	RateLimitRPM        int    `json:"rate_limit_rpm"`
	RateLimitedReqs     int64  `json:"rate_limited_requests"`
	ToolsPerSession     int    `json:"tools_per_session"`
	ExecTimeoutSec      int    `json:"exec_timeout_sec"`
	SandboxMemoryMB     int    `json:"sandbox_memory_mb"`
	GuardrailsEnabled   bool   `json:"guardrails_enabled"`
	StdioValidationOn   bool   `json:"stdio_validation_enabled"`
	StdioTotalValidated int64  `json:"stdio_total_validated"`
	StdioBlocked        int64  `json:"stdio_blocked"`
	EgressEnabled       bool   `json:"egress_enabled"`
	EgressTotalChecked  int64  `json:"egress_total_checked"`
	EgressTotalBlocked  int64  `json:"egress_total_blocked"`

	// Per-tool rate limiting (Guard 2c)
	ToolRateLimitEnabled   bool  `json:"tool_rate_limit_enabled"`
	ToolRateTotalChecked   int64 `json:"tool_rate_total_checked"`
	ToolRateTotalLimited   int64 `json:"tool_rate_total_limited"`
	ToolRateSessionLimited int64 `json:"tool_rate_session_limited"`

	// ECDSA signature verification (Guard 0)
	SigVerificationEnabled bool  `json:"signature_verification_enabled"`
	SigRequireSigned       bool  `json:"signature_require_signed"`
	SigTrustedKeys         int   `json:"signature_trusted_keys"`
	SigTotalChecked        int64 `json:"signature_total_checked"`
	SigTotalVerified       int64 `json:"signature_total_verified"`
	SigTotalRejected       int64 `json:"signature_total_rejected"`
	SigTotalUnsigned       int64 `json:"signature_total_unsigned"`
}

// Stats returns a snapshot of the current guardrail state
func (g *GuardrailMiddleware) Stats() GuardrailStats {
	maxSess := g.config.PlatformTier.MaxConcurrentMCP()
	if maxSess < 0 {
		maxSess = 0 // represents unlimited
	}

	maxTools := g.config.PlatformTier.MaxMCPToolsPerSession()
	if maxTools < 0 {
		maxTools = 0
	}

	timeoutSec := g.config.PlatformTier.MCPExecTimeoutSeconds()
	memMB := g.config.PlatformTier.MaxMCPSandboxMemoryMB()

	rateLimitRPM := g.rateLimitRPM
	if rateLimitRPM < 0 {
		rateLimitRPM = 0 // represents unlimited
	}

	result := GuardrailStats{
		Tier:                g.config.PlatformTier.String(),
		ActiveSessions:      atomic.LoadInt64(&g.activeSessions),
		MaxSessions:         maxSess,
		TotalRequests:       atomic.LoadInt64(&g.totalRequests),
		BlockedRequests:     atomic.LoadInt64(&g.blockedRequests),
		TimeoutRequests:     atomic.LoadInt64(&g.timeoutRequests),
		RateLimitRPM:        rateLimitRPM,
		RateLimitedReqs:     atomic.LoadInt64(&g.rateLimitedReqs),
		ToolsPerSession:     maxTools,
		ExecTimeoutSec:      timeoutSec,
		SandboxMemoryMB:     memMB,
		GuardrailsEnabled:   g.config.Enabled,
		StdioValidationOn:   g.stdioValidator != nil && g.stdioValidator.IsEnabled(),
		StdioTotalValidated: g.stdioValidatorStats("total"),
		StdioBlocked:        g.stdioValidatorStats("blocked"),
		EgressEnabled:       g.egressChecker != nil,
		EgressTotalChecked:  g.egressCheckerStats("total"),
		EgressTotalBlocked:  g.egressCheckerStats("blocked"),
	}

	// Per-tool rate limiter stats
	if g.toolRateLimiter != nil {
		trlStats := g.toolRateLimiter.Stats()
		result.ToolRateLimitEnabled = true
		result.ToolRateTotalChecked = trlStats.TotalChecked
		result.ToolRateTotalLimited = trlStats.TotalRateLimited
		result.ToolRateSessionLimited = trlStats.TotalSessionLimited
	}

	// Signature verifier stats
	if g.signatureVerifier != nil {
		sigStats := g.signatureVerifier.Stats()
		result.SigVerificationEnabled = sigStats.Enabled
		result.SigRequireSigned = sigStats.RequireSigned
		result.SigTrustedKeys = sigStats.TrustedKeys
		result.SigTotalChecked = sigStats.TotalChecked
		result.SigTotalVerified = sigStats.TotalVerified
		result.SigTotalRejected = sigStats.TotalRejected
		result.SigTotalUnsigned = sigStats.TotalUnsigned
	}

	return result
}

// Close cleans up any running goroutines and logs final stats
func (g *GuardrailMiddleware) Close() {
	stats := g.Stats()
	g.logger.Info("Guardrail middleware shutting down",
		"active_sessions", stats.ActiveSessions,
		"total_requests", stats.TotalRequests,
		"blocked_requests", stats.BlockedRequests,
		"rate_limited_requests", stats.RateLimitedReqs,
		"stdio_blocked", stats.StdioBlocked)
}

// stdioValidatorStats returns validation stats from the STDIO validator.
// field is "total" or "blocked".
func (g *GuardrailMiddleware) stdioValidatorStats(field string) int64 {
	if g.stdioValidator == nil {
		return 0
	}
	stats := g.stdioValidator.GetStats()
	switch field {
	case "total":
		return stats.TotalValidations
	case "blocked":
		return stats.BlockedValidations
	default:
		return 0
	}
}

// egressCheckerStats returns egress policy stats.
// field is "total" or "blocked".
func (g *GuardrailMiddleware) egressCheckerStats(field string) int64 {
	if g.egressChecker == nil {
		return 0
	}
	stats := g.egressChecker.Stats()
	switch field {
	case "total":
		return stats.TotalChecked
	case "blocked":
		return stats.TotalBlocked
	default:
		return 0
	}
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// guardrailErrorResponse creates a JSON-RPC error response for a guardrail violation
func guardrailErrorResponse(id interface{}, code, message string) *mcp.JSONRPCResponse {
	return &mcp.JSONRPCResponse{
		ID: id,
		Error: &mcp.JSONRPCError{
			Code:    -32000, // Application error range
			Message: code + ": " + message,
		},
	}
}

// parseJSONParams safely unmarshals JSON params
func parseJSONParams(data json.RawMessage, v interface{}) error {
	// Using encoding/json to unmarshal — the param bytes are already a JSON object
	return json.Unmarshal(data, v)
}
