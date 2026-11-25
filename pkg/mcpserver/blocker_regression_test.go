// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Phase 2 Blocker & High-Severity Regression Tests
// =========================================================================
//
// Every test in this file corresponds to a finding from the internal
// Phase 2 code review (2026-11-24). They exist because
// the original suite passed while the code was broken: each bug below was
// reachable in production but invisible to the tests that were supposed to
// cover it.
//
//   B1 — resources/read redaction bypass (multi-content corruption)
//   B2 — RiskAbove rules could never fire (risk score hardcoded to 0)
//   B3 — policy short-circuit skipped RBAC (authorization bypass)
//   B4 — subscriptions stored under a shared key (cross-session leak)
//   H7 — BroadcastNotification recursive RLock deadlock
//   H8 — per-tool session cap bypassed when RPM == 0; guard order inverted
//   H9 — CommonRules() default-load denied tools named shell/bash/exec
// =========================================================================

package mcpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	responseguard "github.com/aegisgatesecurity/aegisgate-platform/pkg/response"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
	"github.com/aegisgatesecurity/aegisguard/pkg/policy"
)

// -------------------------------------------------------------------------
// B2 / B3 — PolicyAuthorizer: risk propagation and AND semantics
// -------------------------------------------------------------------------

// staticAuthorizer is a ToolAuthorizer with a fixed verdict and risk score.
// The PolicyAuthorizer must consult it FIRST because it is the only source
// of the risk score that RiskAbove conditions are evaluated against.
type staticAuthorizer struct {
	allowed bool
	risk    int
}

func (s *staticAuthorizer) Authorize(_ context.Context, _ *mcp.AuthorizationCall) (*mcp.AuthorizationDecision, error) {
	return &mcp.AuthorizationDecision{
		Allowed:   s.allowed,
		RiskScore: s.risk,
		Reason:    "static verdict",
	}, nil
}

// riskyToolEngine returns an engine with a single rule that denies any call
// whose risk score is above 70.
func riskyToolEngine() *policy.Engine {
	e := policy.NewEngine()
	e.AddRule(policy.Rule{
		ID:       "deny-very-high-risk",
		Name:     "Deny above 70",
		Priority: 100,
		Enabled:  true,
		Condition: policy.RuleCondition{
			RiskAbove: 70,
		},
		Action: policy.RuleAction{
			Allow:      false,
			DenyReason: "risk score above threshold",
		},
	})
	return e
}

// TestPolicyAuthorizer_RiskAboveFiresFromFallback is B2.
// Before the fix, PolicyAuthorizer passed RiskScore: 0 into the policy
// EvaluationContext, so `evalCtx.RiskScore <= cond.RiskAbove` was always
// true and every RiskAbove rule was dead.
func TestPolicyAuthorizer_RiskAboveFiresFromFallback(t *testing.T) {
	ctx := context.Background()
	authz := NewPolicyAuthorizer(riskyToolEngine(), &staticAuthorizer{allowed: true, risk: 95})

	decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{
		ID: "call-1", Name: "file_write", SessionID: "s1", AgentID: "a1",
	})
	if err != nil {
		t.Fatalf("Authorize returned error: %v", err)
	}
	if decision.Allowed {
		t.Fatal("B2 REGRESSION: high-risk call was allowed — RiskAbove rule did not fire, " +
			"which means the risk score from the fallback authorizer never reached the policy engine")
	}
	if !strings.Contains(strings.Join([]string{decision.MatchedRule}, ","), "deny-very-high-risk") {
		t.Errorf("expected matched rule to include deny-very-high-risk, got %q", decision.MatchedRule)
	}
}

// TestPolicyAuthorizer_LowRiskStillAllowed is the control for B2.
// The rule must remain selective: a low risk score has to pass. Without
// this, a "fix" that simply always denies would satisfy the test above.
func TestPolicyAuthorizer_LowRiskStillAllowed(t *testing.T) {
	ctx := context.Background()
	authz := NewPolicyAuthorizer(riskyToolEngine(), &staticAuthorizer{allowed: true, risk: 10})

	decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{ID: "call-2", Name: "file_read"})
	if err != nil {
		t.Fatalf("Authorize returned error: %v", err)
	}
	if !decision.Allowed {
		t.Fatalf("low-risk call was denied (%q) — risk threshold is not selective", decision.Reason)
	}
	if decision.RiskScore != 10 {
		t.Errorf("expected combined risk 10, got %d (risk score is not being propagated)", decision.RiskScore)
	}
}

// TestPolicyAuthorizer_PolicyCannotOverrideRBACDeny is B3.
// Before the fix, the code called the fallback authorizer only when the
// policy produced a decision with ZERO matched rules. Any matching policy
// rule therefore suppressed the role-based check entirely, so an
// allow-anything policy made every RBAC denial vanish.
func TestPolicyAuthorizer_PolicyCannotOverrideRBACDeny(t *testing.T) {
	ctx := context.Background()

	engine := policy.NewEngine()
	engine.AddRule(policy.Rule{
		ID:       "allow-everything",
		Name:     "Allow all tools",
		Priority: 100,
		Enabled:  true,
		Condition: policy.RuleCondition{
			ToolNames: []string{"*"},
		},
		Action: policy.RuleAction{Allow: true},
	})

	authz := NewPolicyAuthorizer(engine, &staticAuthorizer{allowed: false, risk: 80})

	decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{ID: "call-3", Name: "file_delete", AgentID: "a1"})
	if err != nil {
		t.Fatalf("Authorize returned error: %v", err)
	}
	if decision.Allowed {
		t.Fatal("B3 REGRESSION: a permissive policy rule overrode an RBAC denial — " +
			"authorization must be RBAC AND policy, never either/or")
	}
	if decision.RiskScore != 80 {
		t.Errorf("expected risk score 80 from fallback to be reported, got %d", decision.RiskScore)
	}
}

// TestPolicyAuthorizer_PolicyDenyIsFinal is the other half of B3:
// policy narrows, it never widens.
func TestPolicyAuthorizer_PolicyDenyIsFinal(t *testing.T) {
	ctx := context.Background()
	authz := NewPolicyAuthorizer(riskyToolEngine(), &staticAuthorizer{allowed: true, risk: 90})

	decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{ID: "call-4", Name: "file_write"})
	if err != nil {
		t.Fatalf("Authorize returned error: %v", err)
	}
	if decision.Allowed {
		t.Fatal("policy denial was ignored when RBAC allowed the call")
	}
}

// TestPolicyAuthorizer_FallbackErrorFailsClosed guards the fail-closed
// contract: an authorizer that cannot decide must not produce an allow.
func TestPolicyAuthorizer_FallbackErrorFailsClosed(t *testing.T) {
	authz := NewPolicyAuthorizer(policy.NewEngine(), &errorAuthorizer{})
	if _, err := authz.Authorize(context.Background(), &mcp.AuthorizationCall{Name: "file_read"}); err == nil {
		t.Fatal("expected an error when the fallback authorizer fails")
	}
}

type errorAuthorizer struct{}

func (e *errorAuthorizer) Authorize(_ context.Context, _ *mcp.AuthorizationCall) (*mcp.AuthorizationDecision, error) {
	return nil, context.DeadlineExceeded
}

// -------------------------------------------------------------------------
// B1 — resources/read redaction must be applied per content item
// -------------------------------------------------------------------------

// TestGuardResourceResponse_MultiContentRedaction is B1.
//
// The old implementation concatenated every contents[].text, scanned the
// concatenation once, and wrote the redacted result back into contents[0]
// only. Consequences: (a) every item after the first was returned
// unredacted, and (b) contents[0] was replaced with the concatenation of
// all items, corrupting the payload.
func TestGuardResourceResponse_MultiContentRedaction(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false // redact rather than block, so we can inspect output

	guard := NewMCPResponseGuardWithConfig(cfg)

	resp := &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      42,
		Result: map[string]interface{}{
			"contents": []interface{}{
				map[string]interface{}{
					"uri":      "file:///a",
					"mimeType": "text/plain",
					"text":     "Customer SSN is 123-45-6789",
					"_meta":    map[string]interface{}{"keep": "me"},
				},
				map[string]interface{}{
					"uri":      "file:///b",
					"mimeType": "text/plain",
					"text":     "Backup key AKIAIOSFODNN7EXAMPLE",
				},
			},
		},
	}

	req := &mcp.JSONRPCRequest{JSONRPC: mcp.JSONRPCVersion, ID: 42, Method: "resources/read"}
	out := guardResourceResponse(context.Background(), guard, resp, "b1-session", req)
	if out == nil {
		t.Fatal("guardResourceResponse returned nil")
	}
	if out.Error != nil {
		t.Fatalf("expected a result, got error: %s", out.Error.Message)
	}

	data, err := json.Marshal(out.Result)
	if err != nil {
		t.Fatalf("failed to marshal result: %v", err)
	}
	var decoded struct {
		Contents []struct {
			URI  string                 `json:"uri"`
			Text string                 `json:"text"`
			Meta map[string]interface{} `json:"_meta"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}

	if len(decoded.Contents) != 2 {
		t.Fatalf("expected 2 content items to survive, got %d — contents were merged", len(decoded.Contents))
	}

	first, second := decoded.Contents[0], decoded.Contents[1]

	// Bypass check: item 2 must be redacted on its own.
	if strings.Contains(second.Text, "AKIAIOSFODNN7EXAMPLE") {
		t.Error("B1 REGRESSION: secret in contents[1] was NOT redacted — " +
			"only the first item is being scanned")
	}
	if !strings.Contains(second.Text, "[REDACTED]") {
		t.Errorf("expected contents[1] to contain the redaction placeholder, got %q", second.Text)
	}
	if strings.Contains(first.Text, "123-45-6789") {
		t.Error("B1 REGRESSION: PII in contents[0] was not redacted")
	}

	// Corruption check: no item may contain another item's text.
	if strings.Contains(first.Text, "Backup key") {
		t.Errorf("contents[0] was overwritten with the concatenation of all items: %q", first.Text)
	}
	if strings.Contains(second.Text, "Customer SSN") {
		t.Errorf("contents[1] was overwritten with the concatenation of all items: %q", second.Text)
	}

	// Round-trip check: unknown fields (annotations/_meta) must survive.
	if first.URI != "file:///a" {
		t.Errorf("expected contents[0].uri to be preserved, got %q", first.URI)
	}
	if first.Meta["keep"] != "me" {
		t.Errorf("expected contents[0]._meta to survive the round trip, got %#v", first.Meta)
	}
}

// -------------------------------------------------------------------------
// H8 — per-tool session cap must not be disabled by RPM == 0
// -------------------------------------------------------------------------

// TestToolRateLimiter_RPMZeroStillEnforcesSessionCap is H8.
//
// The old Check() returned early on `rpm <= 0`, before the
// MaxCallsPerToolPerSession block. Any tool without an explicit RPM —
// i.e. the fastest-moving, highest-volume tools — had its session cap
// silently disabled. The pre-existing tests missed it because the cap test
// used RPM=1000 and the RPM=0 test used cap=0.
func TestToolRateLimiter_RPMZeroStillEnforcesSessionCap(t *testing.T) {
	trl := NewToolRateLimiter(0, nil, 3) // no RPM limit, but a hard cap of 3

	for i := 0; i < 3; i++ {
		if err := trl.Check("h8-session", "bulk_tool"); err != nil {
			t.Fatalf("call %d should be allowed, got: %v", i+1, err)
		}
	}

	err := trl.Check("h8-session", "bulk_tool")
	if err == nil {
		t.Fatal("H8 REGRESSION: call 4 was allowed with RPM=0 and MaxCallsPerToolPerSession=3 — " +
			"the session cap is bypassed whenever RPM is unlimited")
	}
	if !isSessionLimitError(err) {
		t.Errorf("expected a session-limit error, got: %v", err)
	}

	// A different tool in the same session has its own budget.
	if err := trl.Check("h8-session", "other_tool"); err != nil {
		t.Errorf("cap for bulk_tool must not consume other_tool's budget: %v", err)
	}
	// A different session has its own budget.
	if err := trl.Check("h8-other-session", "bulk_tool"); err != nil {
		t.Errorf("cap must be per session, not per tool globally: %v", err)
	}
}

// TestGuardrail_AuthorizationDenialDoesNotConsumeRateBudget is the second
// half of H8: Guard 2b (authorization) must run before Guard 2c (per-tool
// rate limiting). Otherwise an unauthorized caller can burn a legitimate
// caller's budget from the same session, or exhaust its own cap on calls
// that were never going to execute.
func TestGuardrail_AuthorizationDenialDoesNotConsumeRateBudget(t *testing.T) {
	g := NewGuardrailMiddleware(GuardrailConfig{
		Enabled:                   true,
		PlatformTier:              tier.TierDeveloper,
		LogViolations:             false,
		MaxCallsPerToolPerSession: 5,
	}, "order-test")

	// Force Guard 2b to deny everything: a nil authorizer is fail-closed.
	g.toolAuth = nil

	g.toolRateLimiter = NewToolRateLimiter(1000, nil, 5)

	const sessionID = "order-session"
	g.mu.Lock()
	g.sessions[sessionID] = &sessionState{ID: sessionID, AgentID: "agent-1"}
	g.mu.Unlock()

	handler := g.GuardrailHandler(makeRealHandler())
	conn := makeTestConn(sessionID, "agent-1")

	for i := 0; i < 3; i++ {
		params := json.RawMessage(`{"name":"exec"}`)
		req := &mcp.JSONRPCRequest{ID: i + 1, Method: "tools/call", Params: params}
		resp := handler(conn, req)
		if resp == nil {
			t.Fatalf("call %d: expected a response", i+1)
		}
		if resp.Error == nil {
			t.Fatalf("call %d: expected authorization denial", i+1)
		}
	}

	// The rate limiter must have seen nothing: Guard 2c never ran.
	g.toolRateLimiter.mu.Lock()
	counts := g.toolRateLimiter.callCounts[sessionID]
	var observed int64
	if counts != nil {
		if c, ok := counts["exec"]; ok && c != nil {
			observed = *c
		}
	}
	g.toolRateLimiter.mu.Unlock()

	if observed != 0 {
		t.Fatalf("H8 REGRESSION: %d unauthorized calls consumed per-tool rate budget — "+
			"Guard 2c is running before Guard 2b", observed)
	}
}

// isSessionLimitError classifies a rate-limiter error without importing the
// sentinel by string comparison at call sites.
func isSessionLimitError(err error) bool {
	return strings.Contains(err.Error(), ErrPerToolSessionLimit)
}

// -------------------------------------------------------------------------
// H7 — BroadcastNotification must not deadlock against a queued writer
// -------------------------------------------------------------------------

// TestBroadcastNotification_SurvivesQueuedWriter is H7.
//
// The old implementation held t.mu.RLock() and then called t.getSession(),
// which acquires t.mu.RLock() again. sync.RWMutex forbids a recursive
// read-lock once a writer is pending: the writer waits for the outer read
// lock, and the inner read lock waits for the writer — a permanent
// deadlock. touchSession() takes the write lock on every non-init POST, so
// the writer was trivially reachable in production.
//
// This test hammers the write lock while broadcasting, and fails on a
// watchdog rather than hanging the suite.
func TestBroadcastNotification_SurvivesQueuedWriter(t *testing.T) {
	tr := NewStreamableHTTPTransport("127.0.0.1:0", nil)
	rec := httptest.NewRecorder()

	tr.mu.Lock()
	tr.sessions["live"] = &httpSession{id: "live", createdAt: time.Now(), lastSeen: time.Now()}
	tr.sseConns["live"] = []*sseConn{{w: rec, flusher: rec, canFlush: true}}
	tr.mu.Unlock()

	const iterations = 200
	done := make(chan struct{})

	go func() {
		defer close(done)

		// A writer that behaves like touchSession(): constant lock churn.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					tr.mu.Lock()
					tr.mu.Unlock()
				}
			}
		}()

		for i := 0; i < iterations; i++ {
			tr.BroadcastNotification("notifications/resources/updated", map[string]interface{}{"uri": "file:///y"})
		}
		close(stop)
		wg.Wait()
	}()

	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("H7 REGRESSION: BroadcastNotification deadlocked while a writer was queued " +
			"(recursive read-lock)")
	}
}

// TestBroadcastNotification_EventIDOnlyForLiveSessions covers the related
// MEDIUM finding: an orphaned connection must not be handed an event ID of
// 0, because a client would then replay from a bogus Last-Event-ID.
func TestBroadcastNotification_EventIDOnlyForLiveSessions(t *testing.T) {
	tr := NewStreamableHTTPTransport("127.0.0.1:0", nil)

	liveRec := httptest.NewRecorder()
	ghostRec := httptest.NewRecorder()

	tr.mu.Lock()
	tr.sessions["live"] = &httpSession{id: "live", createdAt: time.Now(), lastSeen: time.Now()}
	tr.sseConns["live"] = []*sseConn{{w: liveRec, flusher: liveRec, canFlush: true}}
	// No entry in tr.sessions for "ghost": the session was already reaped.
	tr.sseConns["ghost"] = []*sseConn{{w: ghostRec, flusher: ghostRec, canFlush: true}}
	tr.mu.Unlock()

	tr.BroadcastNotification("notifications/resources/updated", map[string]interface{}{"uri": "file:///x"})

	if live := liveRec.Body.String(); !strings.Contains(live, "id: ") {
		t.Errorf("live session should receive an event ID, got frame: %q", live)
	}
	if ghost := ghostRec.Body.String(); strings.Contains(ghost, "id: ") {
		t.Errorf("reaped session received an event ID (replay poisoning), got frame: %q", ghost)
	}
}

// TestSendToSession_IsScopedToOneSession proves per-session delivery: one
// tenant's resources/updated must not reach another tenant's stream.
func TestSendToSession_IsScopedToOneSession(t *testing.T) {
	tr := NewStreamableHTTPTransport("127.0.0.1:0", nil)

	recA := httptest.NewRecorder()
	recB := httptest.NewRecorder()

	tr.mu.Lock()
	tr.sessions["a"] = &httpSession{id: "a", createdAt: time.Now(), lastSeen: time.Now()}
	tr.sessions["b"] = &httpSession{id: "b", createdAt: time.Now(), lastSeen: time.Now()}
	tr.sseConns["a"] = []*sseConn{{w: recA, flusher: recA, canFlush: true}}
	tr.sseConns["b"] = []*sseConn{{w: recB, flusher: recB, canFlush: true}}
	tr.mu.Unlock()

	tr.SendToSession("a", "notifications/resources/updated", map[string]interface{}{"uri": "file:///a-only"})

	if recA.Body.Len() == 0 {
		t.Error("subscribed session received nothing")
	}
	if recB.Body.Len() != 0 {
		t.Errorf("B4 REGRESSION: unsubscribed session received another session's notification: %q", recB.Body.String())
	}
}

// -------------------------------------------------------------------------
// B4 — handler subscriptions are keyed per session
// -------------------------------------------------------------------------

// TestHandler_SubscriptionsArePerSession is B4.
//
// sessionKeyFromReq() used to return the literal "default" for every
// caller and NotifyResourceUpdated() broadcast globally, so any client
// could see — and unsubscribe — another client's subscriptions.
func TestHandler_SubscriptionsArePerSession(t *testing.T) {
	h := mcp.NewRequestHandler(nil, nil, nil)

	if err := h.ResourceReg.Register("file:///secret", "Secret", "", "text/plain",
		func(_ context.Context, uri string) (*mcp.ResourceContent, error) {
			return &mcp.ResourceContent{URI: uri, Text: "content"}, nil
		}); err != nil {
		t.Fatalf("failed to register resource: %v", err)
	}

	connA := &mcp.Connection{Session: &mcp.Session{ID: "session-a", AgentID: "agent-a"}}
	connB := &mcp.Connection{Session: &mcp.Session{ID: "session-b", AgentID: "agent-b"}}

	subscribeParams, _ := json.Marshal(map[string]string{"uri": "file:///secret"})
	subReq := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/subscribe",
		Params:  subscribeParams,
		ID:      1,
	}

	if resp := h.HandleRequest(connA, subReq); resp.Error != nil {
		t.Fatalf("session A subscribe failed: %s", resp.Error.Message)
	}

	subs := h.Subscribers("file:///secret")
	if len(subs) != 1 || subs[0] != "session-a" {
		t.Fatalf("B4 REGRESSION: expected exactly [session-a] subscribed, got %v "+
			"(a shared key makes every client a subscriber)", subs)
	}

	// Session B unsubscribing must not affect session A.
	unsubReq := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/unsubscribe",
		Params:  subscribeParams,
		ID:      2,
	}
	if resp := h.HandleRequest(connB, unsubReq); resp.Error != nil {
		t.Fatalf("session B unsubscribe failed: %s", resp.Error.Message)
	}
	if subs := h.Subscribers("file:///secret"); len(subs) != 1 || subs[0] != "session-a" {
		t.Fatalf("B4 REGRESSION: session B's unsubscribe removed session A's subscription: %v", subs)
	}

	// Notification routing must hit only session A.
	var mu sync.Mutex
	delivered := map[string]int{}
	h.SessionNotifyCallback = func(sessionID, method string, params interface{}) {
		mu.Lock()
		delivered[sessionID]++
		mu.Unlock()
	}
	h.NotifyResourceUpdated("file:///secret")

	mu.Lock()
	defer mu.Unlock()
	if delivered["session-a"] != 1 {
		t.Errorf("expected session-a to receive exactly one notification, got %d", delivered["session-a"])
	}
	if _, leaked := delivered["session-b"]; leaked {
		t.Error("B4 REGRESSION: session-b received a notification for session-a's subscription")
	}
}

// -------------------------------------------------------------------------
// H9 — CommonRules() must be opt-in, not default
// -------------------------------------------------------------------------

// TestEmbeddedServer_DoesNotDenyShellToolsByDefault is H9.
//
// NewEmbeddedServer() used to load policy.CommonRules(), whose first rules
// deny any tool literally named shell, bash, exec, cmd, rm, unlink or
// file_delete. Those names are common in third-party MCP servers, so every
// such tool was silently rejected out of the box.
func TestEmbeddedServer_DoesNotDenyShellToolsByDefault(t *testing.T) {
	ctx := context.Background()
	es := NewEmbeddedServer(nil)

	if got := es.PolicyEngine().RuleCount(); got != 0 {
		t.Fatalf("H9 REGRESSION: new embedded server starts with %d policy rules; "+
			"the default must be empty", got)
	}

	// No fallback authorizer: this isolates the policy engine's verdict.
	authz := NewPolicyAuthorizer(es.PolicyEngine(), nil)

	for _, tool := range []string{"shell", "bash", "exec", "cmd", "rm", "file_delete"} {
		decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{Name: tool})
		if err != nil {
			t.Fatalf("Authorize(%q) returned error: %v", tool, err)
		}
		if !decision.Allowed {
			t.Errorf("H9 REGRESSION: tool %q denied by default (%q)", tool, decision.Reason)
		}
	}

	// Opting in must restore the documented behaviour.
	es.EnableCommonPolicies()

	decision, err := authz.Authorize(ctx, &mcp.AuthorizationCall{Name: "shell"})
	if err != nil {
		t.Fatalf("Authorize after EnableCommonPolicies returned error: %v", err)
	}
	if decision.Allowed {
		t.Error("tool \"shell\" must be denied once common policies are explicitly enabled")
	}

	// A tool that does not collide with the common rule names stays allowed.
	decision, err = authz.Authorize(ctx, &mcp.AuthorizationCall{Name: "read_file"})
	if err != nil {
		t.Fatalf("Authorize(read_file) returned error: %v", err)
	}
	if !decision.Allowed {
		t.Errorf("unrelated tool read_file was denied by common policies: %q", decision.Reason)
	}
}
