// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Policy Authorizer
// =========================================================================
//
// Bridges the upstream policy.Engine to the MCP ToolAuthorizer interface.
// Evaluates fine-grained policy rules (time windows, parameter patterns,
// risk modifiers, agent roles) AND composes the result with the underlying
// role-based authorizer using AND semantics: a tool call is allowed only
// if BOTH the role/permission check and the policy engine allow it.
//
// Ordering matters here. The fallback authorizer is what computes the real
// risk score for a tool call, so it is consulted *first*. Its risk score is
// then fed into the policy engine's EvaluationContext, which is what makes
// RiskAbove conditions (e.g. the "high-risk-alert" common rule) able to
// fire at all.
//
// Ported from aegisgate-mcp standalone PolicyAuthorizer pattern, corrected
// so that policy evaluation can never shadow role-based authorization.
// =========================================================================

package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
	"github.com/aegisgatesecurity/aegisguard/pkg/policy"
)

// PolicyAuthorizer wraps a policy.Engine to implement mcp.ToolAuthorizer.
// It evaluates policies in addition to the fallback authorizer, allowing
// fine-grained rules like "agent A can only call file_read with paths
// matching /opt/ics/*" or "shell commands blocked outside business hours".
//
// Authorization is fail-closed and composed with AND:
//   - fallback denies  -> denied (policy cannot override an RBAC denial)
//   - policy denies    -> denied (policy can only narrow, never widen)
//   - both allow       -> allowed
type PolicyAuthorizer struct {
	Engine *policy.Engine
	// Fallback is the role/permission based authorizer. It is always
	// consulted first because it produces the risk score that policy
	// conditions depend on. When nil, risk is treated as 0 and the policy
	// engine alone decides.
	Fallback mcp.ToolAuthorizer
}

// NewPolicyAuthorizer creates a policy-based authorizer.
// If fallback is nil, calls are authorized by the policy engine alone.
func NewPolicyAuthorizer(engine *policy.Engine, fallback mcp.ToolAuthorizer) *PolicyAuthorizer {
	return &PolicyAuthorizer{
		Engine:   engine,
		Fallback: fallback,
	}
}

// Authorize implements mcp.ToolAuthorizer.
//
// Sequence:
//  1. Consult the fallback (role-based) authorizer to obtain the risk score
//     and the role/permission decision.
//  2. If the fallback denied, deny — policy may not widen permissions.
//  3. Evaluate the policy engine with the fallback's risk score.
//  4. If the policy denied, deny — policy may narrow permissions.
//  5. Otherwise allow, reporting the combined risk score.
func (p *PolicyAuthorizer) Authorize(ctx context.Context, call *mcp.AuthorizationCall) (*mcp.AuthorizationDecision, error) {
	if call == nil {
		return nil, fmt.Errorf("authorization call is nil")
	}

	// --- Step 1: role/permission check, and the source of the risk score ---
	riskScore := 0
	fallbackReason := ""
	fallbackRule := ""
	// Assigned from the fallback decision below when a fallback authorizer
	// is configured; read only inside that branch.
	var fallbackAllowed bool

	if p.Fallback != nil {
		fbDecision, err := p.Fallback.Authorize(ctx, call)
		if err != nil {
			// Fail closed: an authorizer that cannot decide must not allow.
			return nil, fmt.Errorf("fallback authorizer failed for tool %q: %w", call.Name, err)
		}
		if fbDecision == nil {
			// A nil decision with a nil error is a contract violation.
			return nil, fmt.Errorf("fallback authorizer returned nil decision for tool %q", call.Name)
		}
		fallbackAllowed = fbDecision.Allowed
		riskScore = fbDecision.RiskScore
		fallbackReason = fbDecision.Reason
		fallbackRule = fbDecision.MatchedRule

		// --- Step 2: RBAC denial is final ---
		if !fallbackAllowed {
			return &mcp.AuthorizationDecision{
				Allowed:     false,
				Reason:      firstNonEmpty(fallbackReason, "denied by role-based authorization"),
				RiskScore:   riskScore,
				MatchedRule: fallbackRule,
			}, nil
		}
	}

	// No policy engine configured: the role-based decision stands.
	if p.Engine == nil || p.Engine.RuleCount() == 0 {
		return &mcp.AuthorizationDecision{
			Allowed:     true,
			Reason:      firstNonEmpty(fallbackReason, "no policy rules configured"),
			RiskScore:   riskScore,
			MatchedRule: fallbackRule,
		}, nil
	}

	// --- Step 3: evaluate policy with the real risk score ---
	evalCtx := &policy.EvaluationContext{
		ToolName:  call.Name,
		SessionID: call.SessionID,
		AgentID:   call.AgentID,
		RiskScore: riskScore,
		Params:    call.Parameters,
		Timestamp: time.Now(),
	}

	decision := p.Engine.Evaluate(ctx, evalCtx)

	combinedRisk := riskScore + decision.ModifiedRisk
	policyRules := strings.Join(decision.MatchedRules, ",")

	// --- Step 4: policy denial is also final (policy narrows, never widens) ---
	if !decision.Allowed {
		return &mcp.AuthorizationDecision{
			Allowed:     false,
			Reason:      firstNonEmpty(decision.Reason, "denied by policy engine"),
			RiskScore:   combinedRisk,
			MatchedRule: policyRules,
		}, nil
	}

	// --- Step 5: allowed by both ---
	reason := decision.Reason
	if reason == "" || reason == "allowed by default" {
		reason = firstNonEmpty(fallbackReason, "allowed")
	}

	return &mcp.AuthorizationDecision{
		Allowed:     true,
		Reason:      reason,
		RiskScore:   combinedRisk,
		MatchedRule: joinRules(fallbackRule, policyRules),
	}, nil
}

// firstNonEmpty returns the first non-empty string, or "" if all are empty.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// joinRules merges two comma-separated rule lists without duplicates.
func joinRules(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "," + b
}
