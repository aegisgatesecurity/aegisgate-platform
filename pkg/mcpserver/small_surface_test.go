// SPDX-License-Identifier: Apache-2.0
// Small-surface coverage: policy authorizer helpers, rate-limiter setters,
// server policy accessors, and result-string placeholder.

package mcpserver

import (
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisguard/pkg/policy"
)

func TestJoinRules(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"", "x", "x"},
		{"x", "", "x"},
		{"a,b", "c", "a,b,c"},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := joinRules(c.a, c.b); got != c.want {
			t.Errorf("joinRules(%q,%q) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
	if firstNonEmpty("", "", "z", "y") != "z" {
		t.Error("firstNonEmpty: want z")
	}
	if firstNonEmpty() != "" {
		t.Error("firstNonEmpty(): want empty")
	}
}

func TestToolRateLimiter_SettersAndCleanup(t *testing.T) {
	trl := NewToolRateLimiter(60, nil, 100)
	trl.SetDefaultRPM(42)
	trl.SetMaxCallsPerToolPerSession(7)
	if trl.defaultRPM != 42 {
		t.Errorf("defaultRPM = %d, want 42", trl.defaultRPM)
	}
	if trl.maxCallsPerToolPerSession != 7 {
		t.Errorf("maxCallsPerToolPerSession = %d, want 7", trl.maxCallsPerToolPerSession)
	}
	// Cleanup with a long maxIdle removes nothing; with 0 removes everything.
	trl.CleanupStale(time.Hour)
	trl.CleanupStale(0)
}

func TestEmbeddedServer_AddPolicyRuleAndPolicy(t *testing.T) {
	es := NewEmbeddedServer(DefaultConfig())
	t.Cleanup(func() { es.Stop() })

	es.AddPolicyRule(policy.Rule{
		ID:          "r1",
		Name:        "deny-shell",
		Description: "test rule",
		Condition:   policy.RuleCondition{ToolNames: []string{"shell"}},
		Action:      policy.RuleAction{DenyReason: "shell is reserved"},
		Priority:    10,
		Enabled:     true,
	})
	es.AddPolicy(policy.Policy{
		ID:      "p1",
		Name:    "base",
		Rules:   []policy.Rule{{ID: "r2", Name: "x", Enabled: true}},
		Enabled: true,
	})
	// Evaluate must be able to consider the added rules (no panic, and a
	// deny rule fires on the matching tool).
	dec := es.PolicyEngine().Evaluate(t.Context(), &policy.EvaluationContext{
		ToolName: "shell",
	})
	if dec.Allowed {
		t.Error("deny rule did not fire for tool 'shell'")
	}
}

func TestUpdateResultString(t *testing.T) {
	// Placeholder API: must not panic on any input.
	updateResultString(nil, "x")
	updateResultString(map[string]interface{}{"a": 1}, "y")
}
