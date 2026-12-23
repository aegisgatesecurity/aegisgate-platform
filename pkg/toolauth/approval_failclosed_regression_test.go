package toolauth

// Regression tests for the 2026-12-23 toolauth audit (origin: the external
// GHSA-4cxw-q46q-c9xh report chain — the approval-wiring question it raised).
//
// The audit found two structural flaws in the authorization engine:
//
//  1. FAIL-OPEN via unweighted names: RequireApproval triggered only when
//     the risk score crossed the policy's risk-level threshold. The scorer's
//     weight table knew "code_execute" but NOT the actual registered tool
//     names code_execute_go/py/js — so those scored base-50, stayed below the
//     Critical threshold (90), and the Allow:true policy authorized arbitrary
//     code execution with ZERO approval.
//  2. PHANTOM approval: no approval-grant mechanism existed anywhere —
//     "requires approval" was a permanent deny with no path to approve,
//     for the weighted names that did hit the gate.
//
// The fix: approval is evidence-based and UNCONDITIONAL (RequireApproval
// denies unless ApprovalEvidence is attached, regardless of score), and the
// scorer's base derives from the POLICY risk level for unweighted names, so
// weight-table coverage can never silently downgrade a Critical tool.
//
// Any change that reintroduces score-conditioned approval fails here.

import (
	"context"
	"testing"
)

func approvalMatrix() *Matrix {
	m := NewMatrix()
	m.AddPolicy("code_execute_go", ToolPolicy{Allow: true, RequireApproval: true, RiskLevel: RiskLevelCritical})
	m.AddPolicy("code_execute_py", ToolPolicy{Allow: true, RequireApproval: true, RiskLevel: RiskLevelCritical})
	m.AddPolicy("code_execute_js", ToolPolicy{Allow: true, RequireApproval: true, RiskLevel: RiskLevelCritical})
	m.AddPolicy("shell_command", ToolPolicy{Allow: true, RequireApproval: true, RiskLevel: RiskLevelCritical})
	m.AddPolicy("file_read", ToolPolicy{Allow: true, RequireApproval: false, RiskLevel: RiskLevelLow})
	return m
}

func TestRequireApproval_FailOpenBypassDenied(t *testing.T) {
	// THE audit finding: unweighted critical tool names scored base-50,
	// skipped the (previously score-conditioned) approval gate, and were
	// authorized. Approval must now be unconditional.
	m := approvalMatrix()
	for _, name := range []string{"code_execute_go", "code_execute_py", "code_execute_js"} {
		d, err := m.Authorize(context.Background(), &ToolCall{Name: name, Role: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		if d.Allow {
			t.Fatalf("FAIL-OPEN REGRESSION: %s authorized without approval evidence (decision: %+v)", name, d)
		}
	}
}

func TestRequireApproval_WeightedNameDeniedWithoutEvidence(t *testing.T) {
	m := approvalMatrix()
	d, err := m.Authorize(context.Background(), &ToolCall{Name: "shell_command"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Allow {
		t.Fatal("shell_command authorized without approval evidence")
	}
}

func TestRequireApproval_EvidenceGrantsAccess(t *testing.T) {
	// The phantom-approval fix: an explicit human approval attached to the
	// call satisfies the gate. (The approval flow itself is a product
	// surface; the engine requires the evidence, whoever attaches it.)
	m := approvalMatrix()
	d, err := m.Authorize(context.Background(), &ToolCall{
		Name: "code_execute_go",
		Approval: &ApprovalEvidence{
			ApprovedBy: "j.colvin",
			ApprovedAt: "2026-12-23T18:00:00Z",
			Token:      "approval-1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allow {
		t.Fatalf("call with explicit approval evidence denied: %+v", d)
	}
}

func TestUnweightedNameInheritsPolicyRiskLevel(t *testing.T) {
	// Coverage-proof scorer: an unweighted tool with a Critical policy must
	// score Critical-tier (>=90), not the neutral base-50 that made the
	// original bypass possible.
	m := approvalMatrix()
	score := m.riskScorer.Score(&ToolCall{Name: "code_execute_go"})
	if score < 90 {
		t.Fatalf("unweighted Critical tool scored %d (<90) — weight-table coverage gap returned", score)
	}
}

func TestNonApprovalToolStillAllowed(t *testing.T) {
	// Low-risk tools without RequireApproval keep working — the fix must
	// not fail-closed the whole matrix.
	m := approvalMatrix()
	d, err := m.Authorize(context.Background(), &ToolCall{Name: "file_read"})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allow {
		t.Fatalf("file_read (no approval required) denied: %+v", d)
	}
}
