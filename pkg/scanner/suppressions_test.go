// SPDX-License-Identifier: Apache-2.0
// Tests for the ported inline suppression support (GAP 8 / Phase 1D).
// Provenance: adapted from aegisgate-scanner suppressions tests.

package scanner

import (
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

func findingAt(ruleID string, line int) GitFinding {
	return GitFinding{RuleID: ruleID, Line: line, Severity: platformdetectors.SeverityHigh}
}

func TestParseSuppressions_Basic(t *testing.T) {
	content := "# aegisgate-ignore: secret_aws_key\nsome code\n"
	sups := ParseSuppressions(content)
	if len(sups) != 1 {
		t.Fatalf("expected 1 suppression, got %d", len(sups))
	}
	if sups[0].RuleID != "secret_aws_key" {
		t.Errorf("rule = %q, want secret_aws_key", sups[0].RuleID)
	}
	if sups[0].Line != 1 {
		t.Errorf("line = %d, want 1", sups[0].Line)
	}
}

func TestParseSuppressions_MultipleStyles(t *testing.T) {
	content := "// aegisgate-ignore: rule_a\n" +
		"<!-- aegisgate-ignore: rule_b -->\n" +
		"/* aegisgate-ignore: rule_c */\n" +
		"# aegisgate-ignore: all\n"
	sups := ParseSuppressions(content)
	if len(sups) != 4 {
		t.Fatalf("expected 4 suppressions across comment styles, got %d", len(sups))
	}
	want := map[string]int{"rule_a": 1, "rule_b": 2, "rule_c": 3, "all": 4}
	for _, s := range sups {
		if want[s.RuleID] != s.Line {
			t.Errorf("suppression %q at line %d, want line %d", s.RuleID, s.Line, want[s.RuleID])
		}
	}
}

func TestParseSuppressions_None(t *testing.T) {
	if got := ParseSuppressions("just normal code\n"); len(got) != 0 {
		t.Errorf("expected 0 suppressions, got %d", len(got))
	}
}

func TestApplySuppressions_CurrentAndNextLine(t *testing.T) {
	findings := []GitFinding{
		findingAt("secret_aws_key", 1), // suppression is on line 1
		findingAt("secret_aws_key", 2), // covered: next-line rule
		findingAt("secret_aws_key", 3), // NOT covered
	}
	sups := ParseSuppressions("# aegisgate-ignore: secret_aws_key\nx\ny\n")
	filtered := ApplySuppressions(findings, sups)
	if len(filtered) != 1 {
		t.Fatalf("expected 1 finding to survive, got %d", len(filtered))
	}
	if filtered[0].Line != 3 {
		t.Errorf("surviving finding should be line 3, got %d", filtered[0].Line)
	}
}

func TestApplySuppressions_AllKeyword(t *testing.T) {
	findings := []GitFinding{
		findingAt("secret_aws_key", 2),
		findingAt("pii_ssn", 2),
		findingAt("secret_aws_key", 5), // untouched
	}
	sups := ParseSuppressions("# aegisgate-ignore: all\nx\ny\nz\nw\n")
	filtered := ApplySuppressions(findings, sups)
	if len(filtered) != 1 || filtered[0].Line != 5 {
		t.Fatalf("expected only the line-5 finding to survive, got %+v", filtered)
	}
}

func TestApplySuppressions_OtherRuleUnaffected(t *testing.T) {
	findings := []GitFinding{findingAt("secret_aws_key", 2)}
	sups := ParseSuppressions("# aegisgate-ignore: pii_ssn\nx\n")
	filtered := ApplySuppressions(findings, sups)
	if len(filtered) != 1 {
		t.Errorf("suppression for a different rule must not filter this finding")
	}
}

func TestApplySuppressions_Empty(t *testing.T) {
	findings := []GitFinding{findingAt("secret_aws_key", 1)}
	if got := ApplySuppressions(findings, nil); len(got) != 1 {
		t.Errorf("no suppressions = no filtering, got %d", len(got))
	}
}
