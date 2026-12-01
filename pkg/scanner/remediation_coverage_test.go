package scanner

import (
	"strings"
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

// Coverage 95% stretch: getRemediation — every prefix family, the
// category fallback, and the severity defaults. Remediation text is
// user-facing security guidance; wrong-family matches matter.
func TestGetRemediationFamilies(t *testing.T) {
	cases := []struct {
		ruleID string
		want   string
	}{
		{"secret_aws_key", "secrets manager"},
		{"pii_email", "pseudonymization"},
		{"prompt_injection_rag", "structured prompts"},
		{"dangerous_eval", "sandboxed interpreter"},
		{"xss_dom", "content security policy"},
		{"ot_modbus", "isolated from it networks"},
		{"compliance_hipaa", "relevant framework"},
		{"owasp_llm_01", "relevant framework"},
		{"toxicity_hate", "training data"},
	}
	for _, tc := range cases {
		got := getRemediation("whatever", tc.ruleID, platformdetectors.SeverityMedium)
		if !strings.Contains(strings.ToLower(got), tc.want) {
			t.Errorf("rule %q: guidance missing %q: %q", tc.ruleID, tc.want, got)
		}
	}
}

func TestGetRemediationSeverityDefaults(t *testing.T) {
	crit := getRemediation("nope", "unmatched_rule", platformdetectors.SeverityCritical)
	if !strings.Contains(crit, "CRITICAL") {
		t.Errorf("critical default: %q", crit)
	}
	high := getRemediation("nope", "unmatched_rule", platformdetectors.SeverityHigh)
	if !strings.Contains(high, "HIGH") {
		t.Errorf("high default: %q", high)
	}
	// Rule-level guidance takes precedence over category-level.
	if getRemediation("cat", "some_known_rule", platformdetectors.SeverityMedium) == "" {
		t.Fatal("remediation must never be empty")
	}
}
