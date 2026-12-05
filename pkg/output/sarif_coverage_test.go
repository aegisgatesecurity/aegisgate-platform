package output

import (
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	scanner "github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// Coverage 95% stretch: SARIF tag mapping and severity mapping —
// every category family, the ml layer tag, and all severity levels.
func TestBuildRuleTagsFamilies(t *testing.T) {
	cases := map[string][]string{
		"ml-prompt-injection": {"prompt-injection", "owasp-llm01"},
		"secrets":             {"secrets", "credentials"},
		"pii-us-core":         {"pii", "privacy"},
		"xss":                 {"xss", "injection"},
		"compliance":          {"compliance"},
		"ot-protocols":        {"ot", "ics"},
		"unknown-category":    {"security"}, // fallback: base tag only
	}
	for cat, wants := range cases {
		f := scanner.GitFinding{Category: cat}
		tags := buildRuleTags(f)
		for _, w := range wants {
			found := false
			for _, tag := range tags {
				if tag == w {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("category %q: missing tag %q in %v", cat, w, tags)
			}
		}
	}
	// The ml detection layer adds the "ml" tag regardless of category.
	ml := buildRuleTags(scanner.GitFinding{Category: "xss", DetectionLayer: "ml"})
	hasML := false
	for _, tag := range ml {
		if tag == "ml" {
			hasML = true
		}
	}
	if !hasML {
		t.Errorf("ml layer tag missing: %v", ml)
	}
}

func TestSeverityToSARIFLevel(t *testing.T) {
	cases := map[platformdetectors.Severity]string{
		platformdetectors.SeverityCritical: "error",
		platformdetectors.SeverityHigh:     "error",
		platformdetectors.SeverityMedium:   "warning",
		platformdetectors.SeverityLow:      "note",
	}
	for sev, want := range cases {
		if got := severityToSARIFLevel(sev); got != want {
			t.Errorf("severity %v: %q, want %q", sev, got, want)
		}
	}
}
