// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Scanner Engine Delegation Tests
//
// Regression coverage for the pkg/scanner -> pkg/detectors delegation
// (approved 2026-11-25). Guards:
//   1. DefaultConfig delegates to the engine (526 patterns) and produces
//      findings for engine-only categories.
//   2. A fully-custom Config scans ONLY the configured patterns (the
//      "Config.Patterns is the pattern set" contract).
//   3. Default + AddPattern yields engine + custom findings.
//   4. Every engine pattern translates to a compilable *Pattern with a
//      non-empty category and a mapped severity.

package scanner

import (
	"regexp"
	"strings"
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

func TestDelegation_EnginePatternCount(t *testing.T) {
	if got, want := EnginePatternCount(), platformdetectors.TotalCompiledPatterns(); got != want {
		t.Fatalf("EnginePatternCount() = %d, want %d (detectors.TotalCompiledPatterns)", got, want)
	}
}

func TestDelegation_DefaultScan_HitsEngineCategory(t *testing.T) {
	s := New(nil) // DefaultConfig -> engine delegation
	findings := s.Scan("access ../../../etc/passwd")
	if len(findings) == 0 {
		t.Fatal("DefaultConfig should detect path traversal via engine delegation")
	}
	cats := map[Category]bool{}
	for _, f := range findings {
		cats[f.Pattern.Category] = true
	}
	if !cats[CategoryPathTraversal] {
		t.Errorf("expected a path-traversal category finding, got categories %v", cats)
	}
}

func TestDelegation_DefaultScan_SeverityTranslation(t *testing.T) {
	s := New(nil)
	findings := s.Scan("access ../../../etc/passwd")
	found := false
	for _, f := range findings {
		if f.Pattern.Name == "traversal_dotdot_slash" {
			found = true
			if f.Pattern.Severity != High {
				t.Errorf("traversal_dotdot_slash severity = %v, want High", f.Pattern.Severity)
			}
		}
	}
	if !found {
		t.Error("engine pattern traversal_dotdot_slash should be resolvable via delegation")
	}
}

func TestDelegation_CustomConfig_ScansOnlyConfigured(t *testing.T) {
	s := New(&Config{
		Patterns: []*Pattern{
			{Name: "cc", Regex: regexp.MustCompile(`\b4[0-9]{12}(?:[0-9]{3})?\b`), Severity: Critical, Category: CategoryFinancial},
		},
		BlockThreshold: High,
		LogFindings:    false,
		MaxFindings:    100,
	})
	findings := s.Scan("card: 4111111111111111, secret: ../../../etc/passwd")
	if len(findings) != 1 {
		t.Fatalf("custom-config scan = %d findings, want 1 (engine must NOT run)", len(findings))
	}
	if findings[0].Pattern.Name != "cc" {
		t.Errorf("pattern = %s, want cc", findings[0].Pattern.Name)
	}
}

func TestDelegation_DefaultPlusAddPattern(t *testing.T) {
	s := New(nil)
	s.AddPattern(&Pattern{
		Name:        "custom_marker_xyzzy",
		Regex:       regexp.MustCompile(`\bXYZZY-SENTINEL-\d+\b`),
		Severity:    High,
		Category:    CategoryCredential,
		Description: "delegation test sentinel",
	})
	content := "access ../../../etc/passwd and XYZZY-SENTINEL-42"
	findings := s.Scan(content)
	sawEngine, sawCustom := false, false
	for _, f := range findings {
		if f.Pattern.Category == CategoryPathTraversal {
			sawEngine = true
		}
		if f.Pattern.Name == "custom_marker_xyzzy" {
			sawCustom = true
		}
	}
	if !sawEngine {
		t.Error("engine findings missing after AddPattern on default config")
	}
	if !sawCustom {
		t.Error("custom pattern finding missing after AddPattern on default config")
	}
}

func TestDelegation_AllEnginePatternsTranslate(t *testing.T) {
	loadEngine()
	if len(enginePats) == 0 {
		t.Fatal("no engine patterns loaded")
	}
	for _, p := range enginePats {
		if p.Regex == nil {
			t.Errorf("pattern %s: regex not compiled", p.Name)
		}
		if p.Category == "" || strings.TrimSpace(string(p.Category)) == "" {
			t.Errorf("pattern %s: category empty", p.Name)
		}
		if p.Severity < Info || p.Severity > Critical {
			t.Errorf("pattern %s: severity out of range: %d", p.Name, p.Severity)
		}
	}
}

func TestDelegation_ScanFastEarlyExit(t *testing.T) {
	s := New(nil)
	findings := s.ScanFast("harmless text then " + strings.Repeat("../../", 2) + "etc/passwd")
	if len(findings) == 0 {
		t.Fatal("ScanFast should detect path traversal")
	}
}
