// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Scanner Engine Delegation
//
// Bridges the Platform's pkg/scanner public API onto the pkg/detectors
// detection engine (the ported aegisgate-scanner engine: 526 patterns,
// 21 categories, merged-regex categories, keyword pre-filtering).
//
// Delegation semantics (approved 2026-11-25):
//   - DefaultPatterns() is sourced from detectors.AllPatternDefs() —
//     translated into the legacy *Pattern shape so no call site changes.
//   - Scanner.Scan()/ScanFast() run detectors.DetectAll() (engine matches)
//     plus a legacy-style loop for any pattern whose Name is NOT an engine
//     pattern (custom patterns registered via AddPattern/CompilePattern or
//     a custom Config.Patterns list). Findings are merged and sorted by
//     position; engine matches are never duplicated.
//   - The pre-delegation 303-pattern table was purged in the sanitize pass (2026-11-27); the engine is the single source.
//     (deprecated, not used by DefaultConfig) per the withdrawal precedent:
//     hard-disable, don't rip out. Purge decision deferred to the sanitize
//     pass after parity tests prove coverage.

package scanner

import (
	"regexp"
	"sort"
	"sync"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

// engine category constants (mirrors pkg/detectors.Category values so
// GetFindingsByCategory filtering works against engine findings).
const (
	CategorySecrets             Category = "secrets"
	CategoryPIIUSCore           Category = "pii-us-core"
	CategoryPIIUSExtended       Category = "pii-us-extended"
	CategoryPIIFinancial        Category = "pii-financial"
	CategoryPIIInternational    Category = "pii-international"
	CategoryDangerousFunction   Category = "dangerous_function"
	CategoryOT                  Category = "ot-protocols"
	CategoryRAG                 Category = "rag"
	CategoryPromptLeakage       Category = "prompt-leakage"
	CategoryPathTraversal       Category = "path-traversal"
	CategoryInjection           Category = "injection"
	CategoryContextManipulation Category = "context-manipulation"
	CategoryMalware             Category = "malware"
	CategoryEvasion             Category = "evasion"
	CategoryDataExfil           Category = "data-exfil"
	CategorySocialEngineering   Category = "social-engineering"
)

// NOTE: CategoryXSS ("XSS") and CategoryAgentPoisoning ("AgentPoisoning")
// predate delegation and are retained unchanged for custom patterns; engine
// xss / agent-poisoning matches carry the lowercase detectors string values.

// NOTE: the pre-existing CategoryCompliance ("Compliance") is retained;
// engine compliance matches map to the string "compliance" below. Both
// constants coexist; new code should use the engine-style constants.

var (
	engineOnce  sync.Once
	enginePats  []*Pattern // translated engine pattern set (name == detectors PatternDef name)
	engineNames map[string]bool
)

// severityFromEngine maps a detectors.Severity string to the scanner's
// int-ordered Severity. Unknown values map to Info (safe default: the
// scanner's own ordering treats Info as the lowest level).
func severityFromEngine(sev platformdetectors.Severity) Severity {
	switch sev {
	case platformdetectors.SeverityCritical:
		return Critical
	case platformdetectors.SeverityHigh:
		return High
	case platformdetectors.SeverityMedium:
		return Medium
	case platformdetectors.SeverityLow:
		return Low
	default:
		return Info
	}
}

// categoryFromEngine maps a detectors.Category to the scanner's Category
// string type. The string values match the detectors constants exactly, so
// callers filtering by the engine-style constants (above) get engine matches;
// the legacy coarse categories (CategoryPII, CategoryCredential, ...) remain
// valid for custom patterns.
func categoryFromEngine(cat platformdetectors.Category) Category {
	return Category(cat)
}

// loadEngine lazily translates the full detectors pattern set into legacy
// *Pattern values. Runs once; the 526 regexes compile here.
func loadEngine() {
	engineOnce.Do(func() {
		defs := platformdetectors.AllPatternDefsCategorized()
		pats := make([]*Pattern, 0, len(defs))
		names := make(map[string]bool, len(defs))
		for i := range defs {
			def := &defs[i]
			re, err := regexp.Compile(def.Regex)
			if err != nil {
				// Pattern is already validated by the engine's own
				// compilation; a failure here is a translation bug.
				// Skip defensively rather than panic in the scan path.
				continue
			}
			pats = append(pats, &Pattern{
				Name:        def.Name,
				Regex:       re,
				Severity:    severityFromEngine(def.Severity),
				Category:    categoryFromEngine(def.Category),
				Description: def.Description,
			})
			names[def.Name] = true
		}
		enginePats = pats
		engineNames = names
	})
}

// EnginePatternCount returns the number of engine patterns available for
// delegation (equals detectors.TotalCompiledPatterns once loaded).
func EnginePatternCount() int {
	loadEngine()
	return len(enginePats)
}

// DefaultPatterns returns the default scanner pattern set, now sourced from
// the pkg/detectors engine (526 patterns across 21 categories). The
// returned slice is shared and MUST NOT be mutated by callers; use
// AddPattern/CompilePattern on a Scanner instance instead.
func DefaultPatterns() []*Pattern {
	loadEngine()
	return enginePats
}

// enginePatternByName resolves the translated *Pattern for an engine match.
func enginePatternByName(name string) *Pattern {
	loadEngine()
	for _, p := range enginePats {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// customPatterns returns the subset of config.Patterns that are NOT engine
// patterns (i.e., runtime-registered or explicitly configured custom rules).
func (s *Scanner) customPatterns() []*Pattern {
	loadEngine()
	var custom []*Pattern
	for _, p := range s.config.Patterns {
		if p == nil || p.Regex == nil {
			continue
		}
		if !engineNames[p.Name] {
			custom = append(custom, p)
		}
	}
	return custom
}

// scanEngine delegates to detectors.DetectAll and translates the matches
// into legacy Findings. Honors MaxFindings; returns findings sorted by
// position. includeCtx controls context extraction (off for the hot path).
func (s *Scanner) scanEngine(content string, includeCtx bool, earlyExitBlock bool) []Finding {
	matches := platformdetectors.DetectAll(content)
	if len(matches) == 0 {
		return nil
	}

	var findings []Finding
	for _, m := range matches {
		if s.config.MaxFindings > 0 && len(findings) >= s.config.MaxFindings {
			break
		}
		pat := enginePatternByName(m.Category)
		if pat == nil {
			// Merged-regex fallback (see detectWithMerged): a match on
			// text >= 4KB can arrive with m.Category set to the merged
			// CATEGORY name (e.g. "dangerous-function") instead of a
			// specific pattern name. Never drop these findings —
			// synthesize a group-level Pattern so the detection
			// survives with degraded (category-level) metadata.
			// (2026-11-25, found by Validation B parity testing.)
			pat = &Pattern{
				Name:        string(m.Category),
				Severity:    severityFromEngine(m.Severity),
				Category:    Category(m.Category),
				Description: "merged-regex fallback: category-level match (pattern name unavailable)",
			}
		}
		finding := Finding{
			Pattern:  pat,
			Match:    m.Value,
			Position: m.Index,
		}
		if includeCtx {
			finding.Context = s.extractContext(content, m.Index, m.End)
		}
		findings = append(findings, finding)
		if s.config.LogFindings {
			s.logFinding(finding)
		}
		if earlyExitBlock && ShouldBlock(pat.Severity) {
			break
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].Position < findings[j].Position
	})
	return findings
}

// hasEnginePatterns reports whether the configured pattern set includes any
// engine pattern. Custom-only configurations (e.g., a Config built with a
// hand-rolled pattern list) are scanned legacy-style ONLY — the engine is
// not run — preserving the "Config.Patterns is the pattern set" contract.
// The default configuration (engine-derived DefaultPatterns) delegates
// fully; AddPattern on top of a default config yields engine + custom.
func (s *Scanner) hasEnginePatterns() bool {
	loadEngine()
	for _, p := range s.config.Patterns {
		if p != nil && engineNames[p.Name] {
			return true
		}
	}
	return false
}

// scanCustom runs the legacy per-pattern loop over custom (non-engine)
// patterns only. Semantics preserved from the pre-delegation implementation.
func (s *Scanner) scanCustom(content string, includeCtx bool, firstMatchOnly bool, earlyExitBlock bool) []Finding {
	var findings []Finding
	for _, pattern := range s.customPatterns() {
		var locs [][]int
		if firstMatchOnly {
			if loc := pattern.Regex.FindStringIndex(content); loc != nil {
				locs = [][]int{loc}
			}
		} else {
			locs = pattern.Regex.FindAllStringIndex(content, -1)
		}
		for _, matchIdx := range locs {
			if s.config.MaxFindings > 0 && len(findings) >= s.config.MaxFindings {
				return findings
			}
			match := content[matchIdx[0]:matchIdx[1]]
			finding := Finding{
				Pattern:  pattern,
				Match:    match,
				Position: matchIdx[0],
			}
			if includeCtx {
				finding.Context = s.extractContext(content, matchIdx[0], matchIdx[1])
			}
			findings = append(findings, finding)
			if s.config.LogFindings {
				s.logFinding(finding)
			}
			if earlyExitBlock && ShouldBlock(pattern.Severity) {
				return findings
			}
		}
	}
	return findings
}
