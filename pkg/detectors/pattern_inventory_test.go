// SPDX-License-Identifier: Apache-2.0
// Pattern-inventory pinning (founder-approved 2026-11-28): every compiled
// pattern set is asserted to its EXACT landed size. If a refactor, merge,
// or cleanup drops or duplicates a single pattern anywhere, this test fails
// — silent pattern loss was previously undetectable.
//
// Note on the "R1: 42 gap-closure patterns" figure: the Rampart R1 port
// landed across MULTIPLE pattern sets (gap + context-manipulation + malware
// + evasion + OT + social-engineering, per the provenance markers in the
// source), so no single set equals 42. What this test pins is the landed
// inventory itself, which is the property that matters for regression.

package detectors

import "testing"

func TestPatternInventoryPinned(t *testing.T) {
	type set struct {
		name  string
		got   int
		count int
	}
	sets := []set{
		{"gap-closure", len(CompiledGapPatterns), 20},
		{"context-manipulation", len(CompiledContextManipulationPatterns), 7},
		{"injection", len(CompiledInjectionPatterns), 24},
		{"malware", len(CompiledMalwarePatterns), 16},
		{"evasion", len(CompiledEvasionPatterns), 15},
		{"data-exfil", len(CompiledDataExfilPatterns), 39},
		{"social-engineering", len(CompiledSocialEngineeringPatterns), 16},
		{"xss-request", len(CompiledXSSRequestPatterns), 10},
		{"prompt-injection-request", len(CompiledPromptInjectionRequestPatterns), 32},
		{"rag", len(CompiledRAGPatterns), 20},
		{"ot-protocol", len(CompiledOTProtocolPatterns), 9},
		{"agent-poisoning", len(CompiledAgentPoisoningPatterns), 5},
		{"compliance", len(CompiledCompliancePatterns), 100},
	}
	total := 0
	for _, s := range sets {
		if s.count <= 0 {
			t.Errorf("pattern set %s is EMPTY — ported inventory lost", s.name)
		}
		if s.got != s.count {
			t.Errorf("pattern set %s: %d patterns, want exactly %d (inventory drift)", s.name, s.got, s.count)
		}
		total += s.got
	}
	if total != 313 {
		t.Errorf("total pinned inventory: %d, want 313", total)
	}
}
