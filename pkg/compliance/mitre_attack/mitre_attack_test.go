package mitre_attack

import (
	"testing"
)

// Registry-shape test: the module registers exactly the matrix-anchored
// technique set, every row carries the evidence citation, and the set
// matches the coverage matrix v1 anchors (14 techniques).
func TestTechniqueRowsMatchMatrixAnchors(t *testing.T) {
	m := NewMITREAttackModule()
	controls := m.Controls()
	if len(controls) != 14 {
		t.Fatalf("technique rows = %d, want 14 (matrix v1 anchor set)", len(controls))
	}
	seen := map[string]bool{}
	for _, c := range controls {
		seen[c.ID] = true
		if c.References[0][:len("MITRE ATT&CK Enterprise ")] != "MITRE ATT&CK Enterprise " {
			t.Errorf("row %s missing ATT&CK reference", c.ID)
		}
		if c.References[1] != "evidence source: attck-coverage-matrix-v1.md (2026-12-31)" {
			t.Errorf("row %s missing matrix citation", c.ID)
		}
	}
	for _, want := range []string{"T1059", "T1041", "T1567.002", "T1567.004", "T1020", "T1552", "T1027", "T1562.001", "T1497.001", "T1036.005", "T1053.005", "T1547.001", "T1083", "T1190"} {
		if !seen[want] {
			t.Errorf("matrix-anchored technique %s missing from module", want)
		}
	}
}

// Framework identity: registered as mitre_attack, Community tier (coverage
// claims are evidence mappings, not tier-gated capabilities).
func TestModuleIdentity(t *testing.T) {
	m := NewMITREAttackModule()
	if m.Framework() != "mitre_attack" {
		t.Fatalf("framework = %q, want mitre_attack", m.Framework())
	}
}
