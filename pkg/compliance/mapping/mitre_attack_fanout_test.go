package mapping

import (
	"testing"
)

// Transitive-equivalence drift test (spec-attck-framework-module.md, founder
// requirement 2026-12-31): every hub control carrying a mitre_attack
// reference must ALSO carry at least one other framework's reference — the
// hub is where cross-framework equivalence lives (ATT&CK ↔ OWASP-LLM ↔
// ATLAS ↔ NIST ↔ ISO/HIPAA/PCI). An orphan mitre_attack ref (or any external
// framework ref sharing no hub with another framework) = the fan-out break
// = build failure.
func TestMitreAttackRefsShareHubs(t *testing.T) {
	for id, control := range Mapping {
		fw := map[string]bool{}
		for _, ref := range control.ExternalControls {
			fw[ref.Framework] = true
		}
		if fw["mitre_attack"] && len(fw) < 2 {
			t.Errorf("ORPHAN MAPPING: hub %s carries mitre_attack but no other framework — the cross-framework fan-out is broken", id)
		}
	}
}

// Every mitre_attack technique row in TechniqueMappings must reference a hub
// that exists in the Mapping table (wiring: an unmapped technique row is
// the E4 lesson — registered but unwired).
func TestMitreAttackTechniqueRowsAttachedToExistingHubs(t *testing.T) {
	count := 0
	for _, tm := range TechniqueMappings {
		if tm.Framework != "mitre_attack" {
			continue
		}
		count++
		control, ok := Mapping[tm.AegisGateControl]
		if !ok {
			t.Errorf("technique %s references nonexistent hub %s", tm.TechniqueID, tm.AegisGateControl)
			continue
		}
		found := false
		for _, ref := range control.ExternalControls {
			if ref.Framework == "mitre_attack" && ref.ControlID == tm.TechniqueID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("technique %s declared in TechniqueMappings but its hub %s carries no matching ExternalControls ref", tm.TechniqueID, tm.AegisGateControl)
		}
	}
	if count != 14 {
		t.Errorf("mitre_attack technique rows = %d, want 14 (matrix v1 anchor set)", count)
	}
}
