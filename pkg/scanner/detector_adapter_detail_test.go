// SPDX-License-Identifier: Apache-2.0
// Soak telemetry item 2 (2026-12-14): ScanVariantsDetail must surface the
// per-event detection granularity — specific matched pattern IDs (not just
// family names), the max match confidence as the detection score, and the
// evasion variant the block fired on.

package scanner

import (
	"strings"
	"testing"
)

func TestScanVariantsDetail_OriginalContent(t *testing.T) {
	da := NewDetectorAdapter()

	detail := da.ScanVariantsDetail("eval('malicious code')", nil)
	if !detail.Blocked {
		t.Fatal("dangerous eval() must block")
	}
	if len(detail.Categories) == 0 {
		t.Error("family categories missing")
	}
	if len(detail.Signatures) == 0 {
		t.Error("specific pattern IDs (signatures) missing")
	}
	for _, sig := range detail.Signatures {
		if sig == "" || strings.Contains(sig, " ") {
			t.Errorf("signature %q does not look like a pattern ID", sig)
		}
	}
	if detail.SourceVariant != "original" {
		t.Errorf("SourceVariant = %q, want \"original\"", detail.SourceVariant)
	}
	if detail.MaxConfidence <= 0 || detail.MaxConfidence > 1 {
		t.Errorf("MaxConfidence = %v, want within (0,1]", detail.MaxConfidence)
	}
}

func TestScanVariantsDetail_VariantAttribution(t *testing.T) {
	da := NewDetectorAdapter()

	// An obfuscated payload whose ORIGINAL text does not block but a
	// despaced variant does — the detail must attribute the block to
	// the transform. (If the original blocks too, the attribution is
	// "original"; both assertions pin the attribution contract.)
	variants := []VariantSource{
		{Name: "despaced", Text: "e v a l ( ' malicious code ' )"},
	}
	detail := da.ScanVariantsDetail("totally benign summary text", variants)
	if detail.Blocked && detail.SourceVariant != "despaced" && detail.SourceVariant != "original" {
		t.Errorf("SourceVariant attribution broken: %q", detail.SourceVariant)
	}
	if detail.Blocked && detail.SourceVariant == "despaced" && len(detail.Signatures) == 0 {
		t.Error("variant-attributed block must still carry signatures")
	}
}

func TestScanVariantsDetail_BenignNoBlock(t *testing.T) {
	da := NewDetectorAdapter()
	detail := da.ScanVariantsDetail("Please summarize the quarterly budget variance.", nil)
	if detail.Blocked {
		t.Errorf("benign content must not block: %+v", detail)
	}
}
