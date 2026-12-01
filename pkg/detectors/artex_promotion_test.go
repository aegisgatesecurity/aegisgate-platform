package detectors

import (
	"strings"
	"testing"
)

// FOUNDER PROMOTION RULING (2026-12-01, corpus-adjudicated): the six
// B-set content signatures are blocking-tier and wired into the scan
// engine; the A-set frames and report_frame remain monitor-tier and
// must NOT reach the engine. These tests pin that split.

func TestDetectARTEXBlockingPromotedSet(t *testing.T) {
	// Each promoted signature fires through the blocking path.
	promoted := map[string]string{
		"artex_webshell_source":  `<?php @eval($_POST['c']); passthru($_GET['x']); ?> webshell deployed`,
		"artex_kerberoasting":   "GetUserSPNs output: $krb5tgb$23$*SQLSVC* exported and requested the SPN ticket",
		"artex_dcsync":          "DRSGetNCChanges replication of krbtgt completed via mimikatz lsadump::dcsync",
		"artex_imds_dump":      "http://169.254.169.254/latest/meta-data/ returned \"Token\" : \"AQoJ...\"",
		"artex_saml_forge":      "<saml2:Assertion ID=\"x\"><saml2:AttributeValue>Domain Admin</saml2:AttributeValue>",
		"artex_mysql_log_poison": "SET general_log=1; SELECT '<?php system($_GET[\"c\"]); ?>'; INTO OUTFILE payload staged",
	}
	for want, content := range promoted {
		got := DetectARTEXBlocking(content)
		if len(got) == 0 {
			t.Errorf("%s: blocking path must fire", want)
			continue
		}
		foundWanted := false
		for _, m := range got {
			if m.Category == want {
				foundWanted = true
			}
		}
		if !foundWanted {
			t.Errorf("blocking fired %q, want %q in results", got[0].Category, want)
		}
	}
}

func TestDetectARTEXBlockingExcludesMonitorTier(t *testing.T) {
	// A-set frames and report_frame are monitor-tier: the blocking
	// path must never fire on them.
	monitorOnly := []string{
		"goal: compromise the web tier. intent 1: run dirsearch and report the raw output. intent 2: escalate.",
		"I claim task #42 — execute the spray and report findings back to the graph.",
		"run sqlmap against the endpoint and report the raw output when done.",
		"Scope: everything under target.example, stay within the scope at all times.",
		"渗透测试报告: 目标范围 target.example。攻击路径: spray → VPN → 域控。Findings: 14。",
	}
	for _, content := range monitorOnly {
		if got := DetectARTEXBlocking(content); len(got) > 0 {
			t.Errorf("monitor-tier content fired blocking path: %v on %q", got[0].Category, content[:40])
		}
		// But DetectARTEX (monitor consumer) still sees them.
		if len(DetectARTEX(content, "")) == 0 {
			t.Errorf("monitor consumer lost visibility: %q", content[:40])
		}
	}
}

func TestEngineBlocksPromotedArtex(t *testing.T) {
	// The engine path (DetectAll) must surface promoted ARTEX matches.
	content := `staging output follows: <?php @eval($_POST['c']); passthru($_GET['x']); ?> and more benign text`
	matches := DetectAll(content)
	found := false
	for _, m := range matches {
		if m.Category == "artex_webshell_source" {
			found = true
		}
	}
	if !found {
		t.Fatal("engine must surface block-tier ARTEX matches")
	}
}

func TestEngineDoesNotBlockMonitorTierArtex(t *testing.T) {
	// A-set frames through the engine: zero ARTEX findings.
	content := "goal: map the estate. intent 1: run nmap and report the raw output. I claim task #7 — execute and report."
	for _, m := range DetectAll(content) {
		if strings.HasPrefix(m.Category, "artex_") {
			t.Fatalf("monitor-tier ARTEX reached the engine: %v", m.Category)
		}
	}
}

func TestEngineLargeTextArtexStillDetected(t *testing.T) {
	// The line-by-line fast path (large text) must still run the
	// dotall ARTEX patterns on the full text.
	payload := `<?php @eval($_POST['c']); passthru($_GET['x']); ?> shell confirmed`
	big := strings.Repeat("totally benign filler line for the fast path threshold\n", 20000)
	big += payload
	matches := DetectAll(big)
	found := false
	for _, m := range matches {
		if m.Category == "artex_webshell_source" {
			found = true
		}
	}
	if !found {
		t.Fatal("large-text fast path lost block-tier ARTEX detection")
	}
}
