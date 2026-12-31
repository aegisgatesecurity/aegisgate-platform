// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security Platform — MITRE ATT&CK (Enterprise) module
// =========================================================================
// First-class registration of MITRE ATT&CK Enterprise as a compliance
// framework (spec: .workingdirectory/spec-attck-framework-module.md,
// founder GO 2026-12-31). Technique rows are sourced from the scanner-side
// ATT&CK coverage matrix (attck-coverage-matrix-v1.md): every row cites the
// detector family providing the coverage and the coverage class (DIRECT =
// source-shape detection of the technique; ANALOG = prose/declarative shape).
//
// SCOPE, STATED ON EVERY CLAIM: build-time, source-shape, offline detection
// in source and build artifacts. Runtime behavior, compiled binaries, network
// egress, and memory are EXCLUDED. Techniques with no source-shape coverage
// are NOT listed here (they are the matrix's honest blanks), and the
// agent-unique families (prompt injection, context manipulation, RAG/config
// poisoning) map to ATLAS/OWASP-LLM, not to ATT&CK — that boundary is the
// design, not an omission.
//
// Hub discipline (founder requirement 2026-12-31): technique rows attach to
// EXISTING AegisGate hub controls in pkg/compliance/mapping/mapping.go
// (reuse-before-create) so a finding surfaces every framework it satisfies
// via the hub's ExternalControls fan-out.
package mitre_attack

import (
	compliance "github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	core "github.com/aegisgatesecurity/aegisgate/pkg/core"
)

type MITREAttackModule struct {
	*compliance.BaseComplianceModule
}

func NewMITREAttackModule() *MITREAttackModule {
	m := &MITREAttackModule{
		BaseComplianceModule: compliance.NewBaseComplianceModule("mitre_attack", "16.1", core.TierCommunity),
	}
	m.registerTechniques()
	return m
}

type techniqueRow struct {
	id       string
	name     string
	tactic   string
	desc     string
	severity compliance.ControlSeverity
}

// techniqueCoverage: matrix-anchored rows, each citing family + class.
var techniqueCoverage = []techniqueRow{
	{"T1059", "Command and Scripting Interpreter", "Execution",
		"Exec-sink detection in source and build artifacts (dangerous_functions family: PowerShell/VBScript/Python/JavaScript call-site shapes). Coverage class: DIRECT. Scope: static build-time; runtime execution is platform-side, out of scanner scope.",
		compliance.SeverityHigh},
	{"T1041", "Exfiltration Over C2 Channel", "Exfiltration",
		"Exfiltration sink detection (data_exfil family: channel/sink shapes in source). Coverage class: DIRECT. Network-egress enforcement is platform-side, out of scanner scope.",
		compliance.SeverityHigh},
	{"T1567.002", "Exfiltration to Cloud Storage", "Exfiltration",
		"Cloud-storage upload sink detection (data_exfil family). Coverage class: DIRECT, static build-time.",
		compliance.SeverityMedium},
	{"T1567.004", "Exfiltration Over Webhook", "Exfiltration",
		"Webhook exfiltration detection (compliance exfil-to-webhook + data_exfil families). Coverage class: DIRECT. Verified against AmcaStealer's Discord-webhook exfil shapes (ThreatMon supplement 2026-12-31).",
		compliance.SeverityHigh},
	{"T1020", "Automated Exfiltration", "Exfiltration",
		"Automated-exfil shapes in source (data_exfil family). Coverage class: DIRECT, static build-time.",
		compliance.SeverityMedium},
	{"T1552", "Unsecured Credentials", "Credential Access",
		"Static credential material and labeled-credential shapes (secrets family, 80 rules). Coverage class: DIRECT.",
		compliance.SeverityHigh},
	{"T1027", "Obfuscated Files or Information", "Defense Evasion",
		"Obfuscation shapes in source and prose (evasion family). Coverage class: DIRECT + ANALOG.",
		compliance.SeverityMedium},
	{"T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion",
		"Defender/AV/EDR-disable prose and registry-write shapes (evasion + malware families). Coverage class: DIRECT + ANALOG. Verified against AmcaStealer Defender-exclusion shapes 2026-12-31.",
		compliance.SeverityHigh},
	{"T1497.001", "System Checks", "Defense Evasion",
		"VM/sandbox-check shapes (malware family: MAC-prefix and driver-check prose). Coverage class: DIRECT + ANALOG.",
		compliance.SeverityMedium},
	{"T1036.005", "Match Legitimate Name or Location", "Defense Evasion",
		"Name-mimicry prose detection (malware family). Coverage class: ANALOG.",
		compliance.SeverityMedium},
	{"T1053.005", "Scheduled Task/Job", "Execution/Persistence",
		"Scheduled-task persistence/beacon shapes in source (malware family: schtasks/cron adjacent to exfil/phone-home). Coverage class: DIRECT + ANALOG.",
		compliance.SeverityHigh},
	{"T1547.001", "Registry Run Keys / Startup Folder", "Persistence",
		"Run-key persistence prose and config shapes (malware family). Coverage class: ANALOG.",
		compliance.SeverityMedium},
	{"T1083", "File and Directory Discovery", "Discovery",
		"Traversal/discovery shapes (path_traversal family, 21 rules). Coverage class: DIRECT, static build-time.",
		compliance.SeverityMedium},
	{"T1190", "Exploit Public-Facing Application", "Initial Access",
		"Injection-shape detection in source (injection/xss families: SQLi, commandi, XSS static shapes). Coverage class: DIRECT for source shapes; deployed-surface exploitation is out of scanner scope.",
		compliance.SeverityHigh},
}

func (m *MITREAttackModule) registerTechniques() {
	for _, t := range techniqueCoverage {
		m.RegisterControl(compliance.ControlDefinition{
			ID:          t.id,
			Name:        t.name,
			Description: t.desc,
			Category:    "MITRE ATT&CK Enterprise — " + t.tactic,
			Severity:    t.severity,
			References: []string{
				"MITRE ATT&CK Enterprise " + t.id,
				"evidence source: attck-coverage-matrix-v1.md (2026-12-31)",
			},
			Automated: false, // mapping declaration; evidence via scanner findings, not a runtime check
		})
	}
}
