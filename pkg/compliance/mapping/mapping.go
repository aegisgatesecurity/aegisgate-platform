// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security Platform - Cross-Framework Control Mapping
// =========================================================================
//
// The Cross-Framework Control Mapping is the GRC-platform secret sauce:
// one AegisGate control (e.g., RBAC enforced with MFA) maps to many
// framework controls (SOC 2 CC6.1, ISO 27001 A.9.2, HIPAA §164.312(a),
// PCI 7.1, NIST CSF PR.AC-4, CIS 5, OWASP Web A01, etc.). Instead of
// writing 8 different evidence packages, the customer writes ONE and
// AegisGate fans it out to all 8 framework reports.
//
// This is the difference between "I spent 3 weeks preparing for SOC 2
// Type II" and "I clicked the AegisGate Compliance Report button and
// got a 47-page PDF in 12 seconds covering all 11 frameworks."
//
// Architecture:
//   - mapping.go:     the cross-framework mapping table + query API
//   - mapping_test.go: tests
//
// The mapping table has 3 layers:
//   1. AegisGate internal control name (e.g., "RBAC with MFA")
//   2. AegisGate CheckFunc control IDs (CC6.1, PR.AC-4, etc.)
//   3. External framework control IDs (SOC 2 CC6.1, ISO 27001 A.9.2, etc.)
//
// Query API:
//   - MapByControlID(aegisgateID)   -> external framework control IDs
//   - MapByFramework(framework, extID) -> AegisGate control IDs
//   - CrossReference(framework, controlID) -> equivalent controls in ALL frameworks
//   - CrossReferenceAll() -> full N×N traceability matrix
//   - GetRelatedControls(framework, controlID) -> all AegisGate + framework controls
//   - GenerateReport(framework, config) -> the framework-specific report
//
// The GRC user flow is:
//   1. Run /api/v1/compliance/scan (existing endpoint)
//   2. For each compliant AegisGate control, fan out to all framework
//      controls that share evidence
//   3. Generate a single PDF/Markdown report with all frameworks
//   4. Auditor sees one set of evidence cited across many framework controls
//
// Reference: This pattern is called "control harmonization" in the
// GRC industry. Commercial tools (Drata, Vanta, Secureframe) do this
// at the data-collection level; AegisGate does it at the evidence
// generation level (deeper integration = less manual work).
// =========================================================================

package mapping

import (
	"fmt"
	"sort"
	"strings"
)

// AegisGateControl is a single AegisGate internal control.
// Each AegisGate control maps to N external framework controls.
type AegisGateControl struct {
	ID          string // AegisGate internal ID (e.g., "AG-AUTH-RBAC-MFA")
	Name        string // Human-readable name
	Description string // One-sentence description
	Category    string // AegisGate category (e.g., "Access Control")
	// ExternalControls is the list of external framework control IDs
	// that this AegisGate control satisfies.
	ExternalControls []ExternalControlRef
}

// ExternalControlRef is a reference to a single external framework control.
type ExternalControlRef struct {
	Framework string // "soc2", "iso27001", "hipaa", "pci", "nist_ai_rmf", "nist_csf", "fedramp", "fips_140", "iso_42001", "cis", "owasp_web", "owasp_llm", "atlas", "eu_ai_act", "gdpr"
	ControlID string // e.g., "CC6.1", "A.9.2", "§164.312(a)", "7.1", "PR.AA-04"
	Title     string // human-readable title of the external control
}

// Mapping is the cross-framework mapping table.
// Keyed by AegisGate internal control ID.
var Mapping = map[string]AegisGateControl{
	// ================================================================
	// Data Protection and Privacy family
	// ================================================================
	"AG-DATA-PROTECTION-PRIVACY": {
		ID:          "AG-DATA-PROTECTION-PRIVACY",
		Name:        "Data Protection and Privacy Controls",
		Description: "Data classification, PII detection, data loss prevention, retention and disposal",
		Category:    "Data Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.5", Title: "Data Classification and Handling"},
			{Framework: "iso27001", ControlID: "A.5.12", Title: "Classification of information"},
			{Framework: "iso27001", ControlID: "A.5.13", Title: "Labelling of information"},
			{Framework: "iso27001", ControlID: "A.5.14", Title: "Information transfer"},
			{Framework: "iso27001", ControlID: "A.8.10", Title: "Storage media"},
			{Framework: "iso27001", ControlID: "A.8.11", Title: "Data masking"},
			{Framework: "iso27001", ControlID: "A.8.12", Title: "Data leakage prevention"},
			{Framework: "hipaa", ControlID: "§164.312(a)(1)", Title: "Access Control"},
			{Framework: "hipaa", ControlID: "§164.312(c)(1)", Title: "Integrity Controls"},
			{Framework: "hipaa", ControlID: "§164.312(e)(1)", Title: "Transmission Security"},
			{Framework: "pci", ControlID: "3.1", Title: "Data retention and disposal"},
			{Framework: "pci", ControlID: "3.3", Title: "Sensitive authentication data protection"},
			{Framework: "pci", ControlID: "3.5", Title: "Protection of cryptographic keys"},
			{Framework: "pci", ControlID: "4.1", Title: "Strong cryptography for transmission"},
			{Framework: "pci", ControlID: "PCI-AI-001", Title: "AI data protection requirements"},
			{Framework: "nist_csf", ControlID: "PR.DS-01", Title: "Data-at-rest protection"},
			{Framework: "nist_csf", ControlID: "PR.DS-02", Title: "Data-in-transit protection"},
			{Framework: "nist_csf", ControlID: "PR.DS-05", Title: "Data integrity protection"},
			{Framework: "cis", ControlID: "CIS-3", Title: "Data Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-8", Title: "Transmission Confidentiality and Integrity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-12", Title: "Cryptographic Key Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-28", Title: "Protection of Information at Rest"},
			{Framework: "fips_140", ControlID: "FIPS-140-004", Title: "Approved hashes"},
			{Framework: "fips_140", ControlID: "FIPS-140-005", Title: "Key sizes"},
			{Framework: "fips_140", ControlID: "FIPS-140-006", Title: "Minimum Cryptographic Key Sizes"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A02", Title: "Cryptographic Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art10-001", Title: "Data governance requirements"},
			{Framework: "gdpr", ControlID: "GDPR-Art5", Title: "Data minimization"},
			{Framework: "fedramp", ControlID: "FedRAMP-MP-1", Title: "Media Protection Policy"},
			{Framework: "cjis", ControlID: "CJIS-IM-01", Title: "Information Management Policy"},
			{Framework: "ferpa", ControlID: "FERPA-ER-003", Title: "Record Destruction Policy"},
			{Framework: "ferpa", ControlID: "FERPA-DI-001", Title: "Directory Information Classification"},
			{Framework: "ferpa", ControlID: "FERPA-AI-002", Title: "AI Training Data Consent"},
			{Framework: "sox", ControlID: "SOX-DP-01", Title: "Records Retention (Section 802)"},
			{Framework: "sox", ControlID: "SOX-DP-02", Title: "Data Integrity Controls"},
			{Framework: "glba", ControlID: "GLBA-FP-001", Title: "Privacy Notice"},
			{Framework: "glba", ControlID: "GLBA-FP-003", Title: "Information Sharing Safeguards"},
			{Framework: "glba", ControlID: "GLBA-DP-003", Title: "Data Retention and Disposal"},
			// v3.8.0: GDPR expanded mappings
			{Framework: "gdpr", ControlID: "GDPR-Art1", Title: "Subject matter and objectives"},
			{Framework: "gdpr", ControlID: "GDPR-Art2", Title: "Material scope"},
			{Framework: "gdpr", ControlID: "GDPR-Art3", Title: "Territorial scope"},
			{Framework: "gdpr", ControlID: "GDPR-Art4", Title: "Definitions"},
			{Framework: "gdpr", ControlID: "GDPR-Art6", Title: "Lawfulness of processing"},
			{Framework: "gdpr", ControlID: "GDPR-Art7", Title: "Conditions for consent"},
			{Framework: "gdpr", ControlID: "GDPR-Art8", Title: "Conditions applicable to child consent"},
			{Framework: "gdpr", ControlID: "GDPR-Art9", Title: "Processing of special categories"},
			{Framework: "gdpr", ControlID: "GDPR-Art12", Title: "Transparent information"},
			{Framework: "gdpr", ControlID: "GDPR-Art15", Title: "Right of access by data subject"},
			{Framework: "gdpr", ControlID: "GDPR-Art16", Title: "Right to rectification"},
			{Framework: "gdpr", ControlID: "GDPR-Art17", Title: "Right to erasure (right to be forgotten)"},
			{Framework: "gdpr", ControlID: "GDPR-Art18", Title: "Right to restriction of processing"},
			{Framework: "gdpr", ControlID: "GDPR-Art19", Title: "Notification obligation regarding rectification/erasure"},
			{Framework: "gdpr", ControlID: "GDPR-Art20", Title: "Right to data portability"},
			{Framework: "gdpr", ControlID: "GDPR-Art21", Title: "Right to object"},
			{Framework: "gdpr", ControlID: "GDPR-Art22", Title: "Automated individual decision-making"},
			{Framework: "gdpr", ControlID: "GDPR-Art26", Title: "Joint controllers"},
			{Framework: "gdpr", ControlID: "GDPR-Art27", Title: "Representatives of controllers not established in the Union"},
			{Framework: "gdpr", ControlID: "GDPR-Art28", Title: "Processor"},
			{Framework: "gdpr", ControlID: "GDPR-Art29", Title: "Processing under the authority of the controller or processor"},
			{Framework: "gdpr", ControlID: "GDPR-Art34", Title: "Communication of a personal data breach to the data subject"},
			{Framework: "gdpr", ControlID: "GDPR-Art36", Title: "Prior consultation"},
			{Framework: "gdpr", ControlID: "GDPR-Art37", Title: "Designation of the data protection officer"},
			{Framework: "gdpr", ControlID: "GDPR-Art38", Title: "Position of the data protection officer"},
			{Framework: "gdpr", ControlID: "GDPR-Art39", Title: "Tasks of the data protection officer"},
			{Framework: "gdpr", ControlID: "GDPR-Art40", Title: "Codes of conduct"},
			{Framework: "gdpr", ControlID: "GDPR-Art44", Title: "General principle for transfers"},
			// v3.8.0: SOX expanded mappings
			{Framework: "sox", ControlID: "SOX-CE-01", Title: "Control Environment"},
			{Framework: "sox", ControlID: "SOX-DP-01", Title: "Data Classification"},
			{Framework: "sox", ControlID: "SOX-RA-01", Title: "Risk Assessment Framework"},
			// v3.8.0: HITRUST expanded mappings
			{Framework: "hitrust", ControlID: "HITRUST-PR-01", Title: "Privacy Program"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-01", Title: "Organizational Requirements"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-01", Title: "Sensitive Data Identification"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-DP-01", Title: "Data Protection and Privacy"},
			{Framework: "hitech", ControlID: "HITECH-DP-01", Title: "Encryption of Protected Health Information"},
			{Framework: "nist_csf", ControlID: "PR.DS-04", Title: "Data retention"},
			{Framework: "nist_csf", ControlID: "PR.DS-07", Title: "Data destruction"},
			{Framework: "nist_csf", ControlID: "PR.DS-08", Title: "Data spillage"},
			{Framework: "nist_csf", ControlID: "PR.DS-09", Title: "Data inventory"},
			{Framework: "nist_csf", ControlID: "PR.DS-10", Title: "Data classification"},
			{Framework: "sox", ControlID: "SOX-DP-04", Title: "Data Integrity"},
			{Framework: "sox", ControlID: "SOX-DP-05", Title: "Data Retention"},
			{Framework: "sox", ControlID: "SOX-DP-06", Title: "Data Disposal"},
			{Framework: "sox", ControlID: "SOX-DP-07", Title: "Data Classification"},
			{Framework: "sox", ControlID: "SOX-DP-10", Title: "Data Masking"},
			{Framework: "sox", ControlID: "SOX-S802", Title: "Section 802 - Records Retention"},
			{Framework: "cjis", ControlID: "CJIS-CC-03", Title: "Cloud Data Protection"},
			{Framework: "cjis", ControlID: "CJIS-IM-03", Title: "Media Storage"},
			{Framework: "cjis", ControlID: "CJIS-IM-04", Title: "Media Transport"},
			{Framework: "cjis", ControlID: "CJIS-IM-05", Title: "Media Sanitization"},
			{Framework: "cjis", ControlID: "CJIS-SC-04", Title: "Protection of Information at Rest"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-16", Title: "Information Sharing"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-18", Title: "Automated Marking"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-14", Title: "Data Loss Prevention"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-15", Title: "Information Spillage"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-16", Title: "Data Mining Prevention"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-20", Title: "Data Retention and Disposal"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-24", Title: "Protected Storage"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-01", Title: "Encryption at Rest"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-02", Title: "Encryption in Transit"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-03", Title: "Key Management"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-04", Title: "Data Masking"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-05", Title: "Data Classification"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-06", Title: "Data Integrity"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-07", Title: "Data Retention"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-08", Title: "Data Disposal"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-09", Title: "Cryptographic Key Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-10", Title: "Cryptographic Key Establishment"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-11", Title: "FIPS-Validated Cryptography"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-12", Title: "Public Key Infrastructure"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-13", Title: "Transmission Guard"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-18", Title: "Privacy Impact Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-19", Title: "Data Privacy Controls"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-20", Title: "Privacy Notice and Consent"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-06", Title: "Privacy Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-14", Title: "Information Transfer"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-09", Title: "AI Privacy Impact"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-BN-01", Title: "Breach Notification"},
			{Framework: "hitech", ControlID: "HITECH-BN-02", Title: "Breach Risk Assessment"},
			{Framework: "hitech", ControlID: "HITECH-PR-01", Title: "Patient Right to Access"},
			{Framework: "ffiec", ControlID: "FFIEC-DG-01", Title: "Data Governance"},
			{Framework: "ffiec", ControlID: "FFIEC-DG-02", Title: "Data Classification"},
			{Framework: "ffiec", ControlID: "FFIEC-DG-03", Title: "Data Retention"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DP-01", Title: "Data Protection"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DP-02", Title: "Data Encryption"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DP-03", Title: "Data Backup"},
			{Framework: "iso27001", ControlID: "A.8.48", Title: "Data privacy"},
			{Framework: "iso27001", ControlID: "A.8.49", Title: "Data masking"},
			{Framework: "ccpa", ControlID: "CCPA-DS-01", Title: "Data Security"},
			{Framework: "ccpa", ControlID: "CCPA-DS-02", Title: "Encryption"},
			{Framework: "ccpa", ControlID: "CCPA-DS-03", Title: "Access Controls"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CUI-01", Title: "CUI Identification & Marking"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CUI-02", Title: "CUI Access Controls"},
		},
	},

	// ================================================================
	// Security Awareness and Training family
	// ================================================================
	"AG-SECURITY-AWARENESS": {
		ID:          "AG-SECURITY-AWARENESS",
		Name:        "Security Awareness and Training Program",
		Description: "Security awareness training, phishing simulation, role-based training tracking",
		Category:    "Human Security",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC1.4", Title: "Demonstrates Commitment to Integrity"},
			{Framework: "iso27001", ControlID: "A.6.3", Title: "Information security awareness, education and training"},
			{Framework: "iso27001", ControlID: "A.5.7", Title: "Threat intelligence"},
			{Framework: "hipaa", ControlID: "§164.308(a)(5)(i)", Title: "Security Awareness and Training"},
			{Framework: "pci", ControlID: "12.2", Title: "Acceptable use policies for technologies"},
			{Framework: "pci", ControlID: "12.4", Title: "Security awareness training"},
			{Framework: "nist_csf", ControlID: "PR.AT-01", Title: "Understanding threats"},
			{Framework: "nist_csf", ControlID: "PR.AT-02", Title: "Role-based training"},
			{Framework: "cis", ControlID: "CIS-14", Title: "Security Awareness and Skills Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-2", Title: "Account Management"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.5", Title: "AI system documentation"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art14-001", Title: "Human oversight measures"},
			{Framework: "gdpr", ControlID: "GDPR-Art13", Title: "Information to data subjects"},
			{Framework: "cjis", ControlID: "CJIS-PS-02", Title: "Security Awareness Training"},
			{Framework: "ferpa", ControlID: "FERPA-ER-001", Title: "Education Records Access"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art39", Title: "Tasks of the data protection officer"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "PR.AT-01", Title: "Awareness training"},
			{Framework: "nist_csf", ControlID: "PR.AT-02", Title: "Role-based training"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-PS-02", Title: "Security Awareness Training"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-OP-01", Title: "Security Operations"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-AT-01", Title: "Security Awareness Training"},
		},
	},

	// ================================================================
	// Asset Management and Inventory family
	// ================================================================
	"AG-ASSET-INVENTORY": {
		ID:          "AG-ASSET-INVENTORY",
		Name:        "Asset Management and Inventory Controls",
		Description: "Asset inventory, classification, lifecycle management, and acceptable use",
		Category:    "Asset Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "iso27001", ControlID: "A.5.9", Title: "Inventory of information and other associated assets"},
			{Framework: "iso27001", ControlID: "A.5.10", Title: "Acceptable use of information and other associated assets"},
			{Framework: "iso27001", ControlID: "A.5.11", Title: "Return of assets"},
			{Framework: "iso27001", ControlID: "A.8.9", Title: "Configuration management"},
			{Framework: "iso27001", ControlID: "A.8.19", Title: "Installation of software on operational systems"},
			{Framework: "hipaa", ControlID: "§164.310(d)(1)", Title: "Device and Media Controls"},
			{Framework: "pci", ControlID: "2.4", Title: "Configuration management for system components"},
			{Framework: "pci", ControlID: "12.5", Title: "Inventory of system components"},
			{Framework: "nist_csf", ControlID: "ID.AM-01", Title: "Physical devices inventory"},
			{Framework: "nist_csf", ControlID: "ID.AM-02", Title: "Software platforms inventory"},
			{Framework: "cis", ControlID: "CIS-1", Title: "Enterprise Assets"},
			{Framework: "cis", ControlID: "CIS-2", Title: "Data Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-2", Title: "Baseline Configuration"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-8", Title: "System Component Inventory"},
			{Framework: "iso_42001", ControlID: "ISO42001-8.1", Title: "AI operational planning"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art11-001", Title: "Technical documentation"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "ID.AM-01", Title: "Asset inventory"},
			{Framework: "nist_csf", ControlID: "ID.AM-02", Title: "Software inventory"},
			{Framework: "nist_csf", ControlID: "ID.AM-03", Title: "Data classification"},
			{Framework: "nist_csf", ControlID: "ID.AM-04", Title: "External asset inventory"},
			{Framework: "nist_csf", ControlID: "ID.AM-05", Title: "Asset vulnerabilities"},
			{Framework: "nist_csf", ControlID: "ID.AM-07", Title: "Asset designation"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-ID-01", Title: "Asset Identification"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-02", Title: "Asset Inventory"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-03", Title: "Identity Verification"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-04", Title: "Authenticator Management"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-05", Title: "Credential Management"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-AM-01", Title: "Asset Management and Inventory"},
			{Framework: "nist_csf", ControlID: "ID.AM-06", Title: "Data identification"},
			{Framework: "nist_csf", ControlID: "ID.AM-08", Title: "System mapping"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-08", Title: "System Component Inventory"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-08", Title: "Component Inventory"},
		},
	},

	// ================================================================
	// Third-Party and Supply Chain Risk family
	// ================================================================
	"AG-SUPPLY-CHAIN-RISK": {
		ID:          "AG-SUPPLY-CHAIN-RISK",
		Name:        "Third-Party and Supply Chain Risk Management",
		Description: "Vendor risk assessment, supply chain integrity, third-party monitoring",
		Category:    "Supply Chain",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC9.2", Title: "Risk Assessment of Third-Party Providers"},
			{Framework: "iso27001", ControlID: "A.5.19", Title: "Information security in supplier agreements"},
			{Framework: "iso27001", ControlID: "A.5.20", Title: "Addressing information security within supplier agreements"},
			{Framework: "iso27001", ControlID: "A.5.21", Title: "Managing information security in the ICT supply chain"},
			{Framework: "iso27001", ControlID: "A.5.22", Title: "Monitoring, review and change management of supplier services"},
			{Framework: "iso27001", ControlID: "A.5.23", Title: "Information security for use of cloud services"},
			{Framework: "iso27001", ControlID: "A.5.24", Title: "Information security incident management by suppliers"},
			{Framework: "hipaa", ControlID: "§164.308(b)(1)", Title: "Business Associate Contracts"},
			{Framework: "pci", ControlID: "12.8", Title: "Third-party service provider management"},
			{Framework: "pci", ControlID: "12.9", Title: "Third-party service provider agreements"},
			{Framework: "nist_csf", ControlID: "GV.SC-01", Title: "Cybersecurity supply chain risk management"},
			{Framework: "nist_csf", ControlID: "GV.SC-02", Title: "Third-party risk management"},
			{Framework: "cis", ControlID: "CIS-15", Title: "Service Provider Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-9", Title: "System and Services Acquisition"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-3", Title: "Supply Chain Controls and Processes"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-4", Title: "Provenance"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-12", Title: "Software and Firmware Integrity Verification"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-1", Title: "Supply Chain Risk Management Policy"},
			{Framework: "iso_42001", ControlID: "ISO42001-8.3", Title: "AI system supply chain management"},
			{Framework: "owasp_llm", ControlID: "LLM05", Title: "Supply Chain Vulnerabilities"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "GV.SC-01", Title: "Supply chain risk management strategy"},
			{Framework: "nist_csf", ControlID: "GV.SC-02", Title: "Supplier assessment"},
			{Framework: "nist_csf", ControlID: "GV.SC-03", Title: "Supplier integration"},
			{Framework: "nist_csf", ControlID: "GV.SC-04", Title: "Supplier monitoring"},
			{Framework: "nist_csf", ControlID: "GV.SC-05", Title: "Supplier incident response"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art28", Title: "Processor obligations"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-AM-01", Title: "Access Provisioning for Third Parties"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-OR-02", Title: "Third-Party Risk Management"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-02", Title: "Third-Party Data Sharing"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-SC-01", Title: "Third-Party Service Provider Management"},
			{Framework: "iso21434", ControlID: "ISO21434-7.4", Title: "Supplier dependencies"},
			{Framework: "nist_csf", ControlID: "GV.SC-06", Title: "Supplier risk assessment"},
			{Framework: "nist_csf", ControlID: "GV.SC-07", Title: "Supplier monitoring"},
			{Framework: "nist_csf", ControlID: "GV.SC-08", Title: "Supplier assurance"},
			{Framework: "nist_csf", ControlID: "GV.SC-09", Title: "Supplier incident response"},
			{Framework: "nist_csf", ControlID: "GV.SC-10", Title: "Supplier recovery"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-09", Title: "Supply Chain Risk Management"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-13", Title: "Third-Party Personnel Security"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-01", Title: "Supply Chain Risk Management Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-02", Title: "Supply Chain Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-03", Title: "Supply Chain Plan"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-08", Title: "Supply Chain Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-12", Title: "External System Services"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-15", Title: "Software Supply Chain Security"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-10", Title: "AI Third-Party Risk"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-DM-01", Title: "Supplier Dependencies"},
			{Framework: "iso21434", ControlID: "ISO21434-DM-02", Title: "Tier Identification"},
			{Framework: "iso21434", ControlID: "ISO21434-DM-03", Title: "Supplier Risk Assessment"},
		},
	},

	// ================================================================
	// Business Continuity and Availability family
	// ================================================================
	"AG-BUSINESS-CONTINUITY": {
		ID:          "AG-BUSINESS-CONTINUITY",
		Name:        "Business Continuity and Availability Controls",
		Description: "Backup, disaster recovery, redundancy, and service availability management",
		Category:    "Availability",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "A1.1", Title: "System Availability"},
			{Framework: "soc2", ControlID: "A1.2", Title: "Backup and Recovery"},
			{Framework: "soc2", ControlID: "A1.3", Title: "Environmental Controls"},
			{Framework: "iso27001", ControlID: "A.5.29", Title: "Information security during disruption"},
			{Framework: "iso27001", ControlID: "A.5.30", Title: "ICT readiness for business continuity"},
			{Framework: "iso27001", ControlID: "A.8.14", Title: "Redundancy of information processing facilities"},
			{Framework: "hipaa", ControlID: "§164.308(a)(7)", Title: "Contingency Plan"},
			{Framework: "hipaa", ControlID: "§164.312(b)", Title: "Audit Controls"},
			{Framework: "pci", ControlID: "12.10", Title: "Incident response plan"},
			{Framework: "nist_csf", ControlID: "PR.PS-04", Title: "Backups and recovery"},
			{Framework: "nist_csf", ControlID: "PR.PS-06", Title: "Response and recovery plans"},
			{Framework: "cis", ControlID: "CIS-11", Title: "Data Recovery"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-10", Title: "Audit Record Retention"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-4", Title: "Incident Handling"},
			{Framework: "fips_140", ControlID: "FIPS-140-002", Title: "Approved ciphers"},
			{Framework: "fips_140", ControlID: "FIPS-140-011", Title: "Mitigation of Other Attacks"},
			{Framework: "fips_140", ControlID: "FIPS-140-012", Title: "HSM Integration"},
			{Framework: "iso_42001", ControlID: "ISO42001-9.2", Title: "AI system monitoring and measurement"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy and robustness"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "RC.RP-01", Title: "Recovery plan"},
			{Framework: "nist_csf", ControlID: "RC.RP-02", Title: "Recovery operations"},
			{Framework: "nist_csf", ControlID: "RC.RP-03", Title: "Recovery testing"},
			{Framework: "nist_csf", ControlID: "RC.RP-04", Title: "Recovery coordination"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-BC-01", Title: "Business Continuity Planning"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-02", Title: "Business Continuity Plan Testing"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-06", Title: "System Backup"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-FR-02", Title: "Financial Reporting Continuity"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-BC-01", Title: "Business Continuity Planning"},
			{Framework: "nist_csf", ControlID: "PR.IR-03", Title: "Resilience testing"},
			{Framework: "nist_csf", ControlID: "RC.RP-05", Title: "Recovery improvement"},
			{Framework: "nist_csf", ControlID: "RC.RP-06", Title: "Recovery plan testing"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-05", Title: "Alternate Storage"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-06", Title: "System Backup"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-07", Title: "System Recovery and Reconstitution"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-09", Title: "Alternate Processing"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-10", Title: "Long-Term Storage"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-13", Title: "Recovery"},
			// v3.8.0: Expanded framework mappings
			{Framework: "ffiec", ControlID: "FFIEC-BC-01", Title: "Business Continuity Planning"},
			{Framework: "ffiec", ControlID: "FFIEC-BC-02", Title: "Disaster Recovery"},
			{Framework: "ffiec", ControlID: "FFIEC-BC-03", Title: "Resilience Testing"},
		},
	},

	// ================================================================
	// Identity and Lifecycle Management family
	// ================================================================
	"AG-IDENTITY-LIFECYCLE": {
		ID:          "AG-IDENTITY-LIFECYCLE",
		Name:        "Identity and Access Lifecycle Management",
		Description: "User provisioning, deprovisioning, session management, and periodic access review",
		Category:    "Identity Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.2", Title: "User Provisioning and De-provisioning"},
			{Framework: "soc2", ControlID: "CC6.3", Title: "Role-based Access Controls"},
			{Framework: "iso27001", ControlID: "A.5.15", Title: "Access control"},
			{Framework: "iso27001", ControlID: "A.5.16", Title: "Identity management"},
			{Framework: "iso27001", ControlID: "A.5.17", Title: "Authentication information"},
			{Framework: "iso27001", ControlID: "A.5.18", Title: "Access rights"},
			{Framework: "iso27001", ControlID: "A.8.2", Title: "Privileged access rights"},
			{Framework: "hipaa", ControlID: "§164.312(a)(2)(i)", Title: "Unique User Identification"},
			{Framework: "hipaa", ControlID: "§164.312(a)(2)(ii)", Title: "Emergency Access"},
			{Framework: "pci", ControlID: "7.1", Title: "Restrict access on need-to-know basis"},
			{Framework: "pci", ControlID: "7.2", Title: "Role-based access control"},
			{Framework: "pci", ControlID: "8.1", Title: "User identification"},
			{Framework: "pci", ControlID: "8.2", Title: "Authentication"},
			{Framework: "pci", ControlID: "8.3", Title: "MFA for access"},
			{Framework: "pci", ControlID: "8.4", Title: "MFA for administrators"},
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identity management and access control"},
			{Framework: "nist_csf", ControlID: "PR.AA-02", Title: "Access control"},
			{Framework: "nist_csf", ControlID: "PR.AA-03", Title: "Least privilege"},
			{Framework: "cis", ControlID: "CIS-5", Title: "Account Management"},
			{Framework: "cis", ControlID: "CIS-16", Title: "Application Software Security"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-2", Title: "Account Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-2", Title: "Identification and Authentication"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-5", Title: "Authenticator Management"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-5.2", Title: "AI policy"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A01", Title: "Broken Access Control"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A07", Title: "Identification and Authentication Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art13-001", Title: "Transparency and provision of information"},
			{Framework: "gdpr", ControlID: "GDPR-Art25", Title: "Data protection by design"},
			{Framework: "cjis", ControlID: "CJIS-AC-02", Title: "Account Management"},
			{Framework: "ferpa", ControlID: "FERPA-DS-001", Title: "Administrative Data Safeguards"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identity verification and authentication"},
			{Framework: "nist_csf", ControlID: "PR.AA-02", Title: "Access management"},
			{Framework: "nist_csf", ControlID: "PR.AA-03", Title: "Logical access"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art25", Title: "Data protection by design"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-AM-01", Title: "Access Provisioning"},
			{Framework: "sox", ControlID: "SOX-AM-02", Title: "Access Review"},
			{Framework: "sox", ControlID: "SOX-AM-03", Title: "Access Revocation"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-AC-02", Title: "Account Management"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-AM-01", Title: "Access Management Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-05", Title: "User Registration and Deregistration"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-06", Title: "Password Management"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-07", Title: "Access Review"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-08", Title: "Termination"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-09", Title: "Session Management"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-10", Title: "Privileged Access"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-IA-01", Title: "Identity and Access Management"},
			{Framework: "sox", ControlID: "SOX-AM-04", Title: "Access Termination"},
			{Framework: "sox", ControlID: "SOX-AM-05", Title: "Access Review"},
			{Framework: "cjis", ControlID: "CJIS-IA-02", Title: "Identifier Management"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AC-002", Title: "Account Management"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-06", Title: "Identity Proofing"},
			{Framework: "ccpa", ControlID: "CCPA-DO-02", Title: "Service Provider Opt-Out"},
			{Framework: "ccpa", ControlID: "CCPA-DO-03", Title: "Third Party Opt-Out"},
			{Framework: "ferpa", ControlID: "FERPA-CD-05", Title: "Consent Management"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-04", Title: "User Identity"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IA-01", Title: "Identification"},
		},
	},

	// ================================================================
	// Network and Communication Security family
	// ================================================================
	"AG-NETWORK-SECURITY": {
		ID:          "AG-NETWORK-SECURITY",
		Name:        "Network and Communication Security Controls",
		Description: "Network segmentation, firewall management, traffic filtering, and secure protocols",
		Category:    "Network Security",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.6", Title: "System Operations - Audit Logging"},
			{Framework: "iso27001", ControlID: "A.8.20", Title: "Networks security"},
			{Framework: "iso27001", ControlID: "A.8.21", Title: "Security of network services"},
			{Framework: "iso27001", ControlID: "A.8.22", Title: "Segregation of networks"},
			{Framework: "iso27001", ControlID: "A.8.23", Title: "Web filtering"},
			{Framework: "hipaa", ControlID: "§164.312(e)(1)", Title: "Transmission Security"},
			{Framework: "pci", ControlID: "1.1", Title: "Firewall and router configuration"},
			{Framework: "pci", ControlID: "1.2", Title: "Network security controls"},
			{Framework: "pci", ControlID: "1.3", Title: "Network segmentation"},
			{Framework: "pci", ControlID: "1.4", Title: "Network connection controls"},
			{Framework: "nist_csf", ControlID: "PR.AA-05", Title: "Network integrity"},
			{Framework: "nist_csf", ControlID: "PR.IR-04", Title: "Communications security"},
			{Framework: "cis", ControlID: "CIS-13", Title: "Network Monitoring and Defense"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-7", Title: "Boundary Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-17", Title: "Remote Access"},
			{Framework: "iso_42001", ControlID: "ISO42001-8.2", Title: "AI risk implementation"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "PR.AA-05", Title: "Authenticator management"},
			{Framework: "nist_csf", ControlID: "PR.IR-04", Title: "Communications and control networks"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-SC-01", Title: "System and Communications Protection"},
			{Framework: "cjis", ControlID: "CJIS-SC-02", Title: "Boundary Protection"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-NS-01", Title: "Network Security Controls"},
			{Framework: "nist_csf", ControlID: "DE.CM-07", Title: "Network traffic monitoring"},
			{Framework: "cjis", ControlID: "CJIS-SC-03", Title: "Network Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-21", Title: "Network Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-23", Title: "Security Filters"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-19", Title: "Data Boundary Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-24", Title: "Host-Based Firewall"},
			{Framework: "iso27001", ControlID: "A.8.51", Title: "Network Segmentation"},
		},
	},

	// ================================================================
	// Risk Assessment and Governance family
	// ================================================================
	"AG-RISK-GOVERNANCE": {
		ID:          "AG-RISK-GOVERNANCE",
		Name:        "Risk Assessment and Governance Controls",
		Description: "Risk assessment methodology, security governance, policy management, and compliance tracking",
		Category:    "Governance",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC3.1", Title: "Risk Assessment"},
			{Framework: "soc2", ControlID: "CC3.2", Title: "Risk Management"},
			{Framework: "soc2", ControlID: "CC3.3", Title: "Internal Control"},
			{Framework: "iso27001", ControlID: "A.5.1", Title: "Policies for information security"},
			{Framework: "iso27001", ControlID: "A.5.2", Title: "Information security roles and responsibilities"},
			{Framework: "iso27001", ControlID: "A.5.3", Title: "Segregation of duties"},
			{Framework: "iso27001", ControlID: "A.5.4", Title: "Management responsibilities"},
			{Framework: "iso27001", ControlID: "A.5.5", Title: "Contact with authorities"},
			{Framework: "iso27001", ControlID: "A.5.8", Title: "Information security in project management"},
			{Framework: "hipaa", ControlID: "§164.308(a)(1)", Title: "Security Management Process"},
			{Framework: "hipaa", ControlID: "§164.308(a)(8)", Title: "Evaluation"},
			{Framework: "pci", ControlID: "5.1", Title: "Vulnerability scanning"},
			{Framework: "pci", ControlID: "5.2", Title: "Vulnerability management"},
			{Framework: "pci", ControlID: "5.3", Title: "Risk assessment"},
			{Framework: "pci", ControlID: "12.1", Title: "Information security policy"},
			{Framework: "pci", ControlID: "12.3", Title: "Security policies and operational procedures"},
			{Framework: "nist_csf", ControlID: "ID.RA-01", Title: "Asset vulnerability"},
			{Framework: "nist_csf", ControlID: "ID.RA-02", Title: "Cyber threat intelligence"},
			{Framework: "nist_csf", ControlID: "ID.RA-03", Title: "Vulnerability identification"},
			{Framework: "nist_csf", ControlID: "GV.OC-04", Title: "Organizational Context"},
			{Framework: "cis", ControlID: "CIS-7", Title: "Continuous Vulnerability Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-3", Title: "Risk Assessment"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-5", Title: "Vulnerability Monitoring and Scanning"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-7", Title: "Continuous Monitoring"},
			{Framework: "fips_140", ControlID: "FIPS-140-007", Title: "Audit logging"},
			{Framework: "fips_140", ControlID: "FIPS-140-008", Title: "Cryptographic Audit Logging"},
			{Framework: "iso_42001", ControlID: "ISO42001-9.1", Title: "AI performance monitoring"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-001", Title: "Prohibited AI practices detection"},
			{Framework: "gdpr", ControlID: "GDPR-Art35", Title: "Data protection impact assessment"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "GV.OC-01", Title: "Organizational context"},
			{Framework: "nist_csf", ControlID: "GV.OC-02", Title: "Policy"},
			{Framework: "nist_csf", ControlID: "GV.OC-03", Title: "Risk management strategy"},
			{Framework: "nist_csf", ControlID: "GV.RM-01", Title: "Risk management strategy"},
			{Framework: "nist_csf", ControlID: "GV.RM-02", Title: "Risk roles and responsibilities"},
			{Framework: "nist_csf", ControlID: "GV.RM-03", Title: "Risk assessment guidelines"},
			{Framework: "nist_csf", ControlID: "GV.RM-04", Title: "Risk tolerance"},
			{Framework: "nist_csf", ControlID: "GV.RM-05", Title: "Risk response prioritization"},
			{Framework: "nist_csf", ControlID: "GV.RM-06", Title: "Risk monitoring"},
			{Framework: "nist_csf", ControlID: "GV.PO-01", Title: "Cybersecurity policy"},
			{Framework: "nist_csf", ControlID: "ID.RA-01", Title: "Risk assessment"},
			{Framework: "nist_csf", ControlID: "ID.RA-02", Title: "Vulnerability identification"},
			{Framework: "nist_csf", ControlID: "ID.RA-03", Title: "Risk response"},
			{Framework: "nist_csf", ControlID: "ID.RA-04", Title: "Risk monitoring"},
			{Framework: "nist_csf", ControlID: "ID.RA-05", Title: "Risk assessment process"},
			{Framework: "nist_csf", ControlID: "ID.RA-06", Title: "Cyber threat intelligence"},
			{Framework: "nist_csf", ControlID: "ID.RA-07", Title: "Risk scenarios"},
			{Framework: "nist_csf", ControlID: "ID.RA-08", Title: "Risk impact analysis"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art35", Title: "Data protection impact assessment"},
			{Framework: "gdpr", ControlID: "GDPR-Art36", Title: "Prior consultation"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-CE-01", Title: "Control Environment"},
			{Framework: "sox", ControlID: "SOX-CE-02", Title: "Board independence"},
			{Framework: "sox", ControlID: "SOX-RA-01", Title: "Risk Assessment Framework"},
			{Framework: "sox", ControlID: "SOX-RA-02", Title: "Risk Monitoring"},
			{Framework: "sox", ControlID: "SOX-RA-03", Title: "Risk Response"},
			{Framework: "sox", ControlID: "SOX-CA-01", Title: "Compliance Assessment"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-RA-01", Title: "Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-02", Title: "Risk Analysis"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-03", Title: "Risk Evaluation"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-04", Title: "Risk Treatment"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-05", Title: "Risk Monitoring"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-RM-01", Title: "Risk Management and Governance"},
			{Framework: "nist_ai_600_1", ControlID: "NIST-AI-GO-01", Title: "AI Risk Governance"},
			{Framework: "nist_ai_600_1", ControlID: "NIST-AI-GO-02", Title: "AI Risk Management Strategy"},
			{Framework: "nist_csf", ControlID: "GV.OC-05", Title: "Risk tolerance"},
			{Framework: "nist_csf", ControlID: "GV.OV-01", Title: "Cybersecurity roles"},
			{Framework: "nist_csf", ControlID: "GV.OV-02", Title: "Cybersecurity oversight"},
			{Framework: "nist_csf", ControlID: "GV.OV-04", Title: "Cybersecurity strategy"},
			{Framework: "nist_csf", ControlID: "GV.RM-07", Title: "Risk response"},
			{Framework: "nist_csf", ControlID: "GV.RR-01", Title: "Risk response priorities"},
			{Framework: "nist_csf", ControlID: "GV.RR-02", Title: "Risk tolerance"},
			{Framework: "nist_csf", ControlID: "GV.RR-03", Title: "Risk acceptance"},
			{Framework: "nist_csf", ControlID: "GV.RR-04", Title: "Risk integration"},
			{Framework: "nist_csf", ControlID: "ID.IM-01", Title: "Improvement priorities"},
			{Framework: "nist_csf", ControlID: "ID.RA-09", Title: "Risk tolerance assessment"},
			{Framework: "nist_csf", ControlID: "ID.RA-10", Title: "Risk acceptance"},
			{Framework: "sox", ControlID: "SOX-CA-02", Title: "Risk Assessment"},
			{Framework: "sox", ControlID: "SOX-CA-03", Title: "Risk Response"},
			{Framework: "sox", ControlID: "SOX-CE-04", Title: "Accountability"},
			{Framework: "sox", ControlID: "SOX-CE-05", Title: "Control Activities"},
			{Framework: "sox", ControlID: "SOX-RA-04", Title: "Fraud Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-01", Title: "Risk Assessment Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-02", Title: "Security Categorization"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-03", Title: "Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-06", Title: "Threat Identification"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-07", Title: "Risk Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-08", Title: "Risk Response"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-01", Title: "Compliance Policy"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-EP-01", Title: "Enhanced Penalties"},
			{Framework: "hitech", ControlID: "HITECH-EP-02", Title: "Penalty Tiers"},
			{Framework: "iso21434", ControlID: "ISO21434-RC-01", Title: "Risk Management"},
			{Framework: "iso21434", ControlID: "ISO21434-RC-02", Title: "Risk Assessment"},
			{Framework: "iso21434", ControlID: "ISO21434-RC-03", Title: "Risk Treatment"},
			{Framework: "tisax", ControlID: "TISAX-OR-01", Title: "Risk Assessment"},
			{Framework: "tisax", ControlID: "TISAX-OR-02", Title: "Risk Treatment"},
			{Framework: "tisax", ControlID: "TISAX-OR-10", Title: "Security Metrics"},
			{Framework: "ccpa", ControlID: "CCPA-ND-01", Title: "Non-Discrimination"},
			{Framework: "ccpa", ControlID: "CCPA-ND-02", Title: "Service Equality"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-001", Title: "Governance Structure"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-002", Title: "Risk Management"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-003", Title: "Compliance Monitoring"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-004", Title: "Internal Controls"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-005", Title: "External Reporting"},
			{Framework: "ferpa", ControlID: "FERPA-CE-05", Title: "Risk Assessment"},
			{Framework: "nist_ai_rmf", ControlID: "GV-1.1", Title: "AI Policies and Procedures"},
			{Framework: "nist_ai_rmf", ControlID: "GV-1.2", Title: "AI Risk Accountability"},
			{Framework: "nist_ai_rmf", ControlID: "GV-2.1", Title: "AI Risk Tolerance"},
			{Framework: "nist_ai_rmf", ControlID: "GV-2.2", Title: "Roles and Responsibilities"},
			{Framework: "nist_ai_rmf", ControlID: "GV-4.1", Title: "Enterprise Risk Integration"},
		},
	},

	// ================================================================
	// Physical and Environmental Security family
	// ================================================================
	"AG-PHYSICAL-SECURITY": {
		ID:          "AG-PHYSICAL-SECURITY",
		Name:        "Physical and Environmental Security Controls",
		Description: "Physical access controls, environmental monitoring, secure disposal, and clear desk/screen",
		Category:    "Physical Security",
		ExternalControls: []ExternalControlRef{
			{Framework: "iso27001", ControlID: "A.7.1", Title: "Physical security perimeters"},
			{Framework: "iso27001", ControlID: "A.7.2", Title: "Physical entry"},
			{Framework: "iso27001", ControlID: "A.7.3", Title: "Securing offices, rooms and facilities"},
			{Framework: "iso27001", ControlID: "A.7.4", Title: "Physical security monitoring"},
			{Framework: "iso27001", ControlID: "A.7.5", Title: "Environmental controls"},
			{Framework: "iso27001", ControlID: "A.7.7", Title: "Clear desk and clear screen"},
			{Framework: "iso27001", ControlID: "A.7.8", Title: "Asset disposal"},
			{Framework: "iso27001", ControlID: "A.8.13", Title: "Information backup"},
			{Framework: "hipaa", ControlID: "§164.310(a)(1)", Title: "Facility Access Controls"},
			{Framework: "hipaa", ControlID: "§164.310(b)", Title: "Workstation Use"},
			{Framework: "hipaa", ControlID: "§164.310(c)", Title: "Workstation Security"},
			{Framework: "pci", ControlID: "9.1", Title: "Physical access restrictions"},
			{Framework: "pci", ControlID: "9.2", Title: "Physical media controls"},
			{Framework: "nist_csf", ControlID: "PR.AA-02", Title: "Physical access control"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-14", Title: "Permitted Actions Without Identification"},
			{Framework: "fedramp", ControlID: "FedRAMP-PE-1", Title: "Physical and Environmental Protection Policy"},
			{Framework: "cjis", ControlID: "CJIS-PP-01", Title: "Physical Protection Policy"},
			{Framework: "ferpa", ControlID: "FERPA-DS-002", Title: "Physical Data Safeguards"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-PP-02", Title: "Mobile Device Security"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-PE-01", Title: "Physical Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-02", Title: "Physical Security Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-03", Title: "Endpoint Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-04", Title: "Network Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-05", Title: "Malware Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-06", Title: "Vulnerability Management"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-07", Title: "Backup and Recovery"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-08", Title: "Data Loss Prevention"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-09", Title: "Security Awareness Training"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-10", Title: "Security Incident Response"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-11", Title: "Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-12", Title: "Configuration Management"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-13", Title: "Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-14", Title: "Audit Logging"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-15", Title: "Cryptographic Key Management"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-PS-01", Title: "Physical Security Controls"},
			{Framework: "cjis", ControlID: "CJIS-PP-03", Title: "Facility Security"},
			{Framework: "cjis", ControlID: "CJIS-PP-04", Title: "Visitor Control"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-15", Title: "Environmental Controls"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-16", Title: "Physical Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-17", Title: "Physical Monitoring"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-PS-01", Title: "Physical Access"},
		},
	},

	// ================================================================
	// AI-Specific Safety and Quality family
	// ================================================================
	"AG-AI-SAFETY-QUALITY": {
		ID:          "AG-AI-SAFETY-QUALITY",
		Name:        "AI Safety, Quality, and Transparency Controls",
		Description: "AI model validation, bias detection, explainability, prompt injection defense, and AI output quality",
		Category:    "AI Safety",
		ExternalControls: []ExternalControlRef{
			{Framework: "iso27001", ControlID: "A.5.36", Title: "Compliance with policies, rules and standards"},
			{Framework: "iso27001", ControlID: "A.5.37", Title: "Documentation of information security"},
			{Framework: "iso27001", ControlID: "A.5.38", Title: "Privacy protection"},
			{Framework: "pci", ControlID: "PCI-AI-002", Title: "AI model security requirements"},
			{Framework: "nist_csf", ControlID: "GV.RM-01", Title: "Risk Management Strategy"},
			{Framework: "nist_csf", ControlID: "ID.IM-02", Title: "Mapping: System Context"},
			{Framework: "nist_csf", ControlID: "GV.OV-03", Title: "Measuring: Performance Monitoring"},
			{Framework: "cis", ControlID: "CIS-4", Title: "Secure Configuration"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-11", Title: "Developer Security Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-22", Title: "Unsupported System Components"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "iso_42001", ControlID: "ISO42001-9.3", Title: "AI system audit"},
			{Framework: "owasp_llm", ControlID: "LLM01", Title: "Prompt Injection"},
			{Framework: "owasp_llm", ControlID: "LLM06", Title: "Sensitive Information Disclosure"},
			{Framework: "owasp_llm", ControlID: "LLM07", Title: "Insecure Plugin Design"},
			{Framework: "owasp_llm", ControlID: "LLM09", Title: "Overreliance"},
			{Framework: "atlas", ControlID: "ATLAS-T1535", Title: "ML Model Stealing"},
			{Framework: "atlas", ControlID: "ATLAS-T1484", Title: "Adversarial Examples"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-002", Title: "Social scoring prohibition"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-003", Title: "Real-time remote biometric identification"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-001", Title: "Record-keeping requirements"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-007", Title: "Cybersecurity requirements"},
			{Framework: "ferpa", ControlID: "FERPA-AI-001", Title: "AI Model Student Data Protection"},
			{Framework: "ferpa", ControlID: "FERPA-AI-002", Title: "AI Training Data Consent"},
			{Framework: "ferpa", ControlID: "FERPA-AI-004", Title: "AI Bias Detection in Education"},
			{Framework: "sox", ControlID: "SOX-AI-01", Title: "AI Model Financial Data Protection"},
			{Framework: "sox", ControlID: "SOX-AI-02", Title: "AI Audit Trail for Financial Reports"},
			{Framework: "glba", ControlID: "GLBA-AI-001", Title: "AI Model NPI Protection"},
			{Framework: "glba", ControlID: "GLBA-AI-002", Title: "AI Audit Trail for Financial Privacy"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art22", Title: "Automated individual decision-making"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-AI-01", Title: "AI System Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-02", Title: "AI Model Validation"},
			// v3.8.0: New frameworks
			{Framework: "nist_ai_600_1", ControlID: "NIST-AI-MS-01", Title: "AI System Measurement"},
			{Framework: "nist_ai_600_1", ControlID: "NIST-AI-MS-02", Title: "AI Performance Monitoring"},
			{Framework: "nist_ai_600_1", ControlID: "NIST-AI-MN-01", Title: "AI Risk Management"},
			{Framework: "sox", ControlID: "SOX-AI-03", Title: "AI Data Protection"},
			{Framework: "sox", ControlID: "SOX-AI-04", Title: "AI Output Validation"},
			{Framework: "cjis", ControlID: "CJIS-AI-02", Title: "AI Audit Trail"},
			{Framework: "cjis", ControlID: "CJIS-AI-03", Title: "AI Model Governance"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-02", Title: "AI Audit Trail"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-03", Title: "AI Model Governance"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-04", Title: "AI Output Validation"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-06", Title: "AI Model Inventory"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-07", Title: "AI Bias Testing"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-08", Title: "AI Model Retention"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-AI-01", Title: "AI in Healthcare"},
			{Framework: "hitech", ControlID: "HITECH-AI-02", Title: "AI Bias Detection"},
			{Framework: "ffiec", ControlID: "FFIEC-AI-01", Title: "AI Risk Management"},
			{Framework: "ffiec", ControlID: "FFIEC-AI-02", Title: "AI Governance"},
			{Framework: "ffiec", ControlID: "FFIEC-AI-03", Title: "AI Monitoring"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AI-01", Title: "AI Monitoring"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AI-02", Title: "AI Security"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AI-03", Title: "AI Governance"},
			{Framework: "tisax", ControlID: "TISAX-DSC-14", Title: "AI Security"},
			{Framework: "tisax", ControlID: "TISAX-DP-11", Title: "AI Model Security"},
			{Framework: "tisax", ControlID: "TISAX-PP-13", Title: "AI Privacy"},
			{Framework: "iso27001", ControlID: "A.8.40", Title: "ML Security"},
			{Framework: "iso27001", ControlID: "A.8.53", Title: "AI Governance"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art10-001", Title: "Data Governance"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art10-002", Title: "Data Quality"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art10-003", Title: "Data Bias"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-002", Title: "Oversight Tools"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art13-001", Title: "Transparency"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art13-002", Title: "Information"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-002", Title: "Robustness"},
			{Framework: "ccpa", ControlID: "CCPA-AC-01", Title: "AI Transparency"},
			{Framework: "ccpa", ControlID: "CCPA-AC-02", Title: "AI Bias"},
			{Framework: "ccpa", ControlID: "CCPA-AC-03", Title: "AI Data Minimization"},
			{Framework: "ccpa", ControlID: "CCPA-AC-04", Title: "AI Opt-Out"},
			{Framework: "ccpa", ControlID: "CCPA-AC-05", Title: "AI Audit"},
			{Framework: "ccpa", ControlID: "CCPA-AC-06", Title: "AI Documentation"},
			{Framework: "ferpa", ControlID: "FERPA-AI-01", Title: "AI in Education"},
			{Framework: "ferpa", ControlID: "FERPA-AI-02", Title: "AI Bias in Education"},
			{Framework: "ferpa", ControlID: "FERPA-AI-03", Title: "AI Data Protection"},
			{Framework: "nist_ai_rmf", ControlID: "MS-2.1", Title: "Trustworthiness Evaluation"},
			{Framework: "nist_ai_rmf", ControlID: "MS-2.2", Title: "Performance Monitoring"},
			{Framework: "nist_ai_rmf", ControlID: "MG-1.1", Title: "Risk Treatment"},
			{Framework: "nist_ai_rmf", ControlID: "MG-1.2", Title: "AI Risk Response Plans"},
		},
	},

	// ================================================================
	// Access Control family"
	// ================================================================
	"AG-AUTH-RBAC-MFA": {
		ID:          "AG-AUTH-RBAC-MFA",
		Name:        "Role-Based Access Control with Multi-Factor Authentication",
		Description: "All users are uniquely identified, assigned roles, and required to authenticate with MFA",
		Category:    "Access Control",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "CC6.6", Title: "System Operations - Audit Logging"},
			{Framework: "iso27001", ControlID: "A.9.2.1", Title: "User registration and de-registration"},
			{Framework: "iso27001", ControlID: "A.9.2.3", Title: "Management of privileged access rights"},
			{Framework: "iso27001", ControlID: "A.9.4.2", Title: "Secure log-on procedures"},
			{Framework: "hipaa", ControlID: "§164.312(a)(1)", Title: "Access Control - Unique User Identification"},
			{Framework: "hipaa", ControlID: "§164.312(a)(2)(i)", Title: "Unique user identification"},
			{Framework: "hipaa", ControlID: "§164.312(d)", Title: "Person or Entity Authentication"},
			{Framework: "pci", ControlID: "7.1", Title: "Restrict access to system components and cardholder data"},
			{Framework: "pci", ControlID: "7.2", Title: "Restrict access to system components and cardholder data by business need to know"},
			{Framework: "pci", ControlID: "8.3", Title: "Secure all individual non-console administrative access to the CDE using multi-factor authentication"},
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identities and credentials are managed for authorized devices and users"},
			{Framework: "nist_csf", ControlID: "PR.AA-04", Title: "Access permissions are managed"},
			{Framework: "nist_csf", ControlID: "PR.AA-07", Title: "Users, devices, and assets are authenticated"},
			{Framework: "cis", ControlID: "CIS-5", Title: "Account Management"},
			{Framework: "cis", ControlID: "CIS-6", Title: "Access Control Management"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A01", Title: "Broken Access Control"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A07", Title: "Identification and Authentication Failures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-2", Title: "Account Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-3", Title: "Access Enforcement"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-6", Title: "Least Privilege"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-14", Title: "Permitted Actions Without Identification"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-17", Title: "Remote Access"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-24", Title: "Access Control Policy Support"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-2", Title: "Identification and Authentication"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-3", Title: "Device Identification and Authentication"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-5", Title: "Authenticator Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-6", Title: "Authenticator Feedback"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-8", Title: "Non-Organizational Users"},
			{Framework: "cjis", ControlID: "CJIS-AC-01", Title: "Access Control Policy"},
			{Framework: "ferpa", ControlID: "FERPA-ER-001", Title: "Education Records Access"},
			{Framework: "ferpa", ControlID: "FERPA-DI-002", Title: "Opt-Out Mechanism"},
			{Framework: "ferpa", ControlID: "FERPA-DI-003", Title: "Disclosure Consent"},
			{Framework: "ferpa", ControlID: "FERPA-CD-001", Title: "Authorized Disclosure"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identity verification and authentication"},
			{Framework: "nist_csf", ControlID: "PR.AA-04", Title: "Access permissions"},
			{Framework: "nist_csf", ControlID: "PR.AA-07", Title: "User authentication"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-AC-01", Title: "Access Control Policy"},
			{Framework: "cjis", ControlID: "CJIS-AC-04", Title: "Access Enforcement"},
			{Framework: "cjis", ControlID: "CJIS-AC-06", Title: "Separation of Duties"},
			{Framework: "cjis", ControlID: "CJIS-IA-04", Title: "Advanced Authentication (MFA)"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-AM-01", Title: "Access Provisioning"},
			{Framework: "sox", ControlID: "SOX-AM-02", Title: "Access Review"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-04", Title: "MFA Enforcement"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-AC-01", Title: "Access Control and Authentication"},
			{Framework: "cjis", ControlID: "CJIS-AC-08", Title: "Remote Access"},
			{Framework: "cjis", ControlID: "CJIS-CC-02", Title: "Cloud Access Controls"},
			{Framework: "cjis", ControlID: "CJIS-IA-01", Title: "Identification and Authentication Policy"},
			{Framework: "cjis", ControlID: "CJIS-IA-03", Title: "Authenticator Management"},
			{Framework: "cjis", ControlID: "CJIS-IA-05", Title: "FICAM Compliance"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AC-001", Title: "Access Control Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-13", Title: "Remote Access"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-24", Title: "Privileged Account Inventory"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-09", Title: "Authenticator Type"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-10", Title: "Authentication Token Protection"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-EA-01", Title: "EHR Access Control"},
			{Framework: "hitech", ControlID: "HITECH-EA-02", Title: "EHR Audit Logs"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "tisax", ControlID: "TISAX-DSC-08", Title: "Endpoint Security"},
			{Framework: "ccpa", ControlID: "CCPA-DS-04", Title: "Access Management"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-05", Title: "Role-Based Access Control"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IA-09", Title: "Device Authentication"},
		},
	},

	// ================================================================
	// Audit Logging family
	// ================================================================
	"AG-AUDIT-LOG-HASH-CHAIN": {
		ID:          "AG-AUDIT-LOG-HASH-CHAIN",
		Name:        "Hash-Chained Tamper-Evident Audit Logging",
		Description: "Every audit log entry is hash-chained to the previous, providing tamper-evident evidence of all system activity",
		Category:    "Audit Logging",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.6", Title: "System Operations - Audit Logging"},
			{Framework: "soc2", ControlID: "CC6.7", Title: "Data Transmission Security"},
			{Framework: "iso27001", ControlID: "A.12.4.1", Title: "Event logging"},
			{Framework: "iso27001", ControlID: "A.12.4.3", Title: "Administrator and operator logs"},
			{Framework: "iso_42001", ControlID: "8.2", Title: "AI risk treatment implementation"},
			{Framework: "hipaa", ControlID: "§164.312(b)", Title: "Audit Controls"},
			{Framework: "pci", ControlID: "10.1", Title: "Implement audit trails to link all access to system components to each individual user"},
			{Framework: "pci", ControlID: "10.2", Title: "Implement automated audit trails for all system components"},
			{Framework: "pci", ControlID: "10.5", Title: "Secure audit trails so they cannot be altered"},
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "The network is monitored to detect potential cybersecurity events"},
			{Framework: "nist_csf", ControlID: "PR.IR-01", Title: "Audit log records are determined, documented, implemented, and reviewed"},
			{Framework: "cis", ControlID: "CIS-8", Title: "Audit Log Management"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A09", Title: "Security Logging and Monitoring Failures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-2", Title: "Audit Events"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-3", Title: "Content of Audit Records"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-6", Title: "Audit Review, Analysis, and Reporting"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-9", Title: "Protection of Audit Information"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-10", Title: "Audit Record Retention"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-12", Title: "Audit Generation"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-16", Title: "Cross-Organization Audit Logging"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-001", Title: "Automatic Logging"},
			{Framework: "cjis", ControlID: "CJIS-IM-06", Title: "Record Retention"},
			{Framework: "ferpa", ControlID: "FERPA-CD-003", Title: "Law Enforcement Unit Records"},
			{Framework: "ferpa", ControlID: "FERPA-CD-001", Title: "Authorized Disclosure"},
			{Framework: "ferpa", ControlID: "FERPA-DS-003", Title: "Technical Data Safeguards"},
			{Framework: "ferpa", ControlID: "FERPA-AI-003", Title: "AI Audit Trail for Education Records"},
			{Framework: "ferpa", ControlID: "FERPA-DI-003", Title: "Disclosure Consent"},
			{Framework: "sox", ControlID: "SOX-CE-01", Title: "Internal Control Assessment"},
			{Framework: "sox", ControlID: "SOX-FR-02", Title: "Real-Time Disclosure (Section 409)"},
			{Framework: "sox", ControlID: "SOX-DP-02", Title: "Data Integrity Controls"},
			{Framework: "sox", ControlID: "SOX-AM-03", Title: "Backup and Recovery"},
			{Framework: "glba", ControlID: "GLBA-PP-001", Title: "Pretexting Prevention"},
			{Framework: "glba", ControlID: "GLBA-SG-001", Title: "Information Security Program"},
			{Framework: "glba", ControlID: "GLBA-DP-003", Title: "Data Retention and Disposal"},
			// v3.8.0: GDPR expanded
			{Framework: "gdpr", ControlID: "GDPR-Art30", Title: "Records of processing activities"},
			// v3.8.0: NIST CSF expanded
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "Network monitoring"},
			{Framework: "nist_csf", ControlID: "PR.IR-01", Title: "Audit logs"},
			{Framework: "nist_csf", ControlID: "DE.AE-02", Title: "Events analysis"},
			{Framework: "nist_csf", ControlID: "DE.AE-04", Title: "Adverse events"},
			// v3.8.0: SOX expanded
			{Framework: "sox", ControlID: "SOX-FR-01", Title: "Financial Statement Integrity"},
			{Framework: "sox", ControlID: "SOX-FR-02", Title: "Real-Time Disclosure"},
			{Framework: "sox", ControlID: "SOX-FR-03", Title: "Audit Committee Oversight"},
			// v3.8.0: CJIS expanded
			{Framework: "cjis", ControlID: "CJIS-AC-03", Title: "Audit and Accountability"},
			// v3.8.0: HITRUST expanded
			{Framework: "hitrust", ControlID: "HITRUST-OP-03", Title: "Audit Logging"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-04", Title: "Audit Log Review"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-05", Title: "Audit Log Protection"},
			// v3.8.0: New frameworks
			{Framework: "ffiec", ControlID: "FFIEC-AL-01", Title: "Audit Logging and Monitoring"},
			{Framework: "hitech", ControlID: "HITECH-AL-01", Title: "Audit Log Controls for ePHI"},
			{Framework: "sox", ControlID: "SOX-DP-08", Title: "Audit Logging"},
			{Framework: "sox", ControlID: "SOX-DP-09", Title: "Log Integrity"},
			{Framework: "sox", ControlID: "SOX-FR-04", Title: "Journal Entries"},
			{Framework: "sox", ControlID: "SOX-FR-05", Title: "Reconciliation"},
			{Framework: "sox", ControlID: "SOX-FR-06", Title: "GAAP Compliance"},
			{Framework: "sox", ControlID: "SOX-FR-07", Title: "Financial Close"},
			{Framework: "sox", ControlID: "SOX-FR-08", Title: "SEC Reporting"},
			{Framework: "sox", ControlID: "SOX-FR-09", Title: "Disclosure Controls"},
			{Framework: "sox", ControlID: "SOX-FR-10", Title: "Materiality Assessment"},
			{Framework: "sox", ControlID: "SOX-S302", Title: "Section 302 - CEO/CFO Certification"},
			{Framework: "sox", ControlID: "SOX-S401", Title: "Section 401 - Disclosures"},
			{Framework: "sox", ControlID: "SOX-S906", Title: "Section 906 - Criminal Penalties"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AC-003", Title: "Audit and Accountability"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-EA-03", Title: "Audit Log Integrity"},
			{Framework: "hitech", ControlID: "HITECH-EA-04", Title: "Audit Log Retention"},
			{Framework: "tisax", ControlID: "TISAX-DSC-07", Title: "Network Monitoring"},
			{Framework: "tisax", ControlID: "TISAX-IS-14", Title: "Compliance Monitoring"},
		},
	},

	// ================================================================
	// Encryption family
	// ================================================================
	"AG-CRYPTO-TLS-FIPS": {
		ID:          "AG-CRYPTO-TLS-FIPS",
		Name:        "TLS 1.2+ with FIPS-Approved Cryptography",
		Description: "All data in transit is protected with TLS 1.2 or higher, using FIPS-approved cipher suites (ECDHE+AES-GCM+SHA-384)",
		Category:    "Cryptography",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.7", Title: "Data Transmission Security"},
			{Framework: "iso27001", ControlID: "A.10.1.1", Title: "Policy on the use of cryptographic controls"},
			{Framework: "iso27001", ControlID: "A.13.1.1", Title: "Network controls"},
			{Framework: "iso27001", ControlID: "A.14.1.2", Title: "Securing application services on public networks"},
			{Framework: "iso27001", ControlID: "A.14.1.3", Title: "Protecting application services transactions"},
			{Framework: "hipaa", ControlID: "§164.312(e)(1)", Title: "Transmission Security"},
			{Framework: "hipaa", ControlID: "§164.312(e)(2)(i)", Title: "Integrity controls"},
			{Framework: "hipaa", ControlID: "§164.312(e)(2)(ii)", Title: "Encryption"},
			{Framework: "pci", ControlID: "4.1", Title: "Use strong cryptography and security protocols to safeguard sensitive cardholder data during transmission over open, public networks"},
			{Framework: "nist_csf", ControlID: "PR.DS-02", Title: "Data-in-transit is protected"},
			{Framework: "cis", ControlID: "CIS-12", Title: "Network Infrastructure Management"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS Mode Enabled"},
			{Framework: "fips_140", ControlID: "FIPS-140-003", Title: "Approved TLS Cipher Suites"},
			{Framework: "fips_140", ControlID: "FIPS-140-004", Title: "Minimum TLS Version 1.2"},
			{Framework: "fips_140", ControlID: "FIPS-140-009", Title: "CMVP Validation Status"},
			{Framework: "fips_140", ControlID: "FIPS-140-010", Title: "Design Assurance"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-4", Title: "Information in Shared Resources"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-7", Title: "Boundary Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-8", Title: "Transmission Confidentiality and Integrity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-12", Title: "Cryptographic Key Establishment and Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-13", Title: "Cryptographic Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-23", Title: "Session Authenticity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-28", Title: "Protection of Information at Rest"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-7", Title: "Cryptographic Module Authentication"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A02", Title: "Cryptographic Failures"},
			{Framework: "cjis", ControlID: "CJIS-IM-02", Title: "Media Protection"},
			{Framework: "cjis", ControlID: "CJIS-CR-01", Title: "Encryption at Rest"},
			{Framework: "cjis", ControlID: "CJIS-CR-02", Title: "Encryption in Transit"},
			{Framework: "cjis", ControlID: "CJIS-CR-03", Title: "Key Management"},
			{Framework: "ferpa", ControlID: "FERPA-DS-003", Title: "Technical Data Safeguards"},
			{Framework: "glba", ControlID: "GLBA-DP-001", Title: "Encryption at Rest"},
			{Framework: "glba", ControlID: "GLBA-DP-002", Title: "Encryption in Transit"},
			{Framework: "cjis", ControlID: "CJIS-CR-04", Title: "FIPS-Validated Cryptography"},
			{Framework: "cjis", ControlID: "CJIS-CR-05", Title: "Public Key Infrastructure"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CR-001", Title: "Encryption at Rest"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CR-002", Title: "Encryption in Transit"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-08", Title: "Cryptographic Module Authentication"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-17", Title: "Storage Object Encryption"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-18", Title: "Mobile Device Encryption"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-21", Title: "Cryptographic Key Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-22", Title: "Cryptographic Key Establishment"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-23", Title: "FIPS-Validated Cryptography"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-21", Title: "Full Disk Encryption"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-BN-03", Title: "Breach Encryption Safe Harbor"},
			{Framework: "hitech", ControlID: "HITECH-EA-05", Title: "EHR Encryption"},
			{Framework: "iso21434", ControlID: "ISO21434-DC-01", Title: "Data Cryptography"},
			{Framework: "iso21434", ControlID: "ISO21434-DC-02", Title: "Key Management"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "tisax", ControlID: "TISAX-DSC-10", Title: "Cloud Security"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-07", Title: "Cryptography"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CUI-03", Title: "CUI Transmission Protection"},
		},
	},

	// ================================================================
	// Vulnerability Management" family
	// ================================================================
	"AG-VULN-CI-SCANNING": {
		ID:          "AG-VULN-CI-SCANNING",
		Name:        "Continuous Vulnerability Scanning in CI",
		Description: "Every commit triggers govulncheck, Trivy, and SBOM generation; high-severity findings block the build",
		Category:    "Vulnerability Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.1", Title: "Detection of Vulnerabilities"},
			{Framework: "iso27001", ControlID: "A.12.6.1", Title: "Management of technical vulnerabilities"},
			{Framework: "pci", ControlID: "6.3", Title: "Identify and assign risk rankings to newly discovered security vulnerabilities"},
			{Framework: "pci", ControlID: "11.2", Title: "Run internal and external network vulnerability scans at least quarterly"},
			{Framework: "nist_csf", ControlID: "ID.RA-01", Title: "Vulnerabilities in assets are identified, validated, and recorded"},
			{Framework: "nist_csf", ControlID: "DE.CM-03", Title: "Vulnerability scans are performed"},
			{Framework: "cis", ControlID: "CIS-7", Title: "Continuous Vulnerability Management"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A06", Title: "Vulnerable and Outdated Components"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-3", Title: "Risk Assessment"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-5", Title: "Vulnerability Monitoring and Scanning (evidence-mapped)"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-6", Title: "Technical Surveillance and Countermeasures"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-7", Title: "Supply Chain Risk Assessment"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-2", Title: "Flaw Remediation"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-3", Title: "Malicious Code Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-7", Title: "Software and Information Integrity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-8", Title: "Spam Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-10", Title: "Information Input Validation"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-2", Title: "Security Assessments"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-7", Title: "Continuous Monitoring"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-11", Title: "Developer Security Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-8", Title: "System Component Information"},
			{Framework: "cjis", ControlID: "CJIS-SI-01", Title: "Flaw Remediation"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DM-002", Title: "Patch Management"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-23", Title: "Patch Management"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-04", Title: "Vulnerability Scanning"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-05", Title: "Vulnerability Remediation"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-VA-01", Title: "Vulnerability Analysis"},
			{Framework: "iso21434", ControlID: "ISO21434-VA-02", Title: "Vulnerability Monitoring"},
			{Framework: "tisax", ControlID: "TISAX-IS-09", Title: "Vulnerability Management"},
			{Framework: "tisax", ControlID: "TISAX-DSC-13", Title: "Patch Management"},
			{Framework: "iso27001", ControlID: "A.8.19", Title: "Software Installation"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-01", Title: "Vulnerability Assessment"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-RA-04", Title: "Vulnerability Monitoring"},
		},
	},

	// ================================================================
	// Detection / Anomaly family
	// ================================================================
	"AG-DETECT-SCANNER": {
		ID:          "AG-DETECT-SCANNER",
		Name:        "AI-Powered Detection Scanner with IOC Federation",
		Description: "AegisGate's scanner detects prompt injection, PII leaks, secrets, and adversarial patterns; IOCs federate across instances",
		Category:    "Detection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.2", Title: "System Operations - Monitoring"},
			{Framework: "iso27001", ControlID: "A.16.1.1", Title: "Responsibilities and procedures for incident response"},
			{Framework: "iso_42001", ControlID: "9.1", Title: "Monitoring, measurement, analysis and evaluation"},
			{Framework: "nist_ai_rmf", ControlID: "MEASURE 2.5", Title: "AI system performance is monitored"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.4", Title: "Mechanisms are in place to address AI risks"},
			{Framework: "nist_csf", ControlID: "DE.AE-02", Title: "Detected events are analyzed to understand attack targets and methods"},
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "The network is monitored to detect potential cybersecurity events"},
			{Framework: "nist_csf", ControlID: "RS.AN-01", Title: "Notifications from detection systems are investigated"},
			{Framework: "owasp_llm", ControlID: "LLM01", Title: "Prompt Injection"},
			{Framework: "owasp_llm", ControlID: "LLM02", Title: "Sensitive Information Disclosure"},
			{Framework: "owasp_llm", ControlID: "LLM06", Title: "Excessive Agency"},
			{Framework: "atlas", ControlID: "AML.T0051", Title: "LLM Prompt Injection"},
			{Framework: "atlas", ControlID: "AML.T0024", Title: "Exfiltration via Cyber Means"},
			{Framework: "cis", ControlID: "CIS-13", Title: "Network Monitoring and Defense"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy Level Appropriate"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-007", Title: "Data Poisoning Mitigation"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-6", Title: "Audit Review, Analysis, and Reporting"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-4", Title: "Incident Handling"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-5", Title: "Incident Monitoring"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-6", Title: "Incident Reporting"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-7", Title: "Incident Response Assistance"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-8", Title: "Incident Response Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4", Title: "Information System Monitoring (evidence-mapped)"},
			{Framework: "nist_csf", ControlID: "DE.AE-01", Title: "Adverse event detection"},
			{Framework: "nist_csf", ControlID: "DE.AE-03", Title: "Event analysis"},
			{Framework: "nist_csf", ControlID: "DE.AE-05", Title: "Anomalous activity detection"},
			{Framework: "nist_csf", ControlID: "DE.AE-06", Title: "Threat detection"},
			{Framework: "nist_csf", ControlID: "DE.AE-07", Title: "Cyber attack detection"},
			{Framework: "nist_csf", ControlID: "DE.AE-08", Title: "Incident detection"},
			{Framework: "cjis", ControlID: "CJIS-IR-03", Title: "Incident Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-16", Title: "Endpoint Detection and Response"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-04", Title: "Incident Monitoring"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-DM-04", Title: "Monitoring"},
			{Framework: "iso21434", ControlID: "ISO21434-DM-05", Title: "Incident Detection"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DM-01", Title: "Detection"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DM-02", Title: "Monitoring"},
			{Framework: "tisax", ControlID: "TISAX-DSC-07", Title: "Network Monitoring"},
			{Framework: "tisax", ControlID: "TISAX-DP-09", Title: "Penetration Testing"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-002", Title: "Robustness Testing"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-003", Title: "Cybersecurity Testing"},
			{Framework: "mitre_attack", ControlID: "T1059", Title: "Command and Scripting Interpreter — exec-sink shapes (dangerous_functions, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1041", Title: "Exfiltration Over C2 Channel — exfil sink shapes (data_exfil, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1020", Title: "Automated Exfiltration — auto-exfil shapes (data_exfil, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1053.005", Title: "Scheduled Task/Job — persistence/beacon shapes (malware family)"},
			{Framework: "mitre_attack", ControlID: "T1547.001", Title: "Registry Run Keys — Run-key persistence prose (ANALOG)"},
			{Framework: "mitre_attack", ControlID: "T1083", Title: "File and Directory Discovery — traversal/discovery shapes (path_traversal, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1190", Title: "Exploit Public-Facing Application — injection static shapes (injection/xss, DIRECT source-shape)"},
		},
	},

	// ================================================================
	// Trust Framework / Agent Attestation family
	// ================================================================
	"AG-TRUST-AGENT-ATTESTATION": {
		ID:          "AG-TRUST-AGENT-ATTESTATION",
		Name:        "AI Agent Identity, Capability Contracts, and Cryptographic Attestations",
		Description: "Every AI agent has cryptographic identity, signed capability contracts, and signed behavioral attestations",
		Category:    "Trust Framework",
		ExternalControls: []ExternalControlRef{
			{Framework: "iso_42001", ControlID: "6.1.2", Title: "AI risk identification and analysis"},
			{Framework: "iso_42001", ControlID: "A.6.2.5", Title: "AI system lifecycle requirements"},
			{Framework: "iso_42001", ControlID: "5.2", Title: "AI policy"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk Management System"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-006", Title: "AI Agent Capability Attestation"},
			{Framework: "nist_ai_rmf", ControlID: "GOVERN 2.2", Title: "Roles, responsibilities, and lines of communication related to AI risks are documented and clear"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.3", Title: "Resources are provided to manage AI risks"},
			{Framework: "atlas", ControlID: "AML.T0019", Title: "Publish or Derive AI Model APIs"},
			{Framework: "atlas", ControlID: "AML.T0040", Title: "AI Supply Chain Compromise"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-4", Title: "Acquisition Process"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-5", Title: "Information System Processing and Storage"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-9", Title: "External System Services"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-22", Title: "Unsupported System Components"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-3", Title: "Supply Chain Controls and Processes"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-4", Title: "Provenance"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-6", Title: "Supplier Diversity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-8", Title: "Supply Chain Risk Assessment"},
			{Framework: "fedramp", ControlID: "FedRAMP-SR-12", Title: "Supply Chain Software and Firmware Integrity Verification"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-BA-03", Title: "BAA Attestation"},
			{Framework: "hitech", ControlID: "HITECH-BA-04", Title: "Business Associate Security"},
			{Framework: "tisax", ControlID: "TISAX-OR-11", Title: "Audit Management"},
			{Framework: "iso27001", ControlID: "A.8.46", Title: "Evidence Collection"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-009", Title: "Attestation"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-010", Title: "Documentation"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art53-001", Title: "Conformity Assessment"},
			{Framework: "nist_ai_rmf", ControlID: "GV-1.2", Title: "Accountability Structures"},
		},
	},

	// ================================================================
	// Output Filtering family
	// ================================================================
	"AG-OUTPUT-PII-SECRET-FILTER": {
		ID:          "AG-OUTPUT-PII-SECRET-FILTER",
		Name:        "AI Output Filtering for PII, Secrets, and Toxicity",
		Description: "Every AI response is scanned for PII, secrets, and toxicity before being returned to the user; matches are redacted or blocked",
		Category:    "Data Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "hipaa", ControlID: "§164.514(a)", Title: "De-identification of PHI"},
			{Framework: "hipaa", ControlID: "§164.514(b)", Title: "Safe harbor method for de-identification"},
			{Framework: "pci", ControlID: "3.4", Title: "Render PAN unreadable anywhere it is stored"},
			{Framework: "iso_42001", ControlID: "7.5", Title: "Documented information"},
			{Framework: "gdpr", ControlID: "GDPR-Art5", Title: "Data minimization"},
			{Framework: "gdpr", ControlID: "GDPR-Art25", Title: "Data protection by design and by default"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-002", Title: "Training Data Sanitization"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-AI-003", Title: "AI System Output Filtering"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.1", Title: "AI risks are identified, recorded, and managed"},
			{Framework: "iso27001", ControlID: "A.18.1.4", Title: "Privacy and protection of personally identifiable information"},
			{Framework: "owasp_llm", ControlID: "LLM02", Title: "Sensitive Information Disclosure"},
			{Framework: "nist_csf", ControlID: "PR.DS-01", Title: "Data-at-rest is protected"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-8", Title: "Spam Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-28", Title: "Protection of Information at Rest"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-3", Title: "Malicious Code Protection"},
			{Framework: "ferpa", ControlID: "FERPA-AI-001", Title: "AI Model Student Data Protection"},
			{Framework: "sox", ControlID: "SOX-AI-01", Title: "AI Model Financial Data Protection"},
			{Framework: "glba", ControlID: "GLBA-AI-001", Title: "AI Model NPI Protection"},
			{Framework: "cjis", ControlID: "CJIS-AI-01", Title: "AI Model CJI Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-01", Title: "AI Model Data Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-AI-05", Title: "AI Training Data Controls"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-PR-02", Title: "Patient Data Minimization"},
			{Framework: "hitech", ControlID: "HITECH-PR-03", Title: "Patient Data De-identification"},
			{Framework: "tisax", ControlID: "TISAX-PP-11", Title: "Data Subject Rights"},
			{Framework: "tisax", ControlID: "TISAX-PP-05", Title: "Privacy Assessment"},
			{Framework: "ccpa", ControlID: "CCPA-RT-01", Title: "Right to Know"},
			{Framework: "ccpa", ControlID: "CCPA-DL-01", Title: "Deletion Request"},
			{Framework: "ccpa", ControlID: "CCPA-DO-01", Title: "Opt-Out"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art52-001", Title: "Transparency Obligation"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art50-001", Title: "Disclosure"},
			{Framework: "ferpa", ControlID: "FERPA-ER-05", Title: "Record Disclosure Minimization"},
			{Framework: "nist_ai_rmf", ControlID: "MP-2.1", Title: "Stakeholder Identification"},
			{Framework: "mitre_attack", ControlID: "T1552", Title: "Unsecured Credentials — static credential material (secrets family, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1567.002", Title: "Exfiltration to Cloud Storage — cloud-upload sink shapes (data_exfil, DIRECT)"},
			{Framework: "mitre_attack", ControlID: "T1567.004", Title: "Exfiltration Over Webhook — webhook exfil shapes (compliance+data_exfil, DIRECT; AmcaStealer-verified)"},
		},
	},

	// ================================================================
	// Configuration Management / Baseline family"
	// ================================================================
	"AG-CM-BASELINE-CONFIG": {
		ID:          "AG-CM-BASELINE-CONFIG",
		Name:        "Configuration Baseline Management and Change Control",
		Description: "All system configurations are baseline-controlled, changes require approval, and component inventories are maintained",
		Category:    "Configuration Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC8.1", Title: "Change Management"},
			{Framework: "iso27001", ControlID: "A.12.1.2", Title: "Change management"},
			{Framework: "iso27001", ControlID: "A.12.5.1", Title: "Installation of software on operational systems"},
			{Framework: "hipaa", ControlID: "§164.312(a)(2)(iv)", Title: "Encryption and decryption"},
			{Framework: "pci", ControlID: "1.1", Title: "Install and maintain network security controls"},
			{Framework: "pci", ControlID: "2.2", Title: "Develop configuration standards for all system components"},
			{Framework: "nist_csf", ControlID: "PR.PS-01", Title: "A baseline configuration of information technology/industrial control systems is created and maintained"},
			{Framework: "nist_csf", ControlID: "PR.PS-03", Title: "Configuration change control processes are in place"},
			{Framework: "cis", ControlID: "CIS-4", Title: "Secure Configuration of Hardware and Software"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-2", Title: "Baseline Configuration"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-3", Title: "Configuration Change Control"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-5", Title: "Access Restrictions for Change"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-6", Title: "Configuration Settings"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-8", Title: "System Component Information"},
			{Framework: "cjis", ControlID: "CJIS-IM-01", Title: "Information Management Policy"},
			{Framework: "ferpa", ControlID: "FERPA-ER-003", Title: "Record Destruction Policy"},
			{Framework: "ferpa", ControlID: "FERPA-DI-001", Title: "Directory Information Classification"},
			{Framework: "ferpa", ControlID: "FERPA-AI-002", Title: "AI Training Data Consent"},
			{Framework: "sox", ControlID: "SOX-DP-01", Title: "Records Retention (Section 802)"},
			{Framework: "sox", ControlID: "SOX-DP-02", Title: "Data Integrity Controls"},
			{Framework: "glba", ControlID: "GLBA-FP-001", Title: "Privacy Notice"},
			{Framework: "glba", ControlID: "GLBA-FP-003", Title: "Information Sharing Safeguards"},
			{Framework: "glba", ControlID: "GLBA-DP-003", Title: "Data Retention and Disposal"},
			{Framework: "sox", ControlID: "SOX-CM-01", Title: "Change Authorization"},
			{Framework: "sox", ControlID: "SOX-CM-02", Title: "Change Testing"},
			{Framework: "sox", ControlID: "SOX-CM-03", Title: "Change Implementation"},
			{Framework: "sox", ControlID: "SOX-CM-04", Title: "Change Documentation"},
			{Framework: "sox", ControlID: "SOX-CM-05", Title: "Change Rollback"},
			{Framework: "cjis", ControlID: "CJIS-CC-01", Title: "Cloud Service Provider Security"},
			{Framework: "cjis", ControlID: "CJIS-CM-01", Title: "Configuration Management Policy"},
			{Framework: "cjis", ControlID: "CJIS-CM-02", Title: "Change Control"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DM-003", Title: "Change Management"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-01", Title: "Operational Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-02", Title: "Configuration Management"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-03", Title: "Change Control"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-05", Title: "Access Restrictions for Change"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-09", Title: "Baseline Configuration"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-10", Title: "Automated Change Support"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-11", Title: "Test and Validation"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-01", Title: "Change Management Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-02", Title: "Configuration Baseline"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-03", Title: "Change Control Board"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-04", Title: "Security Impact Analysis"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-05", Title: "Access Restrictions for Change"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-09", Title: "Test and Validation"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-CS-01", Title: "Configuration Security"},
			{Framework: "iso21434", ControlID: "ISO21434-CS-02", Title: "Secure Configuration"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CV-01", Title: "Configuration Management"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CV-02", Title: "Vulnerability Management"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CV-03", Title: "Patch Management"},
			{Framework: "tisax", ControlID: "TISAX-DSC-12", Title: "Secure Configuration"},
			{Framework: "iso27001", ControlID: "A.8.39", Title: "Configuration Hardening"},
			{Framework: "iso27001", ControlID: "A.8.38", Title: "System Securing"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-03", Title: "Configuration Change Management"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CM-11", Title: "User-Installed Software"},
		},
	},

	// ================================================================
	// Continuous Monitoring / Risk Assessment family
	// ================================================================
	"AG-CA-CONTINUOUS-MONITORING": {
		ID:          "AG-CA-CONTINUOUS-MONITORING",
		Name:        "Continuous Monitoring and Security Assessment",
		Description: "Ongoing security assessments, continuous monitoring dashboards, and independent 3PAO-level assessments",
		Category:    "Assessment and Monitoring",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC4.1", Title: "Monitoring Activities"},
			{Framework: "iso27001", ControlID: "A.18.2.1", Title: "Independent review of information security"},
			{Framework: "iso27001", ControlID: "A.18.2.2", Title: "Compliance with security policies and standards"},
			{Framework: "hipaa", ControlID: "§164.308(a)(8)", Title: "Evaluation"},
			{Framework: "pci", ControlID: "11.3", Title: "Implement a methodology for penetration testing"},
			{Framework: "nist_csf", ControlID: "ID.RA-01", Title: "Vulnerabilities in assets are identified"},
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "The network is monitored to detect events"},
			{Framework: "cis", ControlID: "CIS-7", Title: "Continuous Vulnerability Management"},
			{Framework: "fips_140", ControlID: "FIPS-140-005", Title: "Continuous Monitoring of Cryptographic Module Integrity"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-2", Title: "Security Assessments"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-7", Title: "Continuous Monitoring"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-8", Title: "Penetration Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-9", Title: "Internal System Connections"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-3", Title: "Risk Assessment"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-5", Title: "Vulnerability Monitoring and Scanning"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-6", Title: "Technical Surveillance and Countermeasures"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-7", Title: "Supply Chain Risk Assessment"},
			{Framework: "nist_csf", ControlID: "DE.CM-02", Title: "Asset vulnerability monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-04", Title: "Behavior monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-05", Title: "Service provider monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-06", Title: "External service monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-08", Title: "Performance monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-09", Title: "Physical environment monitoring"},
			{Framework: "nist_csf", ControlID: "DE.CM-10", Title: "Unauthorized technology detection"},
			{Framework: "cjis", ControlID: "CJIS-SI-03", Title: "Security Alerts and Advisories"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-19", Title: "Account Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-04", Title: "Change Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-04", Title: "Continuous Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-05", Title: "Plan of Action and Milestones"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-09", Title: "Remediation Actions"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-BA-01", Title: "Business Associate Oversight"},
			{Framework: "hitech", ControlID: "HITECH-BA-02", Title: "BAA Requirements"},
			{Framework: "tisax", ControlID: "TISAX-IS-14", Title: "Compliance Monitoring"},
			{Framework: "tisax", ControlID: "TISAX-OR-08", Title: "Risk Monitoring"},
			{Framework: "iso27001", ControlID: "A.8.36", Title: "Compliance Verification"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-006", Title: "Continuous Monitoring"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-007", Title: "Periodic Review"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-GC-008", Title: "Post-Market Monitoring"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art27-001", Title: "Post-Market Plan"},
			{Framework: "ccpa", ControlID: "CCPA-AD-01", Title: "Automated Decision-Making Audit"},
			{Framework: "ccpa", ControlID: "CCPA-AD-02", Title: "Algorithm Audit"},
			{Framework: "ferpa", ControlID: "FERPA-CE-01", Title: "Compliance Monitoring"},
			{Framework: "nist_ai_rmf", ControlID: "MS-1.1", Title: "Performance Metrics"},
			{Framework: "nist_ai_rmf", ControlID: "MG-3.1", Title: "Continuous Improvement"},
			{Framework: "nist_ai_rmf", ControlID: "GV-3.1", Title: "AI System Inventory"},
		},
	},

	// ================================================================
	// Incident Response family
	// ================================================================
	"AG-IR-INCIDENT-RESPONSE": {
		ID:          "AG-IR-INCIDENT-RESPONSE",
		Name:        "Incident Response and Reporting Automation",
		Description: "Automated incident detection, classification, response playbooks, and regulatory reporting with IOC federation",
		Category:    "Incident Response",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.3", Title: "Incident Management"},
			{Framework: "soc2", ControlID: "CC7.4", Title: "Security Breach Notification"},
			{Framework: "iso27001", ControlID: "A.16.1.1", Title: "Responsibilities and procedures"},
			{Framework: "iso27001", ControlID: "A.16.1.4", Title: "Information security event assessment"},
			{Framework: "iso27001", ControlID: "A.16.1.5", Title: "Information security event collection"},
			{Framework: "hipaa", ControlID: "§164.308(a)(6)", Title: "Security incident procedures"},
			{Framework: "pci", ControlID: "12.10", Title: "Implement an incident response plan"},
			{Framework: "nist_csf", ControlID: "RS.AN-01", Title: "Notifications from detection systems are investigated"},
			{Framework: "nist_csf", ControlID: "RS.CO-01", Title: "Incident information is shared with authorized stakeholders"},
			{Framework: "cis", ControlID: "CIS-17", Title: "Incident Response Management"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art18-001", Title: "Reporting of Serious Incidents"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-4", Title: "Incident Handling"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-5", Title: "Incident Monitoring"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-6", Title: "Incident Reporting"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-7", Title: "Incident Response Assistance"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-8", Title: "Incident Response Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-6", Title: "Audit Review, Analysis, and Reporting"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4", Title: "Information System Monitoring"},
			{Framework: "cjis", ControlID: "CJIS-PS-03", Title: "Incident Response Training"},
			{Framework: "ferpa", ControlID: "FERPA-CD-002", Title: "Health/Safety Exception"},
			{Framework: "nist_csf", ControlID: "RS.AN-02", Title: "Incident analysis"},
			{Framework: "nist_csf", ControlID: "RS.AN-03", Title: "Forensic analysis"},
			{Framework: "nist_csf", ControlID: "RS.AN-04", Title: "Incident categorization"},
			{Framework: "nist_csf", ControlID: "RS.AN-05", Title: "Trend analysis"},
			{Framework: "nist_csf", ControlID: "RS.MA-02", Title: "Incident handling"},
			{Framework: "nist_csf", ControlID: "RS.MA-03", Title: "Incident mitigation"},
			{Framework: "nist_csf", ControlID: "RS.MA-04", Title: "Incident resolution"},
			{Framework: "nist_csf", ControlID: "RS.MA-05", Title: "Incident recovery"},
			{Framework: "nist_csf", ControlID: "RS.MI-01", Title: "Mitigation"},
			{Framework: "nist_csf", ControlID: "RS.MI-02", Title: "Mitigation analysis"},
			{Framework: "nist_csf", ControlID: "RS.MI-03", Title: "Mitigation implementation"},
			{Framework: "nist_csf", ControlID: "RS.MI-04", Title: "Mitigation validation"},
			{Framework: "sox", ControlID: "SOX-WP-03", Title: "Whistleblower Investigations"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-07", Title: "Incident Handling"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-08", Title: "Incident Information Collection"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-09", Title: "Evidentiary Preservation"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-11", Title: "Forensic Analysis"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-12", Title: "Incident Mitigation"},
			// v3.8.0: Expanded framework mappings
			{Framework: "hitech", ControlID: "HITECH-BN-04", Title: "Breach Notification Timeline"},
			{Framework: "hitech", ControlID: "HITECH-BN-05", Title: "Breach Notification Content"},
			{Framework: "iso21434", ControlID: "ISO21434-IR-01", Title: "Incident Response"},
			{Framework: "iso21434", ControlID: "ISO21434-IR-02", Title: "Recovery"},
			{Framework: "ffiec", ControlID: "FFIEC-IT-03", Title: "Incident Response"},
			{Framework: "ffiec", ControlID: "FFIEC-IT-04", Title: "Vendor Management"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CR-01", Title: "Incident Coordination"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-CR-02", Title: "Incident Reporting"},
			{Framework: "tisax", ControlID: "TISAX-IS-11", Title: "Incident Response"},
			{Framework: "tisax", ControlID: "TISAX-OR-07", Title: "Incident Management"},
			{Framework: "iso27001", ControlID: "A.5.33", Title: "Protection of Records"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-PE-001", Title: "Penalty Framework"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-PE-002", Title: "Administrative Fines"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art73-001", Title: "Incident Reporting"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-09", Title: "Incident Response"},
			{Framework: "nist_ai_rmf", ControlID: "MG-1.2", Title: "AI Risk Response"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IR-07", Title: "Incident Monitoring"},
		},
	},

	// ================================================================
	// Boundary Protection / Network Security family
	// ================================================================
	"AG-SC-BOUNDARY-PROTECTION": {
		ID:          "AG-SC-BOUNDARY-PROTECTION",
		Name:        "Boundary Protection, Session Management, and Cryptographic Key Management",
		Description: "Network boundary protection, session authenticity enforcement, and cryptographic key management for data at rest and in transit",
		Category:    "System and Communications Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "CC6.6", Title: "System Operations - Audit Logging"},
			{Framework: "iso27001", ControlID: "A.13.1.1", Title: "Network controls"},
			{Framework: "iso27001", ControlID: "A.13.1.3", Title: "Securing application services transactions"},
			{Framework: "hipaa", ControlID: "§164.312(e)(1)", Title: "Transmission Security"},
			{Framework: "pci", ControlID: "1.1", Title: "Install and maintain network security controls"},
			{Framework: "pci", ControlID: "4.1", Title: "Use strong cryptography for cardholder data transmission"},
			{Framework: "nist_csf", ControlID: "PR.AA-05", Title: "Network integrity is protected"},
			{Framework: "nist_csf", ControlID: "PR.DS-02", Title: "Data-in-transit is protected"},
			{Framework: "cis", ControlID: "CIS-12", Title: "Network Infrastructure Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-4", Title: "Information in Shared Resources"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-7", Title: "Boundary Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-12", Title: "Cryptographic Key Establishment and Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-13", Title: "Cryptographic Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-23", Title: "Session Authenticity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-28", Title: "Protection of Information at Rest"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS Mode Enabled"},
			// v3.6.0 M3: CMMC L2, NIST 800-171, HITRUST, TISAX, CCPA cross-framework mappings
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-02", Title: "Access Control Policy"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-03", Title: "Role Based Access Control"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-04", Title: "Remote Access Control"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-2", Title: "Account Management"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-3", Title: "Access Enforcement"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-6", Title: "Least Privilege"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-17", Title: "Remote Access"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-04", Title: "MFA Enforcement"},
			{Framework: "tisax", ControlID: "TISAX-IS-03", Title: "Asset Management"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "sox", ControlID: "SOX-CE-03", Title: "Risk Assessment Framework"},
			{Framework: "glba", ControlID: "GLBA-SG-002", Title: "Risk Assessment"},
			{Framework: "glba", ControlID: "GLBA-SG-004", Title: "Vendor Management"},
			{Framework: "cjis", ControlID: "CJIS-PP-02", Title: "Mobile Device Security"},
			{Framework: "cjis", ControlID: "CJIS-SC-05", Title: "Security Function Isolation"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-11", Title: "Wireless Access Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-12", Title: "Mobile Device Access"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-14", Title: "Access Control for Mobile Code"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-17", Title: "Mobile Device Management"},
			// v3.8.0: Expanded framework mappings
			{Framework: "ffiec", ControlID: "FFIEC-IS-05", Title: "Network Security"},
			{Framework: "ffiec", ControlID: "FFIEC-IS-06", Title: "Boundary Protection"},
		},
	},

	// ================================================================
	// P0: Newly-promoted FedRAMP controls (AC-10, IA-10, IR-10,
	//     SC-6, SC-22, CM-9, CM-11) mapped to all frameworks.
	// ================================================================

	"AG-AC-CONCURRENT-SESSIONS": {
		ID:          "AG-AC-CONCURRENT-SESSIONS",
		Name:        "Concurrent Session Control and Session Management",
		Description: "Limiting concurrent sessions, session lock, session termination, and session enforcement to prevent unauthorized access",
		Category:    "Access Control",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "iso27001", ControlID: "A.9.4.2", Title: "Secure log-on procedures"},
			{Framework: "iso27001", ControlID: "A.9.2.6", Title: "Removal of access rights"},
			{Framework: "hipaa", ControlID: "§164.312(a)(1)", Title: "Access Control"},
			{Framework: "pci", ControlID: "8.1", Title: "Define and implement user identification policies"},
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identities and credentials are managed"},
			{Framework: "nist_csf", ControlID: "PR.AA-07", Title: "Users, devices, and other assets are authenticated"},
			{Framework: "cis", ControlID: "CIS-6", Title: "Access Control Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-10", Title: "Concurrent Session Control"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-12", Title: "Session Termination"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-11", Title: "Session Lock"},
			{Framework: "fips_140", ControlID: "FIPS-140-003", Title: "Authentication mechanisms"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A07", Title: "Identification and Authentication Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-02", Title: "Access Control Policy"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-2", Title: "Account Management"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-001", Title: "BES Cyber System Categorization"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-002", Title: "Impact Rating Assignment"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SM-001", Title: "Security Management Controls"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-EP-001", Title: "Electronic Security Perimeter"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-PS-001", Title: "Physical Security Perimeter"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-PS-002", Title: "Transmission Station Security"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SS-001", Title: "System Security Management"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SS-002", Title: "Patch Management"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-IR-001", Title: "Incident Response and Reporting"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-IP-001", Title: "Information Protection"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SC-001", Title: "Supply Chain Risk Management"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-AI-001", Title: "AI Model BES Data Protection"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-AI-002", Title: "AI Audit Trail for BES Operations"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-EP-001", Title: "Electronic Security Perimeter"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-AI-001", Title: "AI Model BES Data Protection"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-AI-002", Title: "AI Audit Trail for BES Operations"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-25", Title: "Concurrent Session Control"},
		},
	},

	"AG-IA-ADVERSARY-DETECTION": {
		ID:          "AG-IA-ADVERSARY-DETECTION",
		Name:        "Adversary Detection and Identification Assurance",
		Description: "Adversary identification, authenticator assurance, and non-organizational user authentication to prevent credential-based attacks",
		Category:    "Identification and Authentication",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "iso27001", ControlID: "A.9.2.1", Title: "User registration and de-registration"},
			{Framework: "iso27001", ControlID: "A.9.4.2", Title: "Secure log-on procedures"},
			{Framework: "hipaa", ControlID: "§164.312(d)", Title: "Person or Entity Authentication"},
			{Framework: "pci", ControlID: "8.2", Title: "Authenticate users with unique ID and strong authentication"},
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identities and credentials are managed"},
			{Framework: "nist_csf", ControlID: "PR.AA-07", Title: "Users, devices, and other assets are authenticated"},
			{Framework: "cis", ControlID: "CIS-6", Title: "Access Control Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-10", Title: "Adversary Detection and Identification"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-1", Title: "Identification and Authentication Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-4", Title: "Identifier Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-9", Title: "Non-Organizational Users"},
			{Framework: "fedramp", ControlID: "FedRAMP-IA-11", Title: "Authenticator Assurance"},
			{Framework: "fips_140", ControlID: "FIPS-140-003", Title: "Authentication mechanisms"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A07", Title: "Identification and Authentication Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IA-01", Title: "Identification and Authentication"},
			{Framework: "nist800171", ControlID: "NIST800171-IA-2", Title: "User Identification and Authentication"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nist_csf", ControlID: "DE.AE-09", Title: "Adversary identification"},
			{Framework: "hitrust", ControlID: "HITRUST-ID-07", Title: "Device Identification"},
		},
	},

	"AG-IR-INTEGRATION": {
		ID:          "AG-IR-INTEGRATION",
		Name:        "Incident Response Integration and Coordination",
		Description: "IR integration, incident response assistance, incident monitoring, and coordinated incident handling across organizational boundaries",
		Category:    "Incident Response",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.4", Title: "Security Breach Notification"},
			{Framework: "iso27001", ControlID: "A.16.1.1", Title: "Responsibilities and procedures"},
			{Framework: "iso27001", ControlID: "A.16.1.4", Title: "Information security event assessment"},
			{Framework: "hipaa", ControlID: "§164.308(a)(6)", Title: "Security incident procedures"},
			{Framework: "pci", ControlID: "12.10", Title: "Implement an incident response plan"},
			{Framework: "nist_csf", ControlID: "RS.AN-01", Title: "Notifications from detection systems are investigated"},
			{Framework: "nist_csf", ControlID: "RS.CO-01", Title: "Incident information is shared with authorized stakeholders"},
			{Framework: "cis", ControlID: "CIS-17", Title: "Incident Response Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-10", Title: "IR Integration"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-9", Title: "Incident Response Assistance"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-7", Title: "Incident Response Assistance"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-5", Title: "Incident Monitoring"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A10", Title: "Server-Side Request Forgery"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art18-001", Title: "Reporting of Serious Incidents"},
			{Framework: "gdpr", ControlID: "GDPR-Art33", Title: "Notification of data breach"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IR-01", Title: "Incident Response"},
			{Framework: "nist800171", ControlID: "NIST800171-IR-4", Title: "Incident Handling"},
			{Framework: "hitrust", ControlID: "HITRUST-IM-01", Title: "Incident Management"},
			{Framework: "tisax", ControlID: "TISAX-DP-07", Title: "Incident Handling"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nist_csf", ControlID: "RC.CO-01", Title: "Recovery communication"},
			{Framework: "nist_csf", ControlID: "RC.CO-02", Title: "Stakeholder communication"},
			{Framework: "nist_csf", ControlID: "RC.CO-03", Title: "Recovery coordination"},
			{Framework: "nist_csf", ControlID: "RC.CO-04", Title: "Recovery lessons learned"},
			{Framework: "nist_csf", ControlID: "RS.CO-02", Title: "Internal communication"},
			{Framework: "nist_csf", ControlID: "RS.CO-03", Title: "External communication"},
			{Framework: "nist_csf", ControlID: "RS.CO-04", Title: "Coordination"},
			{Framework: "sox", ControlID: "SOX-S1107", Title: "Section 1107 - Retaliation"},
			{Framework: "sox", ControlID: "SOX-S409", Title: "Section 409 - Real-time Disclosure"},
			{Framework: "cjis", ControlID: "CJIS-IR-04", Title: "Incident Reporting"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-PS-004", Title: "Incident Reporting"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-05", Title: "Incident Reporting"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-10", Title: "Incident Communication"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-15", Title: "Incident Response Assistance"},
		},
	},

	"AG-SC-RESOURCE-AVAILABILITY": {
		ID:          "AG-SC-RESOURCE-AVAILABILITY",
		Name:        "Resource Availability, Fail-Safe Networks, and Boundary Defense",
		Description: "System resource availability, fail-safe network configurations, denial-of-service protection, and boundary protection enforcement",
		Category:    "System and Communications Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "A1.2", Title: "System Availability"},
			{Framework: "iso27001", ControlID: "A.12.3", Title: "Separation of networks"},
			{Framework: "iso27001", ControlID: "A.17.1", Title: "Information security continuity"},
			{Framework: "hipaa", ControlID: "§164.312(b)", Title: "Audit Controls"},
			{Framework: "hipaa", ControlID: "§164.308(a)(7)", Title: "Contingency Plan"},
			{Framework: "pci", ControlID: "1.1", Title: "Install and maintain network security controls"},
			{Framework: "pci", ControlID: "11.4", Title: "Use network intrusion detection and prevention"},
			{Framework: "nist_csf", ControlID: "PR.AA-05", Title: "Network integrity is protected"},
			{Framework: "nist_csf", ControlID: "PR.IR-02", Title: "Access is managed"},
			{Framework: "cis", ControlID: "CIS-12", Title: "Network Infrastructure Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-6", Title: "Resource Availability"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-22", Title: "Fail-Safe Network"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-5", Title: "Denial-of-Service Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-3", Title: "Security Function Isolation"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-7", Title: "Boundary Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-39", Title: "Information Process Isolation"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-SC-01", Title: "System and Communications Protection"},
			{Framework: "nist800171", ControlID: "NIST800171-SC-5", Title: "Denial-of-Service Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-14", Title: "Capacity Planning"},
			{Framework: "iso27001", ControlID: "A.8.6", Title: "Capacity Management"},
			{Framework: "iso27001", ControlID: "A.8.44", Title: "Redundancy"},
		},
	},

	"AG-CM-CONFIGURATION-PLANNING": {
		ID:          "AG-CM-CONFIGURATION-PLANNING",
		Name:        "Configuration Management Planning and Software Restrictions",
		Description: "Configuration management planning, software installation restrictions, change control, and baseline enforcement across the system lifecycle",
		Category:    "Configuration Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC8.1", Title: "Change Management"},
			{Framework: "iso27001", ControlID: "A.12.1.2", Title: "Change management"},
			{Framework: "iso27001", ControlID: "A.12.5.1", Title: "Installation of software on operational systems"},
			{Framework: "hipaa", ControlID: "§164.308(a)(8)", Title: "Evaluation"},
			{Framework: "pci", ControlID: "6.4", Title: "Public-facing web application changes follow change control processes"},
			{Framework: "nist_csf", ControlID: "PR.PS-03", Title: "Configurations are established and maintained"},
			{Framework: "nist_csf", ControlID: "PR.PS-01", Title: "A baseline configuration is maintained"},
			{Framework: "cis", ControlID: "CIS-10", Title: "Security Assessment and Penetration Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-1", Title: "Configuration Management Policy"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-9", Title: "Configuration Management Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-11", Title: "Software Installation Restrictions"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-4", Title: "Security Impact Analysis"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-7", Title: "Least Functionality"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-10", Title: "Software Usage Restrictions"},
			{Framework: "fedramp", ControlID: "FedRAMP-CM-12", Title: "Information Location"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.5", Title: "AI system documentation"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art25", Title: "Data protection by design and by default"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CM-01", Title: "Configuration Management"},
			{Framework: "nist800171", ControlID: "NIST800171-CM-3", Title: "Configuration Change Control"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-CM-03", Title: "Security Impact Analysis"},
			{Framework: "cjis", ControlID: "CJIS-CM-04", Title: "Change Implementation"},
			{Framework: "cjis", ControlID: "CJIS-CM-05", Title: "Software Usage"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-25", Title: "Device Hardening"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-06", Title: "Configuration Settings"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-07", Title: "Least Functionality"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-06", Title: "Configuration Settings"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-07", Title: "Least Functionality"},
			{Framework: "hitrust", ControlID: "HITRUST-CA-10", Title: "Software Usage and Restrictions"},
		},
	},

	// ================================================================
	// P1: Missing NIST 800-53 families (AT, CP, MA, MP, PE, PL, PM, PS)
	// and P2: remaining controls from partially-mapped families.
	// ================================================================

	"AG-AT-AWARENESS-TRAINING": {
		ID:          "AG-AT-AWARENESS-TRAINING",
		Name:        "Awareness and Training Program",
		Description: "Security awareness training, role-based training, insider threat training, and training records management",
		Category:    "Awareness and Training",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC1.4", Title: "Demonstrates Commitment to Integrity"},
			{Framework: "iso27001", ControlID: "A.6.3", Title: "Information security awareness, education and training"},
			{Framework: "hipaa", ControlID: "§164.308(a)(5)(i)", Title: "Security Awareness and Training"},
			{Framework: "pci", ControlID: "12.4", Title: "Security awareness training"},
			{Framework: "nist_csf", ControlID: "PR.AT-01", Title: "Understanding threats"},
			{Framework: "nist_csf", ControlID: "PR.AT-02", Title: "Role-based training"},
			{Framework: "cis", ControlID: "CIS-14", Title: "Security Awareness and Skills Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-AT-1", Title: "Security Awareness and Training Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AT-2", Title: "Security Awareness Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-AT-3", Title: "Role-Based Training"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.5", Title: "AI system documentation"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A10", Title: "Server-Side Request Forgery"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art14-001", Title: "Human oversight measures"},
			{Framework: "gdpr", ControlID: "GDPR-Art13", Title: "Information to data subjects"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AT-01", Title: "Awareness and Training"},
			{Framework: "nist800171", ControlID: "NIST800171-AT-1", Title: "Security Awareness and Training"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-PS-02", Title: "Security Awareness Training"},
			{Framework: "ferpa", ControlID: "FERPA-ER-001", Title: "Education Records Access"},
			{Framework: "sox", ControlID: "SOX-CE-02", Title: "Control Environment"},
			{Framework: "sox", ControlID: "SOX-WP-02", Title: "Anonymous Reporting Mechanism"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-PT-002", Title: "Cyber Security Training"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CM-001", Title: "Configuration Change Management"},
			{Framework: "nist_csf", ControlID: "PR.AT-03", Title: "Role-based training"},
			{Framework: "nist_csf", ControlID: "PR.AT-04", Title: "Training updates"},
			{Framework: "sox", ControlID: "SOX-IC-01", Title: "Information Communication"},
			{Framework: "sox", ControlID: "SOX-IC-02", Title: "Internal Communication"},
			{Framework: "sox", ControlID: "SOX-IC-03", Title: "External Communication"},
			{Framework: "cjis", ControlID: "CJIS-IR-02", Title: "Incident Response Training"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-PS-002", Title: "Security Awareness Training"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-05", Title: "Security Awareness Training"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-06", Title: "Role-Based Training"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-07", Title: "Training Records"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-03", Title: "Contingency Training"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-03", Title: "Incident Response Training"},
			// v3.8.0: Expanded framework mappings
			{Framework: "ffiec", ControlID: "FFIEC-IT-05", Title: "Security Awareness"},
			{Framework: "ffiec", ControlID: "FFIEC-IT-06", Title: "Training Program"},
			{Framework: "tisax", ControlID: "TISAX-IS-10", Title: "Security Awareness"},
			{Framework: "tisax", ControlID: "TISAX-PP-09", Title: "Security Training"},
			{Framework: "ferpa", ControlID: "FERPA-DS-05", Title: "Security Training"},
			{Framework: "ferpa", ControlID: "FERPA-CE-03", Title: "Training Compliance"},
		},
	},

	"AG-CP-CONTINGENCY": {
		ID:          "AG-CP-CONTINGENCY",
		Name:        "Contingency Planning and Business Continuity",
		Description: "Contingency planning, contingency training, system backup, recovery, and alternate processing sites for operational resilience",
		Category:    "Contingency Planning",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "A1.2", Title: "System Availability"},
			{Framework: "soc2", ControlID: "A1.3", Title: "System Backup and Recovery"},
			{Framework: "iso27001", ControlID: "A.17.1", Title: "Information security continuity"},
			{Framework: "iso27001", ControlID: "A.17.2", Title: "Redundancies"},
			{Framework: "hipaa", ControlID: "§164.308(a)(7)", Title: "Contingency Plan"},
			{Framework: "pci", ControlID: "12.10", Title: "Implement an incident response plan"},
			{Framework: "nist_csf", ControlID: "PR.PS-06", Title: "Response and recovery plans are tested"},
			{Framework: "nist_csf", ControlID: "RC.RP-01", Title: "Recovery plan is executed"},
			{Framework: "cis", ControlID: "CIS-11", Title: "Data Recovery"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-1", Title: "Contingency Planning Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-2", Title: "Contingency Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-3", Title: "Contingency Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-4", Title: "Contingency Plan Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-6", Title: "Alternate Storage Site"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-7", Title: "Alternate Processing Site"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-8", Title: "Telecommunications Services"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-9", Title: "System Backup"},
			{Framework: "fedramp", ControlID: "FedRAMP-CP-10", Title: "System Recovery and Reconstitution"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A10", Title: "Server-Side Request Forgery"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CM-01", Title: "Configuration Management"},
			{Framework: "nist800171", ControlID: "NIST800171-CP-1", Title: "Contingency Planning"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-RP-001", Title: "Recovery Planning"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-01", Title: "Contingency Planning Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-02", Title: "Contingency Plan"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-04", Title: "Contingency Plan Testing"},
		},
	},

	"AG-CA-SECURITY-ASSESSMENT": {
		ID:          "AG-CA-SECURITY-ASSESSMENT",
		Name:        "Security Assessment, Authorization, and Risk Assessment",
		Description: "Security assessments, independent assessments, penetration testing, risk assessment, and internal system connections evaluation",
		Category:    "Security Assessment and Authorization",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC4.1", Title: "Risk Assessment"},
			{Framework: "iso27001", ControlID: "A.18.2.1", Title: "Independent review of information security"},
			{Framework: "hipaa", ControlID: "§164.308(a)(8)", Title: "Evaluation"},
			{Framework: "pci", ControlID: "11.3", Title: "Penetration testing methodology"},
			{Framework: "nist_csf", ControlID: "ID.RA-01", Title: "Asset vulnerabilities are identified"},
			{Framework: "nist_csf", ControlID: "ID.RA-04", Title: "Threat and vulnerability information is identified"},
			{Framework: "cis", ControlID: "CIS-10", Title: "Security Assessment and Penetration Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-1", Title: "Security Assessment Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-3", Title: "System Interconnections"},
			{Framework: "fedramp", ControlID: "FedRAMP-CA-5", Title: "Plan of Action and Milestones"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-1", Title: "Risk Assessment Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-4", Title: "Vulnerability Scanning"},
			{Framework: "fedramp", ControlID: "FedRAMP-RA-9", Title: "Threat Hunting"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A09", Title: "Security Logging and Monitoring Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art35", Title: "Data protection impact assessment"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CA-01", Title: "Security Assessment and Authorization"},
			{Framework: "nist800171", ControlID: "NIST800171-CA-2", Title: "Security Assessments"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "sox", ControlID: "SOX-FR-01", Title: "Financial Statement Integrity"},
			{Framework: "sox", ControlID: "SOX-FR-03", Title: "Audit Committee Oversight"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SS-001", Title: "System Security Management"},
			{Framework: "sox", ControlID: "SOX-S404a", Title: "Section 404(a) - Management Assessment"},
			{Framework: "sox", ControlID: "SOX-S404b", Title: "Section 404(b) - Auditor Attestation"},
			{Framework: "hitrust", ControlID: "HITRUST-OR-10", Title: "Security Authorization"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-02", Title: "Security Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-03", Title: "Assessment Authorization"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-07", Title: "Security Assessment Plan"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-08", Title: "Assessment Report"},
			{Framework: "hitrust", ControlID: "HITRUST-RA-10", Title: "Independent Assessment"},
			// v3.8.0: Expanded framework mappings
			{Framework: "ffiec", ControlID: "FFIEC-IT-01", Title: "IT Examination"},
			{Framework: "ffiec", ControlID: "FFIEC-IT-02", Title: "Risk Assessment"},
		},
	},

	"AG-AC-ACCESS-ENFORCEMENT": {
		ID:          "AG-AC-ACCESS-ENFORCEMENT",
		Name:        "Access Enforcement, Information Sharing, and Public Content",
		Description: "Access enforcement, information sharing controls, publicly accessible content management, data mining protection, and policy support",
		Category:    "Access Control",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "CC6.3", Title: "Logical Access Security"},
			{Framework: "iso27001", ControlID: "A.9.4.1", Title: "Information access restriction"},
			{Framework: "iso27001", ControlID: "A.8.10", Title: "Storage media"},
			{Framework: "hipaa", ControlID: "§164.312(a)(1)", Title: "Access Control"},
			{Framework: "pci", ControlID: "7.1", Title: "Restrict access to need-to-know basis"},
			{Framework: "nist_csf", ControlID: "PR.AA-01", Title: "Identities and credentials are managed"},
			{Framework: "nist_csf", ControlID: "PR.AA-04", Title: "Access permissions are managed"},
			{Framework: "cis", ControlID: "CIS-6", Title: "Access Control Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-1", Title: "Access Control Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-4", Title: "Information Flow Enforcement"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-5", Title: "Separation of Duties"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-7", Title: "Unsuccessful Login Attempts"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-8", Title: "System Use Notification"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-20", Title: "Use of External Systems"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-21", Title: "Information Sharing"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-22", Title: "Publicly Accessible Content"},
			{Framework: "fedramp", ControlID: "FedRAMP-AC-23", Title: "Data Mining Protection"},
			{Framework: "fips_140", ControlID: "FIPS-140-003", Title: "Authentication mechanisms"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A01", Title: "Broken Access Control"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art5", Title: "Data minimization"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-02", Title: "Access Control Policy"},
			{Framework: "nist800171", ControlID: "NIST800171-AC-3", Title: "Access Enforcement"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-AC-01", Title: "Access Control Policy"},
			{Framework: "ferpa", ControlID: "FERPA-ER-001", Title: "Education Records Access"},
			{Framework: "ferpa", ControlID: "FERPA-DI-002", Title: "Opt-Out Mechanism"},
			{Framework: "ferpa", ControlID: "FERPA-DI-003", Title: "Disclosure Consent"},
			{Framework: "ferpa", ControlID: "FERPA-CD-001", Title: "Authorized Disclosure"},
			{Framework: "ferpa", ControlID: "FERPA-ER-002", Title: "Record Amendment Rights"},
			{Framework: "sox", ControlID: "SOX-DP-03", Title: "Access Controls for Financial Systems"},
			{Framework: "sox", ControlID: "SOX-AM-02", Title: "IT Security Controls"},
			{Framework: "sox", ControlID: "SOX-AM-01", Title: "Change Management"},
			{Framework: "glba", ControlID: "GLBA-SG-003", Title: "Access Controls"},
			{Framework: "glba", ControlID: "GLBA-PP-002", Title: "Customer Authentication"},
			{Framework: "glba", ControlID: "GLBA-FP-002", Title: "Opt-Out Rights"},
			{Framework: "cjis", ControlID: "CJIS-AC-05", Title: "Information Flow Enforcement"},
			{Framework: "cjis", ControlID: "CJIS-AC-07", Title: "Least Privilege"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-17", Title: "Public Access"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-20", Title: "Shared/Group Account Prohibition"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-22", Title: "Information Flow Enforcement"},
			// v3.8.0: Expanded framework mappings
			{Framework: "tsa_sd", ControlID: "TSA-SD-AC-01", Title: "Access Control"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-AC-02", Title: "Remote Access"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-04", Title: "Access Management"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-05", Title: "Electronic Access Control"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-01", Title: "System Access"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AC-23", Title: "Privileged Account Management"},
		},
	},

	"AG-AU-AUDIT-MONITORING": {
		ID:          "AG-AU-AUDIT-MONITORING",
		Name:        "Audit Monitoring, Analysis, and Retention",
		Description: "Audit monitoring, event analysis, record retention, audit reduction, and evidence preservation for compliance verification",
		Category:    "Audit and Accountability",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC4.1", Title: "Risk Assessment"},
			{Framework: "soc2", ControlID: "CC7.2", Title: "Monitoring Activities"},
			{Framework: "iso27001", ControlID: "A.12.4.1", Title: "Event logging"},
			{Framework: "iso27001", ControlID: "A.12.4.3", Title: "Administrator and operator logs"},
			{Framework: "hipaa", ControlID: "§164.312(b)", Title: "Audit Controls"},
			{Framework: "hipaa", ControlID: "§164.530(j)", Title: "Retention of documentation"},
			{Framework: "pci", ControlID: "10.1", Title: "Implement audit trails"},
			{Framework: "pci", ControlID: "10.7", Title: "Retain audit trail history"},
			{Framework: "nist_csf", ControlID: "DE.AE-02", Title: "Events are analyzed"},
			{Framework: "nist_csf", ControlID: "DE.AE-04", Title: "Impact of events is determined"},
			{Framework: "cis", ControlID: "CIS-8", Title: "Audit Log Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-1", Title: "Audit and Accountability Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-4", Title: "Audit Storage Capacity"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-5", Title: "Response to Audit Processing Failures"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-7", Title: "Audit Reduction and Report Generation"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-11", Title: "Audit Record Retention"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-13", Title: "Audit Monitoring and Analysis"},
			{Framework: "fedramp", ControlID: "FedRAMP-AU-14", Title: "Session Audit"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A09", Title: "Security Logging and Monitoring Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-001", Title: "Transparency obligations"},
			{Framework: "gdpr", ControlID: "GDPR-Art30", Title: "Records of processing activities"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AU-01", Title: "Audit and Accountability"},
			{Framework: "nist800171", ControlID: "NIST800171-AU-2", Title: "Audit Events"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-DP-07", Title: "Incident Handling"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-AC-03", Title: "Audit and Accountability"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-EP-002", Title: "Electronic Access Monitoring"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-VM-01", Title: "Validation"},
			{Framework: "iso21434", ControlID: "ISO21434-VM-02", Title: "Verification"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-CS-11", Title: "Audit Logging"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AU-10", Title: "Audit Record Generation"},
		},
	},

	"AG-PL-PLANNING": {
		ID:          "AG-PL-PLANNING",
		Name:        "Security Planning and Program Management",
		Description: "Security planning, program management, and policy oversight for organizational security posture",
		Category:    "Planning and Program Management",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC2.1", Title: "Communication of Quality Objectives"},
			{Framework: "iso27001", ControlID: "A.5.1", Title: "Policies for information security"},
			{Framework: "hipaa", ControlID: "§164.308(a)(1)", Title: "Security Management Process"},
			{Framework: "pci", ControlID: "12.1", Title: "Establish security policies and procedures"},
			{Framework: "nist_csf", ControlID: "GV.OC-01", Title: "Organizational context is understood"},
			{Framework: "nist_csf", ControlID: "GV.OC-02", Title: "Risk management strategy is established"},
			{Framework: "cis", ControlID: "CIS-1", Title: "Inventory and Control of Enterprise Assets"},
			{Framework: "fedramp", ControlID: "FedRAMP-PL-1", Title: "Security Planning Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-PL-2", Title: "System Security Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-PM-1", Title: "Information Security Program Plan"},
			{Framework: "fedramp", ControlID: "FedRAMP-PM-14", Title: "Testing and Assessment"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-5.2", Title: "AI policy"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art9-001", Title: "Risk management system"},
			{Framework: "gdpr", ControlID: "GDPR-Art24", Title: "Responsibility of the controller"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CA-01", Title: "Security Assessment and Authorization"},
			{Framework: "nist800171", ControlID: "NIST800171-RA-3", Title: "Risk Assessment"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-01", Title: "Access Management Policy"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SM-001", Title: "Security Management Controls"},
			{Framework: "nist_csf", ControlID: "GV.PO-02", Title: "Security policy"},
			{Framework: "nist_csf", ControlID: "GV.PO-03", Title: "Security controls policy"},
			{Framework: "nist_csf", ControlID: "GV.PO-04", Title: "Policy review"},
			{Framework: "nist_csf", ControlID: "GV.PO-05", Title: "Policy dissemination"},
			{Framework: "nist_csf", ControlID: "GV.PO-06", Title: "Policy exceptions"},
			{Framework: "sox", ControlID: "SOX-S201", Title: "Section 201 - Audit Committee"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-12", Title: "Security and Privacy Plans"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-13", Title: "System Architecture"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-01", Title: "Security Planning Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-02", Title: "System Security Plan"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-03", Title: "Rules of Behavior"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-04", Title: "Information Security Program Plan"},
		},
	},

	"AG-MA-MAINTENANCE": {
		ID:          "AG-MA-MAINTENANCE",
		Name:        "System Maintenance and Media Protection",
		Description: "System maintenance, maintenance personnel controls, media sanitization, and media protection for operational security",
		Category:    "Maintenance and Media Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "CC7.1", Title: "Logical Access Security over System Assets"},
			{Framework: "iso27001", ControlID: "A.11.2.4", Title: "Equipment maintenance"},
			{Framework: "iso27001", ControlID: "A.8.10", Title: "Storage media"},
			{Framework: "hipaa", ControlID: "§164.310(d)(1)", Title: "Physical Safeguards for Workstations"},
			{Framework: "pci", ControlID: "9.7", Title: "Maintain strict physical control over media"},
			{Framework: "nist_csf", ControlID: "PR.PS-04", Title: "Maintenance and repair of assets"},
			{Framework: "nist_csf", ControlID: "PR.DS-03", Title: "Assets are formally managed"},
			{Framework: "cis", ControlID: "CIS-3", Title: "Data Protection"},
			{Framework: "fedramp", ControlID: "FedRAMP-MA-1", Title: "Maintenance Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-MA-4", Title: "Nonlocal Maintenance"},
			{Framework: "fedramp", ControlID: "FedRAMP-MP-5", Title: "Media Transport"},
			{Framework: "fedramp", ControlID: "FedRAMP-MP-6", Title: "Media Sanitization"},
			{Framework: "fedramp", ControlID: "FedRAMP-PE-3", Title: "Physical Access Control"},
			{Framework: "fedramp", ControlID: "FedRAMP-PE-20", Title: "Asset Tracking"},
			{Framework: "fips_140", ControlID: "FIPS-140-003", Title: "Authentication mechanisms"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.5", Title: "AI system documentation"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art11-001", Title: "Technical documentation"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-CM-01", Title: "Configuration Management"},
			{Framework: "nist800171", ControlID: "NIST800171-MA-2", Title: "Controlled Maintenance"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "sox", ControlID: "SOX-CO-01", Title: "Backup Procedures"},
			{Framework: "sox", ControlID: "SOX-CO-02", Title: "Job Scheduling"},
			{Framework: "sox", ControlID: "SOX-CO-03", Title: "Problem Management"},
			{Framework: "sox", ControlID: "SOX-CO-04", Title: "Environmental Controls"},
			{Framework: "sox", ControlID: "SOX-CO-05", Title: "Physical Security"},
			{Framework: "sox", ControlID: "SOX-MA-01", Title: "Maintenance Policy"},
			{Framework: "sox", ControlID: "SOX-MA-02", Title: "Maintenance Schedule"},
			{Framework: "cjis", ControlID: "CJIS-MA-01", Title: "Maintenance Policy"},
			{Framework: "cjis", ControlID: "CJIS-MA-02", Title: "Controlled Maintenance"},
			{Framework: "cjis", ControlID: "CJIS-MA-03", Title: "Maintenance Tools"},
			{Framework: "cjis", ControlID: "CJIS-MA-04", Title: "Remote Maintenance"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-DM-001", Title: "Device Configuration"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-19", Title: "Controlled Maintenance"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-20", Title: "Maintenance Tools"},
		},
	},

	"AG-PS-PERSONNEL-SECURITY": {
		ID:          "AG-PS-PERSONNEL-SECURITY",
		Name:        "Personnel Security and Acceptable Use",
		Description: "Personnel security, acceptable use policies, and user sanctions for workforce security management",
		Category:    "Personnel Security",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC1.4", Title: "Demonstrates Commitment to Integrity"},
			{Framework: "iso27001", ControlID: "A.7.1", Title: "Pre-employment verification"},
			{Framework: "iso27001", ControlID: "A.7.2", Title: "Terms and conditions of employment"},
			{Framework: "hipaa", ControlID: "§164.308(a)(3)(i)", Title: "Workforce Security"},
			{Framework: "pci", ControlID: "12.2", Title: "Acceptable use policies for technologies"},
			{Framework: "nist_csf", ControlID: "PR.PS-05", Title: "Cybersecurity is included in human resources practices"},
			{Framework: "cis", ControlID: "CIS-14", Title: "Security Awareness and Skills Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-PS-1", Title: "Personnel Security Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-PS-2", Title: "Position Risk Designation"},
			{Framework: "fedramp", ControlID: "FedRAMP-PS-3", Title: "Personnel Screening"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.3", Title: "Awareness"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A10", Title: "Server-Side Request Forgery"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art14-001", Title: "Human oversight measures"},
			{Framework: "gdpr", ControlID: "GDPR-Art13", Title: "Information to data subjects"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-AT-01", Title: "Awareness and Training"},
			{Framework: "nist800171", ControlID: "NIST800171-PS-1", Title: "Personnel Security"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-01", Title: "Access Management Policy"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-PS-01", Title: "Personnel Security Policy"},
			{Framework: "ferpa", ControlID: "FERPA-DS-001", Title: "Administrative Data Safeguards"},
			{Framework: "sox", ControlID: "SOX-CE-02", Title: "Control Environment"},
			{Framework: "sox", ControlID: "SOX-WP-01", Title: "Whistleblower Protection (Section 806)"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-PT-001", Title: "Personnel Risk Assessment"},
			{Framework: "sox", ControlID: "SOX-S806", Title: "Section 806 - Whistleblower Protection"},
			{Framework: "sox", ControlID: "SOX-WP-04", Title: "Non-Retaliation Policy"},
			{Framework: "cjis", ControlID: "CJIS-PS-04", Title: "Background Checks"},
			{Framework: "cjis", ControlID: "CJIS-PS-05", Title: "Personnel Sanctioning"},
			{Framework: "cjis", ControlID: "CJIS-PS-06", Title: "Termination Procedures"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-PS-001", Title: "Personnel Security"},
			{Framework: "hitrust", ControlID: "HITRUST-OP-18", Title: "Maintenance Personnel"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-08", Title: "Security Personnel Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-09", Title: "Personnel Screening"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-10", Title: "Personnel Termination"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-11", Title: "Personnel Transfer"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-12", Title: "Access Agreements"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-14", Title: "Personnel Sanctions"},
			{Framework: "hitrust", ControlID: "HITRUST-PR-15", Title: "Position Risk Designation"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-11", Title: "Developer Screening"},
			// v3.8.0: Expanded framework mappings
			{Framework: "ffiec", ControlID: "FFIEC-IT-07", Title: "Personnel Security"},
			{Framework: "iso27001", ControlID: "A.6.1", Title: "Screening"},
			{Framework: "iso27001", ControlID: "A.6.2", Title: "Terms"},
			{Framework: "iso27001", ControlID: "A.6.5", Title: "Returning Assets"},
			{Framework: "iso27001", ControlID: "A.6.9", Title: "Disciplinary"},
			{Framework: "ferpa", ControlID: "FERPA-DS-06", Title: "Personnel Security"},
		},
	},

	"AG-IR-IR-POLICY-PLANNING": {
		ID:          "AG-IR-IR-POLICY-PLANNING",
		Name:        "Incident Response Policy, Planning, and Coordination",
		Description: "IR policy and procedures, incident response planning, and incident coordination for organizational resilience",
		Category:    "Incident Response",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.4", Title: "Security Breach Notification"},
			{Framework: "iso27001", ControlID: "A.16.1.1", Title: "Responsibilities and procedures"},
			{Framework: "hipaa", ControlID: "§164.308(a)(6)", Title: "Security incident procedures"},
			{Framework: "pci", ControlID: "12.10", Title: "Implement an incident response plan"},
			{Framework: "nist_csf", ControlID: "RS.MA-01", Title: "Response plan is executed"},
			{Framework: "nist_csf", ControlID: "RS.CO-01", Title: "Incident information is shared"},
			{Framework: "cis", ControlID: "CIS-17", Title: "Incident Response Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-1", Title: "Incident Response Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-2", Title: "Incident Response Training"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-3", Title: "Incident Response Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-IR-9", Title: "Incident Response Assistance"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A09", Title: "Security Logging and Monitoring Failures"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art18-001", Title: "Reporting of Serious Incidents"},
			{Framework: "gdpr", ControlID: "GDPR-Art33", Title: "Notification of data breach"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-IR-01", Title: "Incident Response"},
			{Framework: "nist800171", ControlID: "NIST800171-IR-1", Title: "Incident Response Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-IM-01", Title: "Incident Management"},
			{Framework: "tisax", ControlID: "TISAX-DP-07", Title: "Incident Handling"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-IR-001", Title: "Incident Response and Reporting"},
			{Framework: "cjis", ControlID: "CJIS-IR-01", Title: "Incident Response Plan"},
			{Framework: "cjis", ControlID: "CJIS-IR-05", Title: "Incident Response Testing"},
			{Framework: "tsa_sd", ControlID: "TSA-SD-PS-003", Title: "Incident Response Planning"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-01", Title: "Incident Response Policy"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-02", Title: "Incident Response Plan"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-06", Title: "Incident Response Plan Testing"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-14", Title: "Post-Incident Review"},
		},
	},

	"AG-SC-COMM-PROTECTION": {
		ID:          "AG-SC-COMM-PROTECTION",
		Name:        "System and Communications Protection — Extended Controls",
		Description: "Mobile code policy, DNS architecture, fail-safe communication, mobile code, system partitioning, cryptographic module authentication, and information hiding",
		Category:    "System and Communications Protection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "iso27001", ControlID: "A.13.1.1", Title: "Network controls"},
			{Framework: "iso27001", ControlID: "A.13.1.3", Title: "Securing application services transactions"},
			{Framework: "hipaa", ControlID: "§164.312(e)(1)", Title: "Transmission Security"},
			{Framework: "pci", ControlID: "1.1", Title: "Install and maintain network security controls"},
			{Framework: "nist_csf", ControlID: "PR.AA-05", Title: "Network integrity is protected"},
			{Framework: "nist_csf", ControlID: "PR.DS-02", Title: "Data-in-transit is protected"},
			{Framework: "cis", ControlID: "CIS-12", Title: "Network Infrastructure Management"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-1", Title: "System and Communications Protection Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-2", Title: "Access Control Policy for Mobile Code"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-21", Title: "Architecture and Provisioning for DNS"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-24", Title: "Fail-Safe Communication"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-25", Title: "Thin Nodes"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-26", Title: "Mobile Code"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-15", Title: "Collaborative Computing Devices"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-34", Title: "Leaving the System"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-40", Title: "Information Hiding"},
			{Framework: "fedramp", ControlID: "FedRAMP-SC-44", Title: "Detonate and Analyze"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A05", Title: "Security Misconfiguration"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy and robustness"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-SC-01", Title: "System and Communications Protection"},
			{Framework: "nist800171", ControlID: "NIST800171-SC-7", Title: "Boundary Protection"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-EP-002", Title: "Electronic Access Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-IP-25", Title: "Transmission Guard"},
			{Framework: "hitrust", ControlID: "HITRUST-BC-08", Title: "Alternate Communications"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-CC-01", Title: "Communication Security"},
			{Framework: "iso21434", ControlID: "ISO21434-CC-02", Title: "Secure Communication"},
			{Framework: "tisax", ControlID: "TISAX-DSC-11", Title: "Data Loss Prevention"},
		},
	},

	"AG-SI-SYSTEM-INTEGRITY": {
		ID:          "AG-SI-SYSTEM-INTEGRITY",
		Name:        "System and Information Integrity — Extended Controls",
		Description: "System integrity, spam protection, error handling, software integrity verification, and information input validation",
		Category:    "System and Information Integrity",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "soc2", ControlID: "CC7.1", Title: "Logical Access Security over System Assets"},
			{Framework: "iso27001", ControlID: "A.12.2.1", Title: "Controls against malware"},
			{Framework: "iso27001", ControlID: "A.14.2.1", Title: "Secure development policies"},
			{Framework: "hipaa", ControlID: "§164.312(c)(1)", Title: "Integrity Controls"},
			{Framework: "pci", ControlID: "5.1", Title: "Antivirus software"},
			{Framework: "pci", ControlID: "6.5", Title: "Address common coding vulnerabilities"},
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "Network is managed"},
			{Framework: "nist_csf", ControlID: "PR.DS-06", Title: "Integrity checking"},
			{Framework: "cis", ControlID: "CIS-10", Title: "Security Assessment and Penetration Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-1", Title: "System and Information Integrity Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-11", Title: "Error Handling"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-12", Title: "Information Handling and Retention"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-14", Title: "Non-Repudiation"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-16", Title: "Memory Protection"},
			{Framework: "fips_140", ControlID: "FIPS-140-001", Title: "FIPS mode enabled"},
			{Framework: "iso_42001", ControlID: "ISO42001-6.1", Title: "AI risk assessment"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A03", Title: "Injection"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy and robustness"},
			{Framework: "gdpr", ControlID: "GDPR-Art32", Title: "Security of processing"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-SC-01", Title: "System and Communications Protection"},
			{Framework: "nist800171", ControlID: "NIST800171-SI-2", Title: "Flaw Remediation"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-03", Title: "Logical Access Control"},
			{Framework: "tisax", ControlID: "TISAX-IS-05", Title: "Cryptography"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "cjis", ControlID: "CJIS-SI-02", Title: "Malicious Code Protection"},
			{Framework: "cjis", ControlID: "CJIS-SI-04", Title: "Security Functionality Verification"},
			{Framework: "cjis", ControlID: "CJIS-SI-05", Title: "Software and Information Integrity"},
			{Framework: "hitrust", ControlID: "HITRUST-PE-22", Title: "Anti-Malware Updates"},
		},
	},

	"AG-SA-SYSTEM-ACQUISITION": {
		ID:          "AG-SA-SYSTEM-ACQUISITION",
		Name:        "System Acquisition and Software Integrity",
		Description: "System acquisition, software integrity verification, developer security testing, and supply chain security for procurement assurance",
		Category:    "System and Services Acquisition",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC6.1", Title: "Logical and Physical Access Controls"},
			{Framework: "iso27001", ControlID: "A.15.1", Title: "Information security in supplier relationships"},
			{Framework: "hipaa", ControlID: "§164.308(a)(8)", Title: "Evaluation"},
			{Framework: "pci", ControlID: "6.3", Title: "Develop secure software"},
			{Framework: "nist_csf", ControlID: "PR.PS-02", Title: "Software and hardware inventory"},
			{Framework: "nist_csf", ControlID: "PR.DS-06", Title: "Integrity checking"},
			{Framework: "cis", ControlID: "CIS-10", Title: "Security Assessment and Penetration Testing"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-1", Title: "System and Services Acquisition Policy and Procedures"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-8", Title: "Security Engineering Principles"},
			{Framework: "fedramp", ControlID: "FedRAMP-SA-10", Title: "Developer Configuration Management"},
			{Framework: "fips_140", ControlID: "FIPS-140-004", Title: "Approved hashes"},
			{Framework: "iso_42001", ControlID: "ISO42001-7.5", Title: "AI system documentation"},
			{Framework: "owasp_web", ControlID: "OWASPWeb-A06", Title: "Vulnerable and Outdated Components"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art11-001", Title: "Technical documentation"},
			{Framework: "gdpr", ControlID: "GDPR-Art25", Title: "Data protection by design and by default"},
			{Framework: "cmmcl2", ControlID: "CMMCL2-SA-01", Title: "System and Services Acquisition"},
			{Framework: "nist800171", ControlID: "NIST800171-SA-3", Title: "System Development and Acquisition"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-02", Title: "User Authentication"},
			{Framework: "tisax", ControlID: "TISAX-IS-04", Title: "Access Control"},
			{Framework: "ccpa", ControlID: "CCPA-OS-01", Title: "Right to Opt-Out"},
			{Framework: "sox", ControlID: "SOX-PC-01", Title: "Program Changes Authorization"},
			{Framework: "sox", ControlID: "SOX-PC-02", Title: "Program Changes Migration"},
			{Framework: "sox", ControlID: "SOX-PC-03", Title: "Program Changes Rollback"},
			{Framework: "sox", ControlID: "SOX-PC-04", Title: "Program Changes SOD"},
			{Framework: "sox", ControlID: "SOX-PC-05", Title: "Program Changes Code Review"},
			{Framework: "sox", ControlID: "SOX-PD-01", Title: "SDLC"},
			{Framework: "sox", ControlID: "SOX-PD-02", Title: "Requirements Analysis"},
			{Framework: "sox", ControlID: "SOX-PD-03", Title: "Testing"},
			{Framework: "sox", ControlID: "SOX-PD-04", Title: "User Acceptance Testing"},
			{Framework: "sox", ControlID: "SOX-PD-05", Title: "Data Migration"},
			{Framework: "hitrust", ControlID: "HITRUST-AM-15", Title: "Use of External Systems"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-04", Title: "Acquisition Strategies"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-05", Title: "System Security Engineering"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-06", Title: "Developer Configuration Management"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-07", Title: "Developer Security Testing"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-09", Title: "Acquisition Process"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-10", Title: "System Documentation"},
			{Framework: "hitrust", ControlID: "HITRUST-SD-13", Title: "System Disposal"},
			// v3.8.0: Expanded framework mappings
			{Framework: "iso21434", ControlID: "ISO21434-PM-01", Title: "Project Management"},
			{Framework: "iso21434", ControlID: "ISO21434-PM-02", Title: "Security Requirements"},
			{Framework: "tisax", ControlID: "TISAX-DP-08", Title: "Threat Modeling"},
			{Framework: "tisax", ControlID: "TISAX-DP-09", Title: "Penetration Testing"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art6-001", Title: "Risk Classification"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art6-002", Title: "Risk Assessment"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art7-001", Title: "Risk Management System"},
			{Framework: "nerc_cip", ControlID: "NERC-CIP-SS-01", Title: "System Security Architecture"},
		},
	},

	// ================================================================
	// Behavioral Detection Layer family (Phase 2 — v5.2.4)
	// Pure Go components, no training data, outside ML withdrawal scope.
	// These map the live behavioral detections to compliance controls
	// that require "anomaly detection", "continuous monitoring", or
	// "intrusion detection" — closing the gap where framework controls
	// were previously satisfied by keyword presence alone.
	// ================================================================
	"AG-BEHAVIORAL-ANALYSIS": {
		ID:          "AG-BEHAVIORAL-ANALYSIS",
		Name:        "Behavioral Anomaly Analysis — Request Patterns",
		Description: "Per-client behavioral analysis detecting request frequency anomalies, path diversity (scraping/probing), and data volume exfiltration patterns in real time",
		Category:    "Behavioral Detection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.2", Title: "Monitoring Activities — anomalous user behavior"},
			{Framework: "iso27001", ControlID: "A.8.16", Title: "Monitoring activities — anomalous behaviour and inappropriate user activity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4", Title: "Information System Monitoring — unauthorized activity detection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4(2)", Title: "Automated monitoring alerts"},
			{Framework: "pci", ControlID: "11.10", Title: "Intrusion Detection — detect attacks in real time"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.4", Title: "Mechanisms are in place to address AI risks"},
			{Framework: "nist_csf", ControlID: "DE.AE-05", Title: "Anomalous activity detection"},
			{Framework: "nist_csf", ControlID: "DE.CM-01", Title: "Network is monitored to detect cybersecurity events"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-001", Title: "Automatic Logging — behavioral anomalies logged automatically"},
			{Framework: "iso_42001", ControlID: "9.1", Title: "Monitoring, measurement, analysis and evaluation"},
			{Framework: "cjis", ControlID: "CJIS-IR-03", Title: "Incident Monitoring"},
			{Framework: "hitrust", ControlID: "HITRUST-IR-04", Title: "Incident Monitoring"},
		},
	},

	"AG-EVASION-DETECTION": {
		ID:          "AG-EVASION-DETECTION",
		Name:        "Evasion Technique Detection — Encoding, Obfuscation, Semantic",
		Description: "Real-time detection of 15 evasion techniques across 5 categories (encoding, splitting, obfuscation, semantic) that bypass standard regex pattern matching",
		Category:    "Behavioral Detection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.2", Title: "Monitoring Activities — evasion attempt detection"},
			{Framework: "iso27001", ControlID: "A.8.16", Title: "Monitoring activities — inappropriate user activity"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4", Title: "Information System Monitoring — attack indicator detection"},
			{Framework: "pci", ControlID: "11.10", Title: "Intrusion Detection — detect evasion techniques"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.4", Title: "Mechanisms are in place to address AI risks"},
			{Framework: "nist_ai_rmf", ControlID: "MEASURE 2.5", Title: "AI system performance is monitored"},
			{Framework: "nist_csf", ControlID: "DE.AE-02", Title: "Detected events analyzed to understand attack methods"},
			{Framework: "nist_csf", ControlID: "DE.AE-06", Title: "Threat detection"},
			{Framework: "owasp_llm", ControlID: "LLM01", Title: "Prompt Injection — evasion as injection technique"},
			{Framework: "atlas", ControlID: "AML.T0051", Title: "LLM Prompt Injection"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-002", Title: "Robustness Testing — evasion resistance"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-003", Title: "Cybersecurity Testing — evasion detection"},
			{Framework: "mitre_attack", ControlID: "T1027", Title: "Obfuscated Files or Information — obfuscation shapes (evasion family, DIRECT+ANALOG)"},
			{Framework: "mitre_attack", ControlID: "T1562.001", Title: "Impair Defenses: Disable or Modify Tools — Defender/AV/EDR-disable shapes (DIRECT+ANALOG)"},
			{Framework: "mitre_attack", ControlID: "T1497.001", Title: "System Checks — VM/sandbox-check shapes (malware family)"},
			{Framework: "mitre_attack", ControlID: "T1036.005", Title: "Match Legitimate Name or Location — name-mimicry prose (ANALOG)"},
		},
	},

	"AG-DRIFT-MONITORING": {
		ID:          "AG-DRIFT-MONITORING",
		Name:        "Input Distribution Drift Monitoring — PSI/KL Divergence",
		Description: "Population Stability Index and KL divergence monitoring across input feature dimensions (input length, finding count) to detect distribution shift that may indicate model degradation or data poisoning",
		Category:    "Behavioral Detection",
		ExternalControls: []ExternalControlRef{
			{Framework: "soc2", ControlID: "CC7.2", Title: "Monitoring Activities — continuous input distribution monitoring"},
			{Framework: "iso27001", ControlID: "A.8.16", Title: "Monitoring activities — anomalous behaviour detection"},
			{Framework: "fedramp", ControlID: "FedRAMP-SI-4", Title: "Information System Monitoring — distribution shift detection"},
			{Framework: "nist_ai_rmf", ControlID: "MEASURE 2.5", Title: "AI system performance is monitored — drift as performance indicator"},
			{Framework: "nist_ai_rmf", ControlID: "MANAGE 2.4", Title: "Mechanisms are in place to address AI risks"},
			{Framework: "nist_csf", ControlID: "DE.AE-05", Title: "Anomalous activity detection — distribution anomalies"},
			{Framework: "nist_csf", ControlID: "DE.AE-03", Title: "Event analysis — drift event analysis"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art12-001", Title: "Automatic Logging — drift checks logged automatically"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-001", Title: "Accuracy Level Appropriate — drift affects model accuracy"},
			{Framework: "eu_ai_act", ControlID: "EUAIAct-Art15-007", Title: "Data Poisoning Mitigation — drift may indicate poisoning"},
			{Framework: "iso_42001", ControlID: "9.1", Title: "Monitoring, measurement, analysis and evaluation"},
		},
	},
}

// FrameworkName maps the framework key to a human-readable name.
var FrameworkName = map[string]string{
	"soc2":        "SOC 2 Type II",
	"iso27001":    "ISO 27001:2022",
	"hipaa":       "HIPAA Security Rule",
	"pci":         "PCI-DSS v4.0",
	"nist_ai_rmf": "NIST AI RMF 1.0",
	"nist_csf":    "NIST CSF 2.0",
	"cis":         "CIS Critical Security Controls v8",
	"owasp_web":   "OWASP Top 10 Web (2021)",
	"owasp_llm":   "OWASP Top 10 LLM (2025)",
	"fedramp":     "FedRAMP Moderate (NIST 800-53)",
	"fips_140":    "FIPS 140-2/140-3",
	"iso_42001":   "ISO/IEC 42001:2023",
	"atlas":       "MITRE ATLAS",
	"eu_ai_act":   "EU AI Act (Regulation 2024/1689)",
	"gdpr":        "GDPR (Regulation 2016/679)",
	// v3.6.0 M3 additions:
	"cmmcl2":     "CMMC Level 2",
	"nist800171": "NIST SP 800-171 Rev. 2",
	"hitrust":    "HITRUST CSF v11.2",
	"tisax":      "TISAX AL2",
	"ccpa":       "CCPA/CPRA",
	// v3.7.0 additions:
	"cjis":     "CJIS Security Policy v5.9.1",
	"ferpa":    "FERPA (34 CFR Part 99)",
	"sox":      "Sarbanes-Oxley Act (2002)",
	"glba":     "Gramm-Leach-Bliley Act (1999)",
	"nerc_cip": "NERC CIP Standards (v7)",
	// v3.8.0 additions:
	"nist_ai_600_1": "NIST AI 600-1",
	"tsa_sd":        "TSA Security Directives",
	"iso21434":      "ISO 21434 (Road Vehicle Cybersecurity)",
	"hitech":        "HITECH Act",
	"ffiec":         "FFIEC Cybersecurity Assessment",
	// v6.3.0 addition (spec-attck-framework-module, founder GO 2026-12-31):
	"mitre_attack": "MITRE ATT&CK Enterprise",
}

// MapByControlID returns all external framework controls that the
// given AegisGate control ID satisfies.
func MapByControlID(aegisgateID string) ([]ExternalControlRef, error) {
	ctrl, ok := Mapping[aegisgateID]
	if !ok {
		return nil, fmt.Errorf("unknown AegisGate control ID: %s", aegisgateID)
	}
	return ctrl.ExternalControls, nil
}

// MapByFramework returns all AegisGate control IDs that satisfy the
// given external framework control. Results are sorted alphabetically
// for determinism.
func MapByFramework(framework, extControlID string) []string {
	results := []string{}
	for agID, ctrl := range Mapping {
		for _, ext := range ctrl.ExternalControls {
			if ext.Framework == framework && ext.ControlID == extControlID {
				results = append(results, agID)
				break
			}
		}
	}
	sort.Strings(results)
	return results
}

// ListFrameworks returns the list of supported frameworks.
func ListFrameworks() []string {
	keys := make([]string, 0, len(FrameworkName))
	for k := range FrameworkName {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ListControls returns the list of all AegisGate control IDs.
func ListControls() []string {
	ids := make([]string, 0, len(Mapping))
	for id := range Mapping {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// CoverageMatrix returns a matrix: framework -> external control ID ->
// AegisGate control IDs that satisfy it. This is the GRC user's
// "single view" — for any framework, see which AegisGate controls
// cover it.
func CoverageMatrix() map[string]map[string][]string {
	matrix := make(map[string]map[string][]string)
	// Pre-populate the outer map with all known frameworks so that
	// CoverageMatrix() always returns a non-nil inner map for any
	// known framework (avoids nil map panics in callers).
	for framework := range FrameworkName {
		matrix[framework] = make(map[string][]string)
	}
	for agID, ctrl := range Mapping {
		for _, ext := range ctrl.ExternalControls {
			// Ensure the inner map exists (defensive, in case ext.Framework
			// is a key not in FrameworkName).
			if matrix[ext.Framework] == nil {
				matrix[ext.Framework] = make(map[string][]string)
			}
			matrix[ext.Framework][ext.ControlID] = append(matrix[ext.Framework][ext.ControlID], agID)
		}
	}
	return matrix
}

// CoverageReport summarizes the cross-framework coverage of all
// AegisGate controls. This is the GRC dashboard's "summary card".
type CoverageReport struct {
	TotalAegisGateControls int
	TotalFrameworkMappings int
	FrameworksCovered      []string
	FrameworkControlCount  map[string]int // framework -> number of controls covered
	AegisGateCoverage      map[string]int // aegisgateID -> number of frameworks it covers
}

// GenerateCoverageReport builds the CoverageReport.
func GenerateCoverageReport() CoverageReport {
	report := CoverageReport{
		TotalAegisGateControls: len(Mapping),
		FrameworksCovered:      ListFrameworks(),
		FrameworkControlCount:  make(map[string]int),
		AegisGateCoverage:      make(map[string]int),
	}
	for _, ctrl := range Mapping {
		report.TotalFrameworkMappings += len(ctrl.ExternalControls)
		report.AegisGateCoverage[ctrl.ID] = len(ctrl.ExternalControls)
		for _, ext := range ctrl.ExternalControls {
			report.FrameworkControlCount[ext.Framework]++
		}
	}
	return report
}

// FormatReport renders a CoverageReport as a human-readable string.
// This is the GRC user-facing output (rendered in the dashboard or
// the CLI report command).
func (c CoverageReport) FormatReport() string {
	var b strings.Builder
	b.WriteString("# AegisGate Cross-Framework Coverage Report\n\n")
	fmt.Fprintf(&b, "**%d AegisGate controls** mapping to **%d external framework controls** across **%d frameworks**\n\n",
		c.TotalAegisGateControls, c.TotalFrameworkMappings, len(c.FrameworksCovered))
	b.WriteString("## Framework Coverage\n\n")
	// Sort frameworks by display name for deterministic output (so the
	// test can reliably check for specific framework names).
	sortedFrameworks := make([]string, len(c.FrameworksCovered))
	copy(sortedFrameworks, c.FrameworksCovered)
	sort.Slice(sortedFrameworks, func(i, j int) bool {
		return FrameworkName[sortedFrameworks[i]] < FrameworkName[sortedFrameworks[j]]
	})
	for _, fw := range sortedFrameworks {
		count := c.FrameworkControlCount[fw]
		name := FrameworkName[fw]
		fmt.Fprintf(&b, "- **%s** (%s): %d controls covered\n", name, fw, count)
	}
	b.WriteString("\n## AegisGate Control Coverage (top 10 by framework breadth)\n\n")
	type kv struct {
		ID    string
		Count int
	}
	pairs := make([]kv, 0, len(c.AegisGateCoverage))
	for id, count := range c.AegisGateCoverage {
		pairs = append(pairs, kv{id, count})
	}
	// Sort by count desc, with ID asc as tie-breaker for full
	// determinism (Go map iteration is random; without the
	// tie-breaker, ties produce different outputs on different runs)
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].Count != pairs[j].Count {
			return pairs[i].Count > pairs[j].Count
		}
		return pairs[i].ID < pairs[j].ID
	})
	for i, p := range pairs {
		if i >= 10 {
			break
		}
		ctrl := Mapping[p.ID]
		fmt.Fprintf(&b, "- **%s** (%s): %d framework controls\n", p.ID, ctrl.Name, p.Count)
	}
	return b.String()
}

// =========================================================================
// Cross-Framework Traceability API
// =========================================================================
//
// The functions below provide the "full web of traceability" — when a
// FedRAMP control fires, the operator instantly sees every equivalent
// control across all 15 frameworks. This is the detection-to-compliance
// fan-out: one alarm → all relevant frameworks.
//
// CrossReference("fedramp", "FedRAMP-AC-2") returns:
//   SOC 2 CC6.1, ISO 27001 A.9.2.1, HIPAA §164.312(a), PCI 7.1,
//   NIST CSF PR.AC-4, CIS 5, OWASP Web A01, etc.
//
// The hub-and-spoke model makes this O(Frameworks × Controls) instead
// of O(N²) manual pairwise mappings.

// CrossReferenceResult is a single equivalent control in another framework.
type CrossReferenceResult struct {
	SourceFramework  string // e.g., "fedramp"
	SourceControlID  string // e.g., "FedRAMP-AC-2"
	SourceTitle      string // e.g., "Account Management"
	AegisGateControl string // e.g., "AG-AUTH-RBAC-MFA"
	TargetFramework  string // e.g., "soc2"
	TargetControlID  string // e.g., "CC6.1"
	TargetTitle      string // e.g., "Logical and Physical Access Controls"
}

// CrossReference finds all equivalent controls across ALL frameworks for
// a given framework control. When FedRAMP AC-2 fires, this returns every
// SOC 2, ISO 27001, HIPAA, PCI, NIST CSF, CIS, OWASP, etc. control that
// addresses the same underlying security concern.
func CrossReference(framework, controlID string) []CrossReferenceResult {
	// Step 1: Find which AegisGate controls map to this framework control.
	agControls := MapByFramework(framework, controlID)
	if len(agControls) == 0 {
		return nil
	}
	var results []CrossReferenceResult
	for _, agID := range agControls {
		// Step 2: For each AegisGate control, get ALL external controls.
		ctrl, exists := Mapping[agID]
		if !exists {
			continue
		}
		// Find the source control's title
		sourceTitle := ""
		for _, ext := range ctrl.ExternalControls {
			if ext.Framework == framework && ext.ControlID == controlID {
				sourceTitle = ext.Title
				break
			}
		}
		// Step 3: Fan out to all other frameworks
		for _, ext := range ctrl.ExternalControls {
			// Skip same-framework controls (we already know about those)
			if ext.Framework == framework {
				continue
			}
			results = append(results, CrossReferenceResult{
				SourceFramework:  framework,
				SourceControlID:  controlID,
				SourceTitle:      sourceTitle,
				AegisGateControl: agID,
				TargetFramework:  ext.Framework,
				TargetControlID:  ext.ControlID,
				TargetTitle:      ext.Title,
			})
		}
	}
	return results
}

// FullTraceabilityMatrix returns the complete N×N cross-reference:
// every framework control mapped to every equivalent control in every
// other framework. This is the "full web" — the definitive
// traceability graph for GRC evidence packages.
//
// The result is keyed by "framework:controlID" → []CrossReferenceResult.
func FullTraceabilityMatrix() map[string][]CrossReferenceResult {
	matrix := make(map[string][]CrossReferenceResult)
	for fw := range FrameworkName {
		for _, ctrl := range Mapping {
			for _, ext := range ctrl.ExternalControls {
				if ext.Framework != fw {
					continue
				}
				key := fw + ":" + ext.ControlID
				refs := CrossReference(fw, ext.ControlID)
				if len(refs) > 0 {
					matrix[key] = refs
				}
			}
		}
	}
	return matrix
}

// RelatedControlGroup bundles an AegisGate control with all its
// framework equivalents — the full picture for a detection event.
type RelatedControlGroup struct {
	AegisGateControl  string
	AegisGateName     string
	FrameworkControls []ExternalControlRef
}

// GetRelatedControls returns the full control group for a given framework
// control: the AegisGate internal control + all equivalent framework
// controls. This is what surfaces when a detection alarm fires.
func GetRelatedControls(framework, controlID string) []RelatedControlGroup {
	agControls := MapByFramework(framework, controlID)
	if len(agControls) == 0 {
		return nil
	}
	var groups []RelatedControlGroup
	for _, agID := range agControls {
		ctrl, exists := Mapping[agID]
		if !exists {
			continue
		}
		groups = append(groups, RelatedControlGroup{
			AegisGateControl:  agID,
			AegisGateName:     ctrl.Name,
			FrameworkControls: ctrl.ExternalControls,
		})
	}
	return groups
}
