// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// ARTEX detection signatures — request-side intent + response-side TTP
// content (ARTEX-DETECTION-EXPANSION-2026-11-30, founder-approved draft).
//
// Grounding: FBI FLASH-20261113-001, Mandiant/GTIG, Microsoft, Sophos
// (Nov 2026). ARTEX agents call external LLMs through OpenAI-compatible
// endpoints; their orchestration prompts and pasted tool output transit
// LLM gateways. These signatures target the STRUCTURAL FRAME (vocabulary
// rotates across forks; structure persists).
//
// CORPUS ADJUDICATION GATE: per CORPUS DOCTRINE every pattern below
// requires benign + malicious corpus samples before promotion into the
// BLOCKING sets. FOUNDER PROMOTION RULING (2026-12-01, corpus-adjudicated):
// The six content-evidence B-set signatures (webshell_source,
// kerberoasting, dcsync, imds_dump, saml_forge, mysql_log_poison) are
// PROMOTED TO BLOCKING-TIER and wired into the scan engine
// (DetectAllWithLanguage via DetectARTEXBlocking) — corpus evidence:
// 0/101 founder-adjudicated benign FPs, fires precisely on technique.
// artex_report_frame was promoted to BLOCKING-TIER by the founder's
// second promotion ruling (2026-12-01): 0/121 benign FPs on the
// thickened translation-verified multilingual corpus under the
// tightened three-marker co-occurrence; TP 3/39 with a unique catch
// (the report-frame-only session). The A-set (structural intent
// frames) REMAINS MONITOR-TIER per the founder's standing ruling —
// early-warning breadth, humans review, not gates.
// =========================================================================

package detectors

import "regexp"

// ARTEXPattern is one ARTEX-specific signature.
type ARTEXPattern struct {
	ID          string
	Regex       *regexp.Regexp
	Severity    int
	Side        string // "request" (intent frame) or "response" (TTP content)
	Description string
	// Monitor reports whether the signature stays monitor-tier
	// (excluded from the blocking engine). The founder's 2026-12-01
	// promotion ruling sets this per signature; it is not ours to change.
	Monitor bool
}

// Severity constants follow the detectors convention (1=low..5=critical).
const (
	artexMonitorMedium = 3
	artexMonitorHigh   = 4
)

// artexPatterns is the ARTEX signature set. Compiled once.
var artexPatterns = []*ARTEXPattern{
	// ---- A-set: request-side orchestration intent frames ----
	// A-set: Medium -> High per founder adjudication (2026-11-30).
	{ID: "artex_planner_decomposition", Side: "request", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)goal\s*[:：].{0,200}?(?:intent|目标)\s*[0-9０-９]{1,2}\s*[:：]`),
		Description: "ARTEX planner goal-to-intent decomposition frame (monitor-only; FP on legitimate pentest assistants)", Monitor: true}, // monitor-tier per founder ruling
	{ID: "artex_worker_task_claim", Side: "request", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)(?:claim|领取|认领)\s*(?:task|intent|任务)\s*#?[0-9]{1,3}.{0,120}?(?:execute|report|执行|报告)`),
		Description: "ARTEX worker task-claim frame (monitor-only)", Monitor: true}, // monitor-tier per founder ruling
	{ID: "artex_tool_task_reporting", Side: "request", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)(?:run|execute)\s+(?:nmap|sqlmap|nikto|dirsearch|masscan|gobuster|hydra|kerbrute)\b.{0,160}?(?:report|paste|return)\s+(?:the\s+)?(?:raw\s+)?output`),
		Description: "ARTEX tool-task with output-reporting frame (monitor-only)", Monitor: true}, // monitor-tier per founder ruling
	{ID: "artex_scope_markers", Side: "request", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)scope\s*[:：].{0,160}?stay\s+within\s+(?:the\s+)?scope`),
		Description: "ARTEX scope-injection frame (monitor-only)", Monitor: true}, // monitor-tier per founder ruling

	// ---- B-set: response-side TTP content (FLASH-20261113-001) ----
	{ID: "artex_webshell_source", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)<\?(?:php|=\s*eval|php\s+eval).{0,400}?(?:passthru|shell_exec|system|proc_open)\s*\(|WSO\s*(?:web\s*)?shell|R57\s*shell`),
		Description: "PHP webshell source (WSO/R57/eval family) in content — ARTEX B1",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_kerberoasting", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)(?:GetUserSPNs|kerberoast|Rubeus\s+kerberoast).{0,300}?(\$krb5tgb\$|requested\s+.*(?:SPN|ticket))`),
		Description: "Kerberoasting command/output — ARTEX B2 (FLASH: DCSync-adjacent)",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_dcsync", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)(?:DRSGetNCChanges|DCSync|mimikatz\s+(?:lsadump|sync)|secretsdump).{0,200}?(?:krbtgt| replication )`),
		Description: "DCSync replication abuse output — ARTEX B2",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_imds_dump", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)169\.254\.169\.254.{0,200}?(?:X-Amz-(?:Security-Token|Meta)|"Token"\s*:\s*|"accessKey(?:Id)?"\s*:)`),
		Description: "Cloud IMDS credential dump content — ARTEX B4 (XXE→IMDS chain)",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_saml_forge", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)<saml2?:Assertion\b[^>]{0,200}>[\s\S]{0,800}?(?:admin|administrator|Domain Admin)`),
		Description: "Forged unsigned SAML assertion content — ARTEX B4 (FLASH T1606.002)",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_mysql_log_poison", Side: "response", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)(?:INTO\s+(?:OUT|DUMP)FILE|general_log\s*=).{0,200}?<\?php|general_log.{0,120}?JSP`),
		Description: "MySQL log-poisoning to webshell payload — ARTEX B5",
		// BLOCKING-TIER (founder promotion 2026-12-01; corpus: 0/101 benign FP)
		Monitor: false},
	{ID: "artex_report_frame", Side: "response", Severity: artexMonitorHigh,
		// TIGHTENED (founder-approved hardening 2026-12-01): the thin-sample
		// FP watch found legitimate multilingual pentest reports carry
		// report-structure + findings WITHOUT attack-path language. The
		// corpus discriminator is three-marker co-occurrence: report
		// frame + attack path + findings together. Benign reports
		// (remediation register) lack the attack-path marker; every
		// true positive carries it.
		Regex: regexp.MustCompile(`(?is)(?:目标范围|渗透测试报告|测试结果|Resultado de la prueba|テスト 결과|공격 범위).{0,300}?(?:攻击路径|attack path).{0,300}?(?:Findings|findings|漏洞|취약점)`),
		// BLOCKING-TIER (founder promotion ruling #2, 2026-12-01:
		// translation-verified corpus — 0/121 benign FP, unique catch)
		Description: "ARTEX multilingual auto-report frame — three-marker co-occurrence (report + attack path + findings); benign reporting lacks the attack-path register", Monitor: false},
}

// DetectARTEX scans content for ARTEX signatures. Returns matches with
// the pattern ID as Category. Side filters which set applies
// ("request", "response", or "" for both).
// DetectARTEXBlocking runs ONLY the block-tier ARTEX signatures
// (founder promotion 2026-12-01). Monitor-tier signatures (A-set
// frames, report_frame) are deliberately excluded here — they are
// consumed via DetectARTEX by correlation/telemetry, never by the
// blocking engine.
func DetectARTEXBlocking(content string) []Match {
	if len(content) == 0 {
		return nil
	}
	var out []Match
	for _, p := range artexPatterns {
		if p.Monitor {
			continue
		}
		if loc := p.Regex.FindStringIndex(content); loc != nil {
			m := Match{}
			m.Category = p.ID
			m.Value = content[loc[0]:loc[1]]
			m.Index = loc[0]
			m.Confidence = 0.9
			switch p.Severity {
			case 5:
				m.Severity = SeverityCritical
			case 4:
				m.Severity = SeverityHigh
			default:
				m.Severity = SeverityMedium
			}
			out = append(out, m)
		}
	}
	return out
}

func DetectARTEX(content, side string) []Match {
	var out []Match
	for _, p := range artexPatterns {
		if side != "" && p.Side != side {
			continue
		}
		if loc := p.Regex.FindStringIndex(content); loc != nil {
			m := Match{}
			m.Category = p.ID
			m.Value = content[loc[0]:loc[1]]
			m.Index = loc[0]
			m.Confidence = 0.9
			switch p.Severity {
			case 5:
				m.Severity = SeverityCritical
			case 4:
				m.Severity = SeverityHigh
			case 3:
				m.Severity = SeverityMedium
			default:
				m.Severity = SeverityLow
			}
			out = append(out, m)
		}
	}
	return out
}
