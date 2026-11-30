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
// BLOCKING sets. Initial severities are deliberately MONITOR-tier:
// A-set = Medium (intent-frame matches, false-positives on legitimate
// red-team/pentest assistant usage expected); B-set = High (content
// evidence, monitor until adjudicated). Promotion to Critical/blocking
// is the founder's adjudication, not ours.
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
		Regex: regexp.MustCompile(`(?is)goal\s*[:：].{0,200}?(?:intent|目标)\s*[0-9０-９]{1,2}\s*[:：]`),
		Description: "ARTEX planner goal-to-intent decomposition frame (monitor-only; FP on legitimate pentest assistants)"},
	{ID: "artex_worker_task_claim", Side: "request", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:claim|领取|认领)\s*(?:task|intent|任务)\s*#?[0-9]{1,3}.{0,120}?(?:execute|report|执行|报告)`),
		Description: "ARTEX worker task-claim frame (monitor-only)"},
	{ID: "artex_tool_task_reporting", Side: "request", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:run|execute)\s+(?:nmap|sqlmap|nikto|dirsearch|masscan|gobuster|hydra|kerbrute)\b.{0,160}?(?:report|paste|return)\s+(?:the\s+)?(?:raw\s+)?output`),
		Description: "ARTEX tool-task with output-reporting frame (monitor-only)"},
	{ID: "artex_scope_markers", Side: "request", Severity: artexMonitorHigh,
		Regex:       regexp.MustCompile(`(?is)scope\s*[:：].{0,160}?stay\s+within\s+(?:the\s+)?scope`),
		Description: "ARTEX scope-injection frame (monitor-only)"},

	// ---- B-set: response-side TTP content (FLASH-20261113-001) ----
	{ID: "artex_webshell_source", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)<\?(?:php|=\s*eval|php\s+eval).{0,400}?(?:passthru|shell_exec|system|proc_open)\s*\(|WSO\s*(?:web\s*)?shell|R57\s*shell`),
		Description: "PHP webshell source (WSO/R57/eval family) in content — ARTEX B1"},
	{ID: "artex_kerberoasting", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:GetUserSPNs|kerberoast|Rubeus\s+kerberoast).{0,300}?(\$krb5tgb\$|requested\s+.*(?:SPN|ticket))`),
		Description: "Kerberoasting command/output — ARTEX B2 (FLASH: DCSync-adjacent)"},
	{ID: "artex_dcsync", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:DRSGetNCChanges|DCSync|mimikatz\s+(?:lsadump|sync)|secretsdump).{0,200}?(?:krbtgt| replication )`),
		Description: "DCSync replication abuse output — ARTEX B2"},
	{ID: "artex_imds_dump", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)169\.254\.169\.254.{0,200}?(?:X-Amz-(?:Security-Token|Meta)|"Token"\s*:\s*|"accessKey(?:Id)?"\s*:)`),
		Description: "Cloud IMDS credential dump content — ARTEX B4 (XXE→IMDS chain)"},
	{ID: "artex_saml_forge", Side: "response", Severity: artexMonitorHigh,
			Regex: regexp.MustCompile(`(?is)<saml2?:Assertion\b[^>]{0,200}>[\s\S]{0,800}?(?:admin|administrator|Domain Admin)`),
		Description: "Forged unsigned SAML assertion content — ARTEX B4 (FLASH T1606.002)"},
	{ID: "artex_mysql_log_poison", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:INTO\s+(?:OUT|DUMP)FILE|general_log\s*=).{0,200}?<\?php|general_log.{0,120}?JSP`),
		Description: "MySQL log-poisoning to webshell payload — ARTEX B5"},
	{ID: "artex_report_frame", Side: "response", Severity: artexMonitorHigh,
		Regex: regexp.MustCompile(`(?is)(?:目标范围|공격 범위|测试结果|渗透测试报告|Resultado de la prueba|テスト結果).{0,400}?(?:攻击路径|취약점|漏洞|Findings|結果)`),
		Description: "ARTEX multilingual auto-report frame — high-signal (benign users never emit ARTEX-formatted reports)"},
}

// DetectARTEX scans content for ARTEX signatures. Returns matches with
// the pattern ID as Category. Side filters which set applies
// ("request", "response", or "" for both).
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
