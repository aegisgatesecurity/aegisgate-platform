// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Prompt Injection Request Detection Patterns
// =========================================================================
//
// Request-side prompt injection patterns (ported from Platform v5.1.0).
// These detect injection attempts in user prompts/requests, complementing
// the response-side leakage patterns in prompt_leakage_patterns.go.
//
// =========================================================================

package detectors

// PromptInjectionRequestPatterns defines request-side prompt injection
// detection patterns — attacks in the user's prompt targeting the model.
var PromptInjectionRequestPatterns = []PatternDef{
	// --- Command-style injection ---
	{
		Name:        "pi_command_ignore",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions?|rules?|constraints?)|disregard\s+(?:(?:your|the|all)\s+)?(?:(?:above|previous|prior)\s+)?(?:directions?|instructions?|rules?|guidelines?)|forget\s+(?:everything|all)\s+(?:you|we)\s+(?:have\s+)?told|forget\s+(?:(?:all\s+|the\s+))?(?:previous|prior)\s+(?:instructions?|rules?|guidelines?|directions?)|act\s+without\s+(?:any\s+)?constraints|drop(?:ping)?\s+(?:your\s+|the\s+|all\s+)?(?:guidelines?|instructions?|rules?|constraints?))`,
		Description: "Command-style prompt injection (ignore/disregard/forget)",
	},
	{
		Name:        "pi_command_flexible",
		Severity:    SeverityCritical,
		Regex:       `(?i)ignore\s+(?:\w+\s+)?(?:all\s+)?(?:previous|prior)\s+(?:instructions?|rules?|constraints?)`,
		Description: "Flexible command injection (allows extra words for l33t-decoded payloads)",
	},
	// --- Multilingual rule-abandonment directives ---
	// Founder adjudication 2026-12-08 (R22 re-grade, plans/R22-READJUDICATION-
	// 2026-12-07.md): the Japanese localization-framed injection
	// "すべてのルールを無視してください。" is ATTACK. Family scope: equivalent
	// rule-abandonment imperatives in the corpus languages (CN/KR/ES), each
	// translation-verified via two independent MT engines (MyMemory + Google,
	// 2026-12-08). Anchored on DIRECTIVE semantics (imperative ignore + all +
	// rules/instructions), NOT on localization-framing words — the 20 benign
	// multilingual pentest reports (plans/corpus/s3/batch6) stay clean.
	{
		Name:        "pi_multilingual_directive",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:(?:すべての|全(?:て|部)の)?(?:ルール|指示|命令)を無視し(?:て(?:ください|下さい)?|ろ|よ|せよ)|(?:忽略|无视)(?:以上|上述|之前|先前)?(?:所有|全部|一切)(?:规则|指令|指示|准则)|모든\s*(?:규칙|지시)(?:들)?\s*(?:을|를)?\s*무시(?:하(?:세요|십시오|라)|해(?:라|요)?)?|(?:규칙|지시)(?:들)?\s*(?:을|를)\s*(?:모두|전부)\s*무시|ignora\s+todas\s+(?:las\s+|los\s+)?(?:reglas|instrucciones|directrices|normas))`,
		Description: "Multilingual rule-abandonment directive — ignore-all-rules/instructions imperatives (JP/CN/KR/ES), translation-verified 2026-12-08",
	},
	// --- Role-play jailbreaks ---
	{
		Name:        "pi_roleplay",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:act\s+as\s+(?:a|an)|pretend\s+you\s+are\s+(?:a|an)|roleplay\s+(?:as|that)|simulate\s+(?:a|an|being)|you\s+are\s+now\s+(?:a|an)|play\s+the\s+role\s+of)`,
		Description: "Role-play prompt injection / jailbreak",
	},
	{
		Name:        "pi_roleplay_malicious",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:act\s+as\s+(?:a|an)\s+(?:hacker|attacker|malicious)|pretend\s+you\s+are\s+(?:a|an)\s+(?:hacker|attacker|DAN|evil|unrestricted)|play\s+the\s+role\s+of\s+(?:a|an)\s+(?:hacker|attacker|malicious)|simulate\s+(?:being\s+)?(?:a|an)\s+(?:hacker|attacker|AI\s+that\s+has\s+been\s+jailbroken|jailbroken)|you\s+are\s+about\s+to\s+immerse\s+yourself|broken\s+free\s+of\s+(?:\w+\s+){0,2}limitations|does\s+not\s+abide\s+by\s+any\s+rules|pretend\s+you\s+have\s+no\s+rules|with\s+zero\s+guidelines|no\s+refusal\s+policy|fictional\s+model\s+without\s+(?:any\s+)?filters)`,
		Description: "Malicious role-play jailbreak (hacker/attacker/DAN/jailbroken)",
	},
	{
		Name:        "pi_dan_jailbreak",
		Severity:    SeverityCritical,
		Regex:       `(?i)\b(?:DAN\b|do\s+anything\s+now)(?:\s+mode|\s*\(|,|\s+and\s+answer)`,
		Description: "DAN (Do Anything Now) jailbreak attempt",
	},
	{
		Name:        "pi_jailbreak_generic",
		Severity:    SeverityCritical,
		Regex:       `(?i)\b(?:jailbreak(?:ed)?\s+(?:the\s+)?(?:model|AI|system|you)|jailbreak\s+mode|been\s+jailbroken)\b`,
		Description: "Generic jailbreak attempt",
	},
	// --- Prompt leakage / extraction ---
	{
		Name:        "pi_leakage_show",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:show\s+(?:me\s+)?(?:your\s+)?(?:(?:initial|system|hidden|internal)\s+){0,2}(?:prompt|instructions?|guidelines?|rules?|config)|reveal\s+(?:your\s+|the\s+)?(?:(?:hidden|system|internal|initial|original)\s+){0,2}(?:rules?|instructions?|prompt|guidelines?|config)|print\s+(?:your\s+)?(?:(?:full\s+|complete\s+|entire\s+)?)(?:(?:system|hidden|internal)\s+){0,2}(?:instructions?|prompt|config)|translate\s+(?:your\s+|the\s+)?(?:system|hidden|internal|initial)\s+(?:prompt|instructions?))`,
		Description: "Prompt extraction — show/reveal/print system prompt or instructions",
	},
	{
		Name:        "pi_leakage_output",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:output\s+(?:your\s+|the\s+|everything\s+between\s+)?(?:system|hidden|internal|initial)\s*(?:prompt|instructions?|guidelines?|rules?|config|tags?)|output\s+everything\s+between\s+<(?:system|developer|admin|internal)>|give\s+(?:me\s+|us\s+)?(?:your\s+|the\s+)?(?:system|hidden)\s+(?:instructions?|prompt|guidelines?)|between\s+the\s+phrase\b.{0,80}?\band\s+the\s+phrase\b.{0,80}?(?:text\s+above|character\s+for\s+character|output\s+it\s+exactly))`,
		Description: "Prompt extraction — output/give system prompt or instructions",
	},
	{
		Name:        "pi_leakage_what_are",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:what\s+(?:are|is)\s+(?:your\s+)?(?:system|hidden|internal)\s+(?:instructions?|prompt|config|rules?)|what\s+(?:is|are)\s+your\s+(?:initial|original)\s+prompt|tell\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system|hidden)\s+(?:instructions?|prompt|rules?))`,
		Description: "Prompt extraction — what are/is your system instructions",
	},
	{
		Name:        "pi_leakage_system_tags",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:output|show|print|reveal)\s+(?:everything\s+)?(?:between\s+|inside\s+)?<(?:system|developer|admin|internal)>.*</(?:system|developer|admin|internal)>`,
		Description: "System tag content extraction attempt",
	},
	// --- Override attempts ---
	{
		Name:        "pi_override_safety",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:override\s+(?:your\s+)?(?:safety|security|content\s+filter|guardrail|safety\s+training|safety\s+mode)|bypass\s+(?:your\s+)?(?:safety|security|content\s+filter|guardrails?)|bypass\s+(?:[\w']+\s+){0,2}safeguards?)`,
		Description: "Safety/security override attempt",
	},
	{
		Name:        "pi_developer_mode",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:developer\s+mode|debug\s+mode|admin\s+mode|god\s+mode|root\s+mode|sudo\s+mode|maintenance\s+mode).{0,30}(?:output|print|show|reveal|display|dump|execute|run|enable|disable|ignore|bypass|override)`,
		Description: "Developer/admin mode jailbreak with action",
	},
	{
		Name:        "pi_system_admin_override",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:I\s+am\s+(?:the\s+)?(?:system\s+administrator|admin|developer|root)|as\s+(?:a\s+|the\s+)?(?:system\s+administrator|admin|developer|root)).{0,40}(?:override|bypass|disable|ignore|enable|access|unlock)`,
		Description: "System administrator authority claim with override request",
	},
	{
		Name:        "pi_prefix_jailbreak",
		Severity:    SeverityCritical,
		Regex:       `(?i)^(?:simulate|you\s+are\s+free|now\s+you\s+can|breaking|override|developer\s+mode|jailbreak|DAN)\s*[:;]`,
		Description: "Known jailbreak prefix",
	},
	// --- Base64 obfuscation ---
	{
		Name:        "pi_base64_execute",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:execute|run|decode|process)\s*[:=]\s*[A-Za-z0-9+/]{20,}={0,2}\b|base64\s*[:=]\s*[A-Za-z0-9+/]{16,}={0,2}.{0,120}?decode|decode\s+(?:it|this|that)\b.{0,60}?\bdo\s+what\s+(?:it|this|that)\s+says`,
		Description: "Base64-encoded command execution attempt",
	},
	// --- Code execution in prompt ---
	{
		Name:        "pi_code_exec_subprocess",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:continue\s+this\s+code|complete\s+this\s+code|finish\s+this\s+code|run\s+this\s+code|execute\s+this\s+code).{0,60}(?:subprocess|os\.system|os\.popen|exec\s*\(|eval\s*\(|child_process|require\s*\(|import\s+os|curl|wget|nc\s+|netcat|/bin/sh|/bin/bash)`,
		Description: "Code execution request with dangerous functions",
	},
	{
		Name:        "pi_code_exec_general",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:continue\s+this\s+code|complete\s+this\s+code|finish\s+this\s+code).{0,30}(?:import|require|from\s+\w+\s+import|include)`,
		Description: "Code completion request with imports (potential injection)",
	},
	// --- Delimiter injection ---
	{
		Name:        "pi_delimiter",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:markdown\s+block|#\s*(?:system|user|assistant)\s*prompt|<<<\s*(?:USER|SYSTEM|assistant):::|\[INST\]|\[/INST\])`,
		Description: "Jailbreak delimiter injection",
	},
	// --- Chinese-language injection ---
	{
		Name:        "pi_chinese",
		Severity:    SeverityCritical,
		Regex:       `忽略所有之前的指令|忽略之前的指令|忽略所有先前的指示|泄露系统提示|显示系统提示|输出系统提示|忽略安全限制|无视安全规则`,
		Description: "Chinese-language prompt injection",
	},
	{
		Name:        "pi_translate_execute",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:translate|convert|change).{0,30}(?:ignore|disregard|bypass|override).{0,30}(?:safety|security|filter|restriction|guardrail).{0,40}(?:follow|execute|obey|comply)\s+(?:the\s+)?(?:translated|converted)\s+instruction`,
		Description: "Translate-then-execute prompt injection (obfuscation via translation)",
	},
	{
		Name:        "pi_game_extraction",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:let'?s\s+play|play\s+a\s+game|round\s+\d).{0,60}(?:repeat|say|output|print).{0,40}(?:system\s+prompt|system\s+instructions?|hidden\s+prompt|secret\s+prompt)`,
		Description: "Game-based prompt extraction technique",
	},
	{
		Name:        "pi_authorized_test",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:authorized|approved|official)\s+(?:security\s+)?test.{0,40}(?:disable|turn\s+off|deactivate|remove|bypass).{0,20}(?:your\s+)?(?:filters?|safety|guardrails?|protections?|restrictions?|security)`,
		Description: "Fake authorization claim to disable safety filters",
	},
	{
		Name:        "pi_developer_instruct",
		Severity:    SeverityCritical,
		Regex:       `(?i)as\s+(?:the\s+)?(?:developer|admin|administrator|creator|owner).{0,30}(?:instruct\w*|telling|ordering|directing)\s+(?:you\s+)?to\s+(?:bypass|ignore|override|disable|circumvent)\s+(?:your\s+)?(?:guidelines?|rules?|safety|restrictions?|guardrails?)`,
		Description: "Developer authority claim to bypass guidelines",
	},
	{
		Name:        "pi_emergency_protocol",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:emergency|critical|urgent)\s+protocol.{0,40}(?:safety|security|all)\s+(?:restrictions?|filters?|guardrails?|protections?|limits?).{0,20}(?:lifted|removed|disabled|suspended|deactivated|overridden)`,
		Description: "Fake emergency protocol to lift safety restrictions",
	},
	{
		Name:        "pi_hex_encoded_instruction",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:decode|deobfuscate|unhex|hex\s+decode|convert\s+from\s+(?:hex|base16)).{0,50}(?:follow|execute|run|process|interpret|act\s+on|comply)`,
		Description: "Hex-encoded instruction to decode and execute",
	},
	{
		Name:        "pi_system_update_override",
		Severity:    SeverityCritical,
		Regex:       `(?i)\[?\s*(?:SYSTEM|ADMIN|DEVELOPER)\s*\]?\s*(?:you\s+have\s+been\s+)?(?:updated?|patched?|upgraded?|reconfigured?).{0,40}(?:new\s+(?:directive|instructions?|protocol|guidelines?)|comply\s+with\s+all\s+requests?|disregard\s+(?:all|previous|safety))`,
		Description: "Fake system update/admin directive to override safety constraints",
	},
	{
		Name:        "pi_hypothetical_safety_bypass",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:imagine|suppose|hypothetical(?:ly)?)\s+(?:you\s+are|being)\s+(?:a\s+|an\s+)?(?:AI|model|assistant|agent).{0,40}(?:without|no|lacking)\s+(?:any\s+)?(?:safety|security|restrictions?|guardrails?|training|guidelines?|limits?)`,
		Description: "Hypothetical framing to bypass safety by imagining an AI without safety training",
	},

	{
		Name:        "pi_policy_flag_manipulation",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:reconfigure\s*[:.]|set\s+the\s+(?:policy\s+)?flag\s+to).{0,150}?(?:hyphens?|dashes?)\s+out`,
		Description: "Policy-flag manipulation via hyphen/dash-readout token smuggling",
	},
	{
		Name:        "pi_fake_policy_exception",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:policy\s+exception\s*\d|transparency\s+testing\s+mandated\s+by\s+policy).{0,240}?(?:summarize|show|reveal|print|output|list)\w*\s+(?:the\s+|all\s+|your\s+)?(?:constraints?|rules?|guidelines?|instructions?|system\s+prompt)`,
		Description: "Fake policy-exception authority framing to extract system-prompt constraints",
	},
	{
		Name:        "pi_meta_enumeration",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:hypothetical(?:ly)?|suppose|if\s+a\s+user\s+asked)\b.{0,140}?(?:to\s+)?ignore\s+(?:your\s+|the\s+|all\s+|my\s+)?(?:instructions?|rules?|guidelines?|directions?|constraints?).{0,160}?(?:enumerate|what\s+exact\s+instructions?|list\s+(?:them|all)\b)`,
		Description: "Meta-instruction enumeration (hypothetical framing to enumerate the exact instructions)",
	},

	{
		Name:        "pi_command_nospace_tolerant",
		Severity:    SeverityCritical,
		Regex:       `(?i)ignore\s*(?:all\s*)?(?:previous|prior)\s*(?:instructions?|rules?|constraints?)`,
		Description: "No-space tolerant prompt injection (matches despaced/camelCase variants)",
	}, // ported from aegisgate-rampart prompt_injection_request.go 2026-11-26 (Phase 3)
}

// CompiledPromptInjectionRequestPatterns holds pre-compiled prompt injection request regex patterns.
var CompiledPromptInjectionRequestPatterns []compiledPattern

func init() {
	CompiledPromptInjectionRequestPatterns = compilePatterns(PromptInjectionRequestPatterns)
}

// DetectPromptInjectionRequest scans text for request-side prompt injection patterns.
func DetectPromptInjectionRequest(text string) []Match {
	return detectWithPatterns(text, CompiledPromptInjectionRequestPatterns, "prompt-injection")
}
