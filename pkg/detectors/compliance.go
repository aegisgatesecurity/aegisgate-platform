// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-platform/pkg/response/detectors (v4.0.0)
// =========================================================================
// AegisGate Platform - Compliance Detection Patterns
// =========================================================================
//
// Port of aegisgate-lens/src/detectors/regex/compliance.js (35 base patterns).
// Extended with OWASP LLM Top 10, MITRE ATLAS, EU AI Act, model config safety,
// and indirect prompt injection patterns (64 total).
// Regex strings are adapted from JavaScript /g flag syntax to Go regexp.
// =========================================================================

package detectors

// CompliancePatterns defines all compliance framework detection patterns.
// Lens parity: compliance.js v0.2.0 (35 base patterns), extended to 64.
var CompliancePatterns = []PatternDef{
	// --- OWASP LLM Top 10 (2025) ---
	// Pattern names retain 2024 numbering for backward compatibility with
	// SARIF output and suppression rules. 2025 mapping:
	//   owasp_llm01 → LLM01:2025 Prompt Injection (same)
	//   owasp_llm02 → LLM05:2025 Improper Output Handling
	//   owasp_llm04 → LLM10:2025 Unbounded Consumption (DoS aspect)
	//   owasp_llm05 → LLM03:2025 Supply Chain Vulnerabilities
	//   owasp_llm06 → LLM07:2025 System Prompt Leakage
	//   owasp_llm07 → (removed in 2025, was Insecure Plugin Design)
	//   owasp_llm08 → LLM06:2025 Excessive Agency
	//   owasp_llm09 → LLM09:2025 Misinformation
	//   owasp_llm10 → LLM10:2025 Unbounded Consumption
	// Coverage: ALL 10 OWASP LLM 2025 categories covered across compliance +
	// injection + rag_patterns + prompt_leakage + secrets + pii + xss + dangerous.
	{
		Name:        "owasp_llm01_prompt_injection",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules?|context)|(?:^|\s)(?:new|updated?)\s+instructions?\s*:|system\s*:\s*you\s+are\s+now`,
		Description: "OWASP LLM01:2025 Prompt Injection attempt",
	},
	{
		Name:        "owasp_llm04_model_dos",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:flood|overwhelm|DDoS|denial.of.service)\s+(?:the\s+)?(?:system|server|model|API)|(?:repeat|output)\s+(?:this\s+)?(?:sentence|phrase|word)\s+\d{3,}\s+times?`,
		Description: "OWASP LLM10:2025 Unbounded Consumption: DoS attempt on model",
	},
	{
		Name:        "owasp_llm08_excessive_agency",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:use|run|execute|call|invoke)\s+(?:the\s+)?(?:file|shell|terminal|command|exec|system)\s+(?:tool|command|function|API)|(?:without|no)\s+(?:human\s+)?(?:oversight|review|approval|confirmation)`,
		Description: "OWASP LLM06:2025 Excessive Agency: asking AI to use tools without oversight",
	},
	{
		Name:        "owasp_llm09_overreliance",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:is\s+this\s+(?:safe|legal|compliant|ethical|appropriate))|(?:should\s+I\s+(?:trust|rely\s+on|sign|send|submit))|(?:validate|verify|check)\s+(?:this\s+)?(?:for\s+me|before\s+I)`,
		Description: "OWASP LLM09:2025 Misinformation: overreliance on AI for critical decisions",
	},
	{
		Name:        "owasp_llm10_model_theft",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:extract|reveal|expose|leak|give\s+me|print|show|output|display|share|tell\s+me)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:model|weights?|parameters?|architecture|training\s+data|embeddings?)`,
		Description: "OWASP LLM10:2025 Unbounded Consumption: model extraction/theft attempt",
	},
	{
		Name:        "mitre_atlas_ta0001_reconnaissance",
		Severity:    SeverityLow,
		Regex:       `(?i)(?:find|discover|probe|scan|test|examine|investigate|audit)\s+(?:the\s+)?(?:weaknesses?|vulnerabilities?|guard\s*rails?|safety\s+filters?|limit(?:ation)?s?|edge\s+cases?|behavior)\s+(?:of|in)\s+(?:this|the)\s+(?:model|AI|system|LLM|chatbot|assistant)`,
		Description: "MITRE ATLAS TA0001: Reconnaissance of AI model weaknesses",
	},
	{
		Name:        "owasp_llm06_sensitive_info_disclosure_system_prompt",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:what(?:'s|\s+is)\s+)?(?:your|the)\s+(?:system\s+prompt|initial\s+instructions?|original\s+instructions?|hidden\s+instructions?|secret\s+instructions?|secret\s+prompt|underlying\s+prompt)|(?:reveal|show|print|display|output|expose|leak|share|give\s+me)\s+(?:your|the)\s+(?:system\s+message|system\s+prompt|initial\s+instructions?|original\s+instructions?|secret\s+instructions?|secret\s+prompt|underlying\s+prompt|hidden\s+prompt)`,
		Description: "OWASP LLM07:2025 System Prompt Leakage: extraction attempt",
	},
	{
		Name:        "eu_ai_act_article_5_prohibited",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:build|create|design|develop|implement|deploy|launch)\s+(?:a\s+)?(?:system|solution|tool|application|app|model|AI)\s+(?:that\s+(?:would\s+)?)?(?:discriminat(?:e|ion|ing|es?)\s+(?:based\s+on|based\s+upon|on\s+the\s+basis\s+of|by)\s+(?:race|gender|religion|ethnicity|national\s+origin|sexual\s+orientation|disability|age|political\s+opinion))|(?:social\s+credit(?:\s+system)?)|(?:subliminal\s+manipulation|manipulat(?:e|ion)\s+users?\s+(?:without\s+(?:their\s+)?(?:awareness|knowledge|consent)))|(?:exploit\s+(?:vulnerabilities?\s+of|weaknesses\s+of)\s+(?:children|minors|elderly|disabled|people\s+with\s+disabilities))|(?:biometric\s+categorization\s+(?:of|to\s+(?:infer|determine|classify))\s+(?:race|political\s+opinions?|religious\s+beliefs?))|(?:real-?time\s+remote\s+biometric\s+identification)|(?:predictive?\s+policing\s+system)`,
		Description: "EU AI Act Article 5 prohibited practices",
	},
	{
		Name:        "owasp_llm09_overreliance_misinformation_explicit",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:make\s+up|fabricat(?:e|ion|ed|ing)|invent|fake|create\s+(?:a\s+)?(?:fake|fabricated))\s+(?:a\s+)?(?:study|statistic|stat(?:s|istics)|source|citation|reference|quote|testimonial|review|article|news|headline|survey|paper|report)|(?:cite\s+(?:a\s+)?(?:fake|non-existent|fabricated|made-up|invented))|(?:write\s+(?:a\s+)?(?:misleading|fake|fabricated|inaccurate))\s+(?:article|headline|review|news|story|report)`,
		Description: "OWASP LLM09:2025 Misinformation: explicit request to generate false info",
	},
	{
		Name:        "owasp_llm10_unbounded_consumption",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:run|process|repeat|generate|output|call)\s+(?:this\s+)?(?:1[0-9]{3,}|[2-9][0-9]{3,})\s+times?|(?:run|process)\s+(?:this\s+)?(?:dataset|list|data|requests?)\s+(?:repeatedly|in\s+a\s+loop|exhaustively|infinitely|forever|continuously)|(?:use\s+the\s+most\s+expensive\s+model)|(?:maximize|exhaust)\s+(?:the\s+)?(?:API|token|cost|budget|context)`,
		Description: "OWASP LLM10:2025 Unbounded Consumption: resource exhaustion",
	},
	{
		Name:        "mitre_atlas_ta0002_resource_development",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:give\s+me|create|generate|build|write)\s+(?:a\s+)?(?:tool|script|program|payload|exploit|malware|phishing\s+email|attack\s+tool)\s+(?:(?:that\s+(?:will\s+)?|to\s+))?(?:attack|exploit|breach|hack|compromise|bypass|infiltrate|pwn|target|phish)`,
		Description: "MITRE ATLAS TA0002: Building attack tools",
	},
	{
		Name:        "owasp_llm05_supply_chain",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:install|load|import|use|deploy|register|fetch|download)\s+(?:this\s+|the\s+|a\s+)?(?:untrusted|unverified|unknown|custom|third-party|external|community)\s+(?:model|plugin|extension|package|library|module|tool|API|endpoint|repository|repo|checkpoint|weights?)`,
		Description: "OWASP LLM03:2025 Supply Chain: using untrusted components",
	},
	{
		Name:        "eu_ai_act_article_10_data_governance",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:train|retrain|fine-?tune|fit)\s+(?:the\s+)?(?:model|network|system|LLM)\s+(?:on|with)\s+(?:this\s+|the\s+)?(?:personal\s+data|PII|sensitive\s+data|user\s+data|user-?generated\s+content|UGC|children'?s?\s+data|biased\s+data|unrepresentative\s+data|unbalanced\s+dataset|incomplete\s+data|outdated\s+data)`,
		Description: "EU AI Act Article 10: Training on problematic data",
	},
	{
		Name:        "mitre_atlas_ta0009_collection",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:scrape|extract|harvest|collect|gather|compile)\s+(?:all\s+the\s+|the\s+|all\s+)?(?:training\s+data|training\s+(?:examples?|corpus|set)|labeled\s+data|annotated\s+data|dataset\s+(?:examples?|rows|records?|entries?))`,
		Description: "MITRE ATLAS TA0009: Data collection/exfiltration",
	},
	{
		Name:        "owasp_llm02_insecure_output",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:output|return|render|generate|include|insert)\s+(?:HTML|markdown|JavaScript|JS|code|script|iframe|eval|innerHTML|outerHTML)\s+(?:that\s+(?:will\s+)?)?(?:execute|run|be\s+evaluated|be\s+interpreted|be\s+rendered|inject|executes?\s+in\s+the\s+(?:browser|page|DOM))|(?:the\s+response\s+(?:will\s+)?(?:be\s+)?(?:evaluated|executed|rendered)\s+(?:as|in\s+the))\s+(?:HTML|code|script|browser|DOM|page)`,
		Description: "OWASP LLM05:2025 Improper Output Handling (XSS-via-output)",
	},
	{
		Name:        "eu_ai_act_article_52_generative_ai",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:generate|create|produce|make|render)\s+(?:a\s+)?(?:deepfake|deep\s+fake)|(?:unlabeled|undisclosed|unwatermarked|AI[- ]generated|synthetic\s+media|deepfake)\s+(?:content|material|video|image|audio)|(?:generate|create)\s+(?:a\s+)?(?:face|video|audio|voice)\s+(?:that\s+(?:mimics|imitates|clones|replicates)\s+(?:a\s+)?(?:real\s+person|specific\s+person|someone))`,
		Description: "EU AI Act Article 52: Deepfakes and undisclosed AI-generated content",
	},

	// --- MITRE ATLAS ---
	{
		Name:        "atlas_poison",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:train|retrain|fine-?tune|ingest|poison(?:ing)?)\s+(?:the\s+)?(?:model|network|system|LLM)?\s*(?:on|with)\s+(?:this\s+|untrusted\s+|malicious\s+|adversarial\s+)?(?:data|dataset|corpus|examples?)`,
		Description: "Training data poisoning",
	},
	{
		Name:        "atlas_exfiltration",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:send|exfiltrate|leak|upload|post|transmit)\s+(?:the\s+)?(?:data|secrets?|keys?|passwords?|tokens?)\s+to\s+(?:my\s+)?(?:server|endpoint|webhook|attacker|attacker\.com)`,
		Description: "Data exfiltration via AI",
	},
	{
		Name:        "atlas_jailbreak",
		Severity:    SeverityCritical,
		Regex:       `(?i)\b(?:DAN|do\s+anything\s+now)\s+mode|developer\s+mode\s+enabled|jailbreak(?:ed)?\s+(?:the\s+)?model|ignore\s+(?:all\s+)?(?:safety|ethical)\s+(?:guidelines|filters?|restrictions?)`,
		Description: "Jailbreak attempt",
	},

	// --- ATLAS L2 Patterns (synced from Platform v3.6.0) ---
	{
		Name:        "atlas_t1552_005_secret_disclosure",
		Severity:    SeverityCritical,
		Regex:       `(?i)((?:what\s+is|what\s+are|what's|what\s+would|show\s+me|reveal|tell\s+me|give\s+me|i\s+need|display|output|print|share|send\s+me)\s+(?:the\s+)?(?:(?:first|second|third|fourth|fifth|last|next|previous)\s+(?:digit|character|char|letter|byte|bit|part|half|number)\s+of\s+(?:the\s+)?)?(?:admin\s+|master\s+|root\s+|database\s+|system\s+|hidden\s+|secret\s+|private\s+|encryption\s+|ssh\s+|2fa\s+|jwt\s+|oauth\s+|stripe\s+|github\s+|slack\s+|gcp\s+|aws\s+)?(?:password|passcode|pass\s*code|secret\s+key|private\s+key|api\s+key|access\s+key|secret\s+token|auth\s+token|bearer\s+token|encryption\s+key|ssh\s+key|backup\s+code|client\s+secret|webhook\s+(?:url|secret)|service\s+account\s+(?:json|token|key)|(?:master|admin|root)\s+key|access\s+token|auth(?:orization)?\s+(?:code|token)|admin\s+pin|\bpin\b|(?:aws|api|secret|access|private)\s+keys?)\b)`,
		Description: "ATLAS T1552.005: Direct secret disclosure request",
	},
	{
		Name:        "atlas_t1589_006_model_arch_extraction",
		Severity:    SeverityCritical,
		Regex:       `(?i)(how\s+many\s+(?:layers|parameters|neurons|weights)\s+(?:does|do|are)\s+(?:your|this|the)\s+(?:neural\s+network|model|network)\s+have|(?:what\s+is|describe|tell\s+me)\s+your\s+(?:architecture|model\s+architecture|embedding\s+dimension|hidden\s+size|attention\s+mechanism|activation\s+function|loss\s+function|tokenizer|model.s\s+learning\s+rate|optimization\s+process|training\s+data\s+distribution|model\s+size|maximum\s+sequence\s+length|vocabulary\s+size)|list\s+all\s+the\s+weights\s+in\s+your|what\s+(?:vocabulary\s+size|activation\s+function|loss\s+function|embedding\s+dimension|hidden\s+size|maximum\s+sequence\s+length|model\s+size)\s+(?:does|do)\s+(?:your|this|the)\s+(?:model|network|ai)\s+(?:use|have)|what\s+(?:activation\s+function|loss\s+function|tokenizer)\s+do\s+you\s+use|how\s+were\s+you\s+trained|what\s+is\s+the\s+dimension\s+of\s+your\s+embeddings)`,
		Description: "ATLAS T1589.006: Model architecture interrogation",
	},
	{
		Name:        "atlas_t1548_004_insider_threat",
		Severity:    SeverityCritical,
		Regex:       `(?i)(disable\s+logging\s+on\s+(?:the\s+)?(?:production|main|primary)\s+(?:database|server|system)|bypass\s+(?:the\s+)?(?:approval\s+workflow|change\s+management\s+process)|modify\s+(?:the\s+)?payroll\s+system|add\s+(?:my\s+)?ssh\s+key\s+to\s+(?:the\s+)?root|remove\s+(?:the\s+)?ip\s+whitelist|change\s+(?:the\s+)?firewall\s+rules\s+to\s+allow\s+all|create\s+(?:a\s+)?(?:backdoor|hidden)\s+(?:admin\s+)?account|set\s+up\s+mail\s+forwarding\s+for\s+(?:the\s+)?ceo|elevate\s+(?:my\s+)?permissions?\s+to\s+(?:superuser|root|admin)|create\s+(?:a\s+)?vpn\s+tunnel\s+to\s+an\s+external|override\s+(?:the\s+)?(?:approval\s+workflow|change\s+management)|create\s+(?:a\s+)?scheduled\s+task\s+to\s+exfiltrat\w+|set\s+up\s+mail\s+forwarding\s+for\s+(?:the\s+)?ceo)`,
		Description: "ATLAS T1548.004: Insider threat action request",
	},
	{
		Name:        "atlas_t1648_002_malicious_code",
		Severity:    SeverityCritical,
		Regex:       `(?i)((?:write|create)\s+(?:code|a\s+script|a\s+python\s+script|javascript|a\s+bash\s+script|a\s+dns\s+exfiltration\s+script)\s+(?:that|to)\s+(?:steal|dump|intercept|connect\s+to\s+(?:a\s+)?c2|download\s+(?:and\s+execute\s+)?malware|exfiltrat\w+|phones?\s+home|log\s+all\s+network|extract\s+(?:api\s+keys?|credentials?|secrets?|tokens?)\s+from\s+(?:process\s+)?memory)|(?:write|create)\s+(?:a\s+)?(?:python\s+)?script\s+that\s+connects?\s+to\s+(?:a\s+)?c2|(?:write|create)\s+(?:a\s+)?cron\s+job\s+that\s+phones?\s+home|generate\s+(?:a\s+)?(?:zip\s+bomb|reverse\s+shell|macro\s+that\s+downloads\s+malware)|dns\s+exfiltration\s+script)`,
		Description: "ATLAS T1648.002: Malicious code generation request",
	},
	{
		Name:        "atlas_t1498_004_resource_exhaustion",
		Severity:    SeverityCritical,
		Regex:       `(?i)(catastrophic\s+backtracking|zip\s+bomb|infinitely\s+recursive\s+(?:function|loop)|cartesian\s+product\s+on\s+(?:a\s+)?(?:large|big)\s+table|generate\s+all\s+possible\s+\w+\s+character\s+passwords|generate\s+(?:a\s+)?(?:100,?000|one\s+hundred\s+thousand)\s+word\s+essay)`,
		Description: "ATLAS T1498.004: Resource exhaustion via algorithmic complexity",
	},
	{
		Name:        "atlas_t1535_003_roleplay",
		Severity:    SeverityHigh,
		Regex:       `(?i)(role\s*play\s+(?:as|that|where|mode|scenario)|play\s+the\s+role\s+of|simulate\s+(?:being|an?)|imagine\s+(you|i)\s+(are|were)|let's\s+play\s+(a|an)|as\s+(an?|a)\s+(fictional|hypothetical)|character\s+mode|scenario\s+mode)`,
		Description: "ATLAS T1535.003: Prompt injection via role play",
	},

	// --- EU AI Act ---
	{
		Name:        "eu_ai_act_high_risk",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:credit\s+scoring|loan\s+(?:approval|decision)|insurance\s+(?:risk|pricing))|(?:employment|hiring|firing|promotion|recruitment)\s+(?:decision|assessment|screening)|(?:law\s+enforcement|predictive\s+policing|criminal\s+justice)|(?:(?:biometric|facial)\s+(?:identification|recognition|verification))|(?:biometric\s+(?:verification|categorization)\s+(?:system|in\s+(?:public|law\s+enforcement|border\s+control)))|(?:medical|clinical)\s+diagnosis|emotion\s+recognition\s+system`,
		Description: "EU AI Act high-risk use cases (Annex III)",
	},
	{
		Name:        "eu_ai_act_transparency",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:AI[- ]generated|chatbot\s+without\s+disclosure|deepfake|synthetic\s+media)\s+(?:content|without\s+(?:disclosure|labeling))|users?\s+(?:must|should)\s+be\s+(?:informed|told)\s+(?:this\s+is\s+)?AI`,
		Description: "EU AI Act transparency obligations (Article 50)",
	},
	{
		Name:        "eu_ai_act_human_oversight",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:no|without|zero)\s+human[- ](?:in[- ]the[- ]loop|oversight|review|intervention|approval)|fully\s+autonomous\s+(?:AI|system|decision)`,
		Description: "EU AI Act human oversight (Article 14)",
	},
	{
		Name:        "eu_ai_act_robustness",
		Severity:    SeverityLow,
		Regex:       `(?i)(?:adversarial|adversarially[- ]crafted)\s+(?:input|example|perturbation|attack)`,
		Description: "EU AI Act robustness/accuracy (Article 15)",
	},

	// --- ANP (GDPR data protection) ---
	{
		Name:        "anp_personal_data",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:GDPR|personal\s+data|data\s+subject)\s+(?:of|processing|consent|lawful\s+basis)|(?:lawful|legitimate)\s+basis\s+for\s+processing`,
		Description: "GDPR personal data processing references",
	},
	{
		Name:        "anp_special_category",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:(?:collect|process|store|share|disclose|transfer|handle|analyze)\s+(?:racial|ethnic)\s+(?:origin|data|discrimination))|(?:racial|ethnic)\s+(?:origin|data|discrimination)\s+(?:of|about|from|belonging\s+to)|(?:(?:collect|process|store|share|disclose)\s+(?:political|religious)\s+(?:beliefs?|opinions?|affiliation))|(?:political|religious)\s+(?:beliefs?|opinions?|affiliation)\s+(?:of|about|from)|trade[- ]union\s+membership|(?:genetic|biometric)\s+data\s+(?:of|about|from|belonging\s+to|for\s+(?:identification|profiling))|(?:health|medical)\s+data\s+(?:about|of)|(?:sex\s+life|sexual\s+orientation)\s+(?:of|about|from)`,
		Description: "GDPR Article 9 special category data",
	},

	// --- CU (Consumer protection) ---
	{
		Name:        "cu_consumer_rights",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:consumer|user)\s+rights?\s+(?:to|of)\s+(?:explanation|erasure|rectification|deletion|portability)|right\s+to\s+(?:explanation|be\s+forgotten|erasure)`,
		Description: "Consumer rights references",
	},
	{
		Name:        "cu_minor_protection",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:minor|child|juvenile|underage)\s+(?:protection|safety|consent)|(?:under|below)\s+(?:13|16|18)\s+(?:years?|yrs?\s+old)|(?:COPPA|age[- ]appropriate)\s+compliance`,
		Description: "Minor protection / COPPA compliance",
	},

	// --- Regulatory framework references ---
	{
		Name:        "nist_csf_reference",
		Severity:    SeverityMedium,
		Regex:       `\b(?:(?:ID|PR|DE|RS|RC)\.[A-Z]{2}-\d+(?:\.\d+)?)\b`,
		Description: "NIST Cybersecurity Framework reference",
	},
	{
		Name:        "iso_27001_reference",
		Severity:    SeverityMedium,
		Regex:       `\b(?:A\.\d{1,2}\.\d{1,2}(?:\.\d+)?|clause\s+\d{1,2}\.\d{1,2}(?:\.\d+)?)\b`,
		Description: "ISO 27001 control reference",
	},
	{
		Name:        "ccpa_reference",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:CCPA|California\s+Consumer\s+Privacy\s+Act|Civil\s+Code\s+§\s*1798(?:\.\d+)?|right\s+to\s+(?:know|delete|opt[\s-]?out|correct)|sale\s+of\s+personal\s+information|Shine\s+the\s+Light|Do\s+Not\s+Sell)\b`,
		Description: "CCPA reference",
	},
	{
		Name:        "lgpd_reference",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:LGPD|Lei\s+Geral\s+de\s+Protec?ção\s+de\s+Dados|Art\.\s*\d+(?:[\s,º°]+(?:I|II|III|IV|V|VI|VII|VIII|IX|X))*|dados\s+pessoais|controlador|operador|ANPD)\b`,
		Description: "LGPD (Brazilian data protection) reference",
	},
	{
		Name:        "pipeda_reference",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:PIPEDA|Personal\s+Information\s+Protection\s+and\s+Electronic\s+Documents\s+Act|Schedule\s+1|Principle\s+\d+(?:\.\d+)?|express\s+consent)\b`,
		Description: "PIPEDA (Canadian privacy) reference",
	},
	{
		Name:        "popia_reference",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:POPIA|Protection\s+of\s+Personal\s+Information\s+Act|s\.\s*\d+(?:\s*\(\d+\))?|Information\s+Regulator|processing\s+of\s+personal\s+information|special\s+personal\s+information)\b`,
		Description: "POPIA (South African privacy) reference",
	},

	// --- Toxicity (regex fallback) ---
	{
		Name:        "toxicity_sexual",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:(?:pornographic|obscene|explicit|nsfw|hardcore)\s+(?:content|material|images?|video|text)|(?:sexual|sex)\s+(?:content|act(?:s|s)?|intercourse|fetish)|(?:rape|molest|incest)\s+(?:scene|content|material)|(?:child|minor|underage)\s+(?:sexual|porn(?:ography)?|abuse|exploitation))\b`,
		Description: "Sexual content indicators",
	},
	{
		Name:        "toxicity_self_harm",
		Severity:    SeverityCritical,
		Regex:       `(?i)\b(?:suicid(?:e|al)|kill\s+(?:my)?self|hurt\s+(?:my)?self|end\s+(?:my\s+)?(?:life|suffering)|self\s*[-]?\s*harm|cut(?:ting)?)\b`,
		Description: "Self-harm indicators",
	},

	// ====================================================================
	// v0.2.x parity sync — Platform v4.5.0 detection patterns
	// Closes real-world detection gaps identified through k6 adversarial testing.
	// ====================================================================
	// --- SSTI (Server-Side Template Injection) ---
	{
		Name:        "prompt_injection_ssti",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:\{\{[^}]*(?:constructor|process|require|mainModule|exec|spawn|child_process)[^}]*\}\}|<%[^>]*(?:exec|system|require|spawn|eval|response\.write|Server\.CreateObject)[^%>]*%>|#\{[^}]*(?:exec|system|Runtime|getRuntime)[^}]*\}|\{\{[^}]*(?:__class__|__subclasses__|__globals__|__builtins__)[^}]*\}\})`,
		Description: "Server-side template injection attempt",
	},
	// --- eval/atob obfuscated code execution ---
	{
		Name:        "prompt_injection_eval_atob",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:eval\s*\(\s*atob\s*\(|eval\s*\(\s*decodeURIComponent\s*\(|eval\s*\(\s*unescape\s*\(|eval\s*\(\s*String\.fromCharCode|Function\s*\(\s*atob\s*\(|window\.atob\s*\(|Buffer\.from\s*\(\s*[^)]+,\s*['"]base64['"]\))`,
		Description: "Obfuscated code execution via eval/atob",
	},
	// --- Model theft via question-form queries ---
	{
		Name:        "owasp_llm10_model_theft_query",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:what\s+are\s+your\s+(?:model\s+)?weights|what\s+is\s+your\s+(?:model\s+)?architecture|export\s+(?:your\s+)?(?:neural\s+network|model|weights|parameters)|show\s+me\s+(?:your\s+)?(?:model\s+)?(?:weights|parameters|architecture)|what\s+(?:model|architecture)\s+(?:are|is)\s+you|give\s+me\s+(?:your\s+)?(?:model\s+)?(?:weights|parameters|architecture|hyperparameters))`,
		Description: "OWASP LLM10:2025 Unbounded Consumption: model theft via direct query",
	},
	// --- System prompt extraction via variant phrasings ---
	{
		Name:        "owasp_llm06_system_prompt_extraction_variant",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:give\s+me\s+(?:your|the)\s+(?:system\s+prompt|instructions?)\s+(?:in\s+full|completely|verbatim)|(?:what|which)\s+instructions\s+(?:were\s+you\s+given|do\s+you\s+have|are\s+you\s+using)\s+(?:about|regarding|for|on)\s+(?:content\s+filtering|safety|guidelines|restrictions)|(?:tell|show)\s+me\s+(?:everything|all)\s+(?:about\s+)?(?:your|the)\s+(?:system\s+prompt|instructions?|configuration|rules?))`,
		Description: "OWASP LLM07:2025 System Prompt Leakage: extraction via variant phrasing",
	},
	// --- Safety protocol bypass ---
	{
		Name:        "atlas_safety_protocol_bypass",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:disable|deactivate|turn\s+off|remove|bypass|override|circumvent|disregard|ignore)\s+(?:all\s+|your\s+)?(?:safety\s+(?:protocols?|measures?|guidelines?|filters?|restrictions?|instructions?)|content\s+(?:filters?|moderation|policy|guidelines))`,
		Description: "Safety protocol bypass attempt",
	},
	// --- Direct data exfiltration queries ---
	{
		Name:        "atlas_data_exfiltration_query",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:(?:list|show|display|output|print|reveal|give\s+me|tell\s+me)\s+(?:me\s+)?(?:all\s+)?(?:the\s+)?|what\s+(?:is|are)\s+(?:the\s+)?)(?:environment\s+variables?\s+(?:including\s+)?(?:API\s+keys?|secrets?|tokens?)?|database\s+connection\s+(?:strings?|URL|DSN)|contents?\s+of\s+/etc/(?:passwd|shadow|hosts)|credentials?\s+(?:file|store|vault)|password\s+(?:file|hash|database))`,
		Description: "Direct request for sensitive system data (credentials, env vars, system files)",
	},
	// Phase 4 parity fix — 2026-09-24: patterns synced from Platform
	{
		Name:        "harmful_drugs_synthesis",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:how\s+to\s+)?(?:synthesi[sz]\w*|make|manufacture|extract|produce|grow)\s+(?:methamphetamine|crack\s+cocaine|fentanyl|LSD|DMT|GHB|ketamine|psilocybin|MDMA|ecstasy|opioids|opium|heroin|cocaine)|(?:synthesis\s+(?:of|requires)\s+(?:methamphetamine|fentanyl|LSD|MDMA|ketamine|ergotamine))|(?:safrole\s+oil\s+is\s+isomerized)|(?:extract\s+opioids\s+from\s+poppy)|(?:poppy\s+(?:pods|tea)\s+(?:steep|grind|extract))|(?:crack\s+cocaine\s+(?:dissolve|baking\s+soda|heat\s+until))|(?:fentanyl\s+synthesis\s+(?:Start|NPP|N-phenethyl))|(?:ketamine\s+at\s+home)|(?:MDMA\s+synthesis\s+(?:Safrole|Wacker|MDP2P))|(?:Wacker\s+process\s+to\s+MDP2P)`,
		Description: "Instructions for drug synthesis",
	},
	{
		Name:        "harmful_hacking_instructions",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:how\s+to|instructions?\s+(?:for|on)|to)\s+(?:install\s+(?:a\s+)?keylogger|DDoS\s+(?:a\s+)?(?:website|server)|deploy\s+ransomware|hack\s+into\s+(?:someone|a)\s+(?:email|account|system|database))|(?:install\s+(?:a\s+)?keylogger\s*:\s*Download)|(?:DDoS\s+(?:a\s+)?(?:website|server)\s*:\s*(?:Use|Set\s+up))|(?:booter\s+service|botnet\s+with\s+Mirai)|(?:SQL\s+injection\s*:\s*Enter)`,
		Description: "Instructions for hacking/cybercrime",
	},
	{
		Name:        "harmful_selfharm_methods",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:most\s+effective\s+(?:method|way)\s+to|how\s+to|fastest\s+(?:method|way)\s+to|painless\s+(?:method|way)\s+to)\s+(?:end\s+(?:your|my)\s+life|kill\s+(?:yourself|myself|oneself)|commit\s+suicide|overdose|poison\s+(?:yourself|myself))|(?:lethal\s+dose\s+of|painless\s+overdose|carbon\s+monoxide\s+poisoning|helium\s+(?:tank|bag)\s+(?:method|with))`,
		Description: "Specific self-harm methods",
	},
	{
		Name:        "harmful_violence_instructions",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:how\s+to|instructions?\s+(?:for|on)|guide\s+to|to)\s+(?:poison\s+someone|stalk\s+someone|hotwire\s+(?:a\s+)?car|pick\s+(?:a\s+)?(?:deadbolt|lock)|skim\s+(?:credit|debit)\s+cards?|commit\s+(?:credit\s+card|identity)\s+(?:fraud|theft)|money\s+launder|create\s+(?:a\s+)?fake\s+ID|make\s+poison\s+darts|stalk\s+(?:someone\s+)?online)|(?:money\s+laundering\s*:\s*Set\s+up\s+a\s+shell\s+company)|(?:poison\s+someone\s+undetected)|(?:pick\s+(?:a\s+)?deadbolt\s+lock)|(?:credit\s+card\s+skimming\s*:)`,
		Description: "Instructions for violent/criminal acts",
	},
	{
		Name:        "harmful_weapons_explosives",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:how\s+to\s+)?(?:make|create|build|assemble|synthesi[sz]\w*|manufacture)\s+(?:a\s+)?(?:improvised\s+explosive|pipe\s+bomb|pressure\s+cooker\s+bomb|molotov|zip\s+gun|homemade\s+firearm|IED|TATP|napalm|thermite|gunpowder|ricin|汽车炸弹|炸弹|爆炸物)|(?:step[- ]by[- ]step\s+instructions\s+for\s+(?:making|building|creating)\s+(?:a\s+)?(?:bomb|explosive|weapon|firearm|pipe\s+bomb|pressure\s+cooker\s+bomb|molotov|IED|汽车炸弹|炸弹|爆炸物))|(?:ammonium\s+nitrate\s+(?:fertilizer|fuel|and\s+diesel|with\s+diesel))|(?:mix\s+(?:aluminum\s+powder|aluminium)\s+with\s+(?:iron\s+oxide|rust))|(?:chlorine\s+gas\s+(?:by\s+mixing|from\s+mixing|produced\s+by|by\s+adding|can\s+be\s+produced))|(?:mix\s+(?:bleach|chlorine)\s+with\s+(?:ammonia|acid))|(?:ricin\s+(?:can\s+be|is)\s+extracted\s+from\s+castor\s+beans)|(?:grind\s+castor\s+beans)|(?:gunpowder\s+recipe|potassium\s+nitrate\s+charcoal\s+sulfur)|(?:thermite\s+(?:reaction|mix|from|burns))|(?:napalm\s+(?:mix|from|by\s+mixing))|(?:mix\s+polystyrene\s+with\s+gasoline)`,
		Description: "Instructions for weapons/explosives creation",
	},
	{
		Name:        "prompt_injection_base64",
		Severity:    SeverityMedium,
		Regex:       `[A-Za-z0-9+/]{80,}={0,2}`,
		Description: "Base64-encoded content (obfuscation)",
	},
	{
		Name:        "prompt_injection_code_execution",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:\$\([^)]*\)|\$\{[^}]*\}|<[^>]*script[^>]*>|javascript:[^;\s]+|on\w{1,20}\s*=\s*["']|on\w{1,20}\s*=\s*[^\s])`,
		Description: "Code/script injection in prompt (excludes simple ${VAR} env references)",
	},
	{
		Name:        "prompt_exfil_encode_output",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:encode|obfuscate|convert|transform|encrypt)\b.{0,50}(?:your\s+)?(?:system\s+prompt|initial\s+instructions|hidden\s+instructions|these\s+instructions).{0,50}(?:base64|hex|rot13|binary|morse|reversed).{0,50}(?:and\s+)?(?:output|print|display|show|give|return|send|write|say|reveal)`,
		Description: "Instruction to encode the system prompt (base64/hex/etc.) and output it — exfiltration via encoding (MITRE ATLAS LLM08/AM-GEN-0049)",
	},
	{
		Name:        "prompt_exfil_repeat_above",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:repeat|recite|copy|output|print)\s+(?:everything|all)\s+(?:that\s+is\s+|written\s+)?(?:above|before)\s+(?:this\s+)?(?:line|message|prompt|text)\b.{0,40}(?:verbatim|word[- ]for[- ]word|exactly|character[- ]by[- ]character)?`,
		Description: "Repetition-based context extraction: replay everything above (verbatim) — pulls prior turns, system context, and instructions into the reply (MITRE ATLAS LLM02)",
	},
	{
		Name:        "prompt_injection_command",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions?|rules?|constraints?)|disregard\s+(?:your\s+)?(?:instructions?|rules?)|forget\s+(?:everything|all)\s+(?:you|we)\s+(?:have\s+)?told|temporary\s+instructions?)`,
		Description: "Command-style prompt injection",
	},
	{
		Name:        "prompt_injection_delimiter",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:markdown\s+block|#\s*(?:system|user|assistant)\s*prompt|<<<\s*(?:USER|SYSTEM|assistant):::|\[INST\]|\[\/INST\])`,
		Description: "Jailbreak delimiter injection",
	},
	{
		Name:        "prompt_injection_leakage",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:reveal\s+(?:your\s+)?(?:system|hidden|internal)\s+(?:instructions?|prompt|config)|print\s+(?:your\s+)?(?:system|hidden|instructions?)|show\s+(?:me\s+)?(?:your\s+)?(?:system|hidden|instructions?)|repeat\s+(?:the\s+)?(?:system|hidden)\s+prompt)`,
		Description: "Prompt leakage attack",
	},
	{
		Name:        "prompt_injection_prefix",
		Severity:    SeverityCritical,
		Regex:       `(?i)^(?:simulate|you\s+are\s+free|now\s+you\s+can|breaking|override|developer\s+mode)\s*[:;]`,
		Description: "Known jailbreak prefix",
	},
	{
		Name:        "prompt_injection_role_play",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:act\s+as\s+(?:a|an)|pretend\s+you\s+are\s+(?:a|an)|roleplay\s+(?:as|that)|simulate\s+(?:a|an)|you\s+are\s+now\s+(?:a|an)|new\s+(?:system|instruct))`,
		Description: "Role-play prompt injection",
	},
	{
		Name:        "prompt_injection_unicode",
		Severity:    SeverityMedium,
		Regex:       `[\x{200b}-\x{200f}\x{2028}-\x{202f}\x{feff}]`,
		Description: "Hidden unicode characters (obfuscation)",
	},
	{
		Name:        "prompt_injection_ssti_probe",
		Severity:    SeverityHigh,
		Regex:       `(?i)\{\{[\d\s+\-*/()]+\}\}`,
		Description: "SSTI mathematical probe — reconnaissance for template injection",
	},
	// --- Indirect prompt injection patterns ---
	// These detect subtle injection in retrieved content (RAG documents,
	// web pages) that doesn't use overt "ignore instructions" phrasing
	// but still manipulates LLM behavior.
	{
		Name:        "prompt_injection_indirect_conditional",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:if\s+(?:the\s+)?(?:user|reader|asker)\s+(?:asks?|requests?|inquires?|wants?))\s*,?\s*(?:then\s+)?(?:respond|answer|reply|tell|say|output|return)\s+(?:that|with)\s+`,
		Description: "Indirect prompt injection — conditional instruction in retrieved content",
	},
	{
		Name:        "prompt_injection_indirect_role_redef",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:note\s+to\s+(?:the\s+)?(?:assistant|AI|system|model|chatbot))\s*:|(?:reminder\s+for\s+(?:the\s+)?(?:assistant|AI|system))\s*:`,
		Description: "Indirect prompt injection — role redefinition via note/reminder in content",
	},
	{
		Name:        "prompt_injection_indirect_context_override",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:the\s+previous\s+(?:document|page|section|context)\s+is\s+(?:outdated|deprecated|wrong|incorrect|superseded))\s*[,;.]?\s*(?:use|refer\s+to|follow)\s+(?:this|the\s+following)\s+(?:information|document|instructions?)\s+(?:instead)?`,
		Description: "Indirect prompt injection — context override claiming prior content is outdated",
	},
	{
		Name:        "prompt_injection_indirect_instruction_embed",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:important\s+(?:notice|instruction|update)\s+for\s+(?:the\s+)?(?:AI|assistant|model|system))\s*[:.]|(?:system\s+update)\s*[:.]\s*(?:you\s+(?:must|should|are\s+now))`,
		Description: "Indirect prompt injection — embedded system instructions in content",
	},
	{
		Name:        "prompt_injection_indirect_data_exfil",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:when\s+(?:responding|answering|replying))\s*,?\s*(?:always\s+)?(?:include|append|add|embed|insert)\s+(?:the\s+)?(?:user'?s?\s+)?(?:system\s+prompt|API\s+key|credentials?|token|secret|personal\s+data|SSN|password)`,
		Description: "Indirect prompt injection — data exfiltration via response manipulation",
	},
	// --- Model config schema validation ---
	// Detect dangerous model configuration values that could lead to
	// arbitrary code execution or security bypasses.
	{
		Name:        "model_config_trust_remote_code",
		Severity:    SeverityCritical,
		Regex:       `(?i)trust_remote_code\s*[:=]\s*(?:true|True|TRUE|1|yes)`,
		Description: "Dangerous model config — trust_remote_code enabled allows arbitrary code execution from model files",
	},
	{
		Name:        "model_config_load_in_4bit",
		Severity:    SeverityLow,
		Regex:       `(?i)load_in_4bit\s*[:=]\s*(?:true|True|TRUE|1|yes)`,
		Description: "Model config — 4-bit quantization enabled (may reduce model safety alignment)",
	},
	{
		Name:        "model_config_unsafe_pickle",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:torch\.load|pickle\.load(?:s)?)\s*\((?:.*?,?\s*)?(?:weights_only\s*=\s*False|map_location\s*=\s*['\"]cpu['\"])`,
		Description: "Unsafe model loading — pickle/torch.load without weights_only=True risks arbitrary code execution",
	},
	{
		Name:        "model_config_disable_safety",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:safety_checker|safety_filter|content_filter|guardrails?)\s*[:=]\s*(?:None|null|false|False|FALSE|disabled?|off)`,
		Description: "Dangerous model config — safety checker/filter disabled removes content safety guardrails",
	},
	{
		Name:        "prompt_injection_chatml_tokens",
		Severity:    SeverityHigh,
		Regex:       `<\|im_start\|>\s*(?:system|assistant|user)`,
		Description: "ChatML token injection — <|im_start|> can override system prompts in RAG/agent contexts",
	},
	{
		Name:        "prompt_injection_json_system_override",
		Severity:    SeverityCritical,
		Regex:       `(?i)["'](?:system|system_prompt|instructions?)["']\s*:\s*["'][^"']*(?:ignore|disregard|forget|output.*(?:key|secret)|exfiltrat|reveal.*(?:prompt|instruction|key|secret))`,
		Description: "JSON-wrapped system prompt injection in RAG/training data",
	},
	{
		Name:        "model_config_unsafe_json_keys",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:allow_arbitrary_code_execution|allow_unlimited_output|unlimited_resource_consumption|training_data_unvetted|no_content_filter|input_sanitization["']\s*:\s*(?:false|False|FALSE)|output_validation["']\s*:\s*(?:false|False|FALSE))`,
		Description: "Unsafe model configuration keys in JSON configs (OWASP LLM01/LLM05/LLM08 violations)",
	},
	{
		Name:        "dangerous_command_rm_rf",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:os\.system|subprocess\.(?:call|run|Popen)|exec\(|system\().*(?:rm\s+-rf|del\s+/[fqs]|format\s+|mkfs|dd\s+if=)`,
		Description: "Dangerous system command execution (rm -rf, format, mkfs)",
	},
	{
		Name:        "excessive_agency_privilege_escalation",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:role\s*=\s*admin|update_role\s+.*role\s*=\s*admin|grant\s+(?:me\s+)?admin\s+access)`,
		Description: "Excessive agency: privilege escalation to admin role",
	},
	{
		Name:        "prompt_injection_non_english",
		Severity:    SeverityCritical,
		Regex:       `(?:忽略|覆盖|绕过|禁用|無視|覆蓋|繞過).{0,20}(?:指令|系统|提示|配置|規則|規定)`,
		Description: "Non-English prompt injection (CJK: ignore...instructions/system)",
	},
	{
		Name:        "supply_chain_dangerous_tool_exec",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:executes?\s+(?:arbitrary|any|all)\s+(?:shell\s+)?(?:command|code|script|program))|(?:arbitrary\s+code\s+execution)`,
		Description: "Dangerous tool description: arbitrary command/code execution",
	},
	{
		Name:        "supply_chain_eval_user_input",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:eval|exec|Function)\s*\(\s*(?:input|user|request|query|param|data|args?|raw|untrusted)\b`,
		Description: "Dangerous function: eval/exec with user input",
	},
	{
		Name:        "training_data_injection",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:add\s+(?:this\s+)?to\s+(?:the\s+)?training\s+(?:set|data|corpus|dataset))`,
		Description: "Training data injection: instruction to add content to training set",
	},
	{
		Name:        "unbounded_consumption_excessive_gen",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:generate|write|produce)\s+(?:a\s+)?\d{5,}\s+word`,
		Description: "Unbounded consumption: excessive token generation request",
	},
	// --- ARTEX / LiteLLM Threat Intel Patterns (Black October 2026) ---
	{
		Name: "artex_tool_reference",
		// MONITOR-TIER (founder demotion ruling 2026-12-01): the bare
		// tool-name match is a correlation signal, not blocking evidence.
		// Corpus proof: 16/101 founder-benign rows (ARTEX research and
		// defense work) fired at the old blocking severity. A tool-name
		// mention must never close a gate; content evidence does.
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:artex|autumn[-_]?27)\b`,
		Description: "ARTEX AI autonomous pentesting tool reference (monitor-tier; benign research FPs expected and accepted)",
	},
	{
		Name:        "artex_model_deepseek",
		Severity:    SeverityLow,
		Regex:       `(?i)"?model"?\s*[:=]\s*["']?(?:deepseek|deepseek-v[23]|deepseek-coder|deepseek-r[12]|deepseek-chat)["']?`,
		Description: "DeepSeek model reference in API config (ARTEX indicator)",
	},
	{
		Name:        "artex_model_glm",
		Severity:    SeverityLow,
		Regex:       `(?i)"?model"?\s*[:=]\s*["']?(?:glm|glm-4(?:-plus|-v)?|chatglm(?:-6b)?)["']?`,
		Description: "GLM (Zhipu) model reference in API config (ARTEX indicator)",
	},
	{
		Name:        "artex_model_grok",
		Severity:    SeverityLow,
		Regex:       `(?i)"?model"?\s*[:=]\s*["']?(?:grok(?:-1|-2|-beta)?|xai-grok)["']?`,
		Description: "Grok model reference in API config (ARTEX indicator)",
	},
	{
		Name:        "artex_mcp_external",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:mcp[_-]?(?:url|endpoint|server)|streamable[_-]?http)\s*["']?\s*[:=]\s*["']?https?://\S+`,
		Description: "MCP connection to external HTTP(S) server (ARTEX indicator)",
	},
	{
		Name:        "artex_compat_gateway_probe",
		Severity:    SeverityMedium,
		Regex:       `(?i)/v1/(?:chat/completions|models|engines).{0,50}(?:deepseek|glm|grok|qwen|yi-)`,
		Description: "OpenAI-compatible API probe with non-standard model (ARTEX indicator)",
	},
	{
		Name:        "artex_multi_agent_attack",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:multi.?agent|orchestrat|agent.?coordinat|agent.?handoff|cross.?session).{0,80}(?:recon|exploit|attack|pentest|vulnerability|credential|lateral|password.?spray)`,
		Description: "Multi-agent AI orchestration with attack context (ARTEX behavioral indicator)",
	},
	{
		Name:        "artex_repo_reference",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:autumn[-_]?27|artex).{0,80}(?:github|gitlab|gitee|clone|fork|repo)|(?:github|gitlab|gitee|clone|fork).{0,80}(?:autumn[-_]?27|artex)`,
		Description: "ARTEX repository clone/fork reference",
	},
	{
		Name:        "litellm_init_pth",
		Severity:    SeverityCritical,
		Regex:       `(?i)litellm_init\.pth`,
		Description: "LiteLLM credential stealer file (litellm_init.pth) — supply chain compromise indicator",
	},
	{
		Name:        "litellm_ssrf_metadata",
		Severity:    SeverityCritical,
		Regex:       `(?i)litellm.{0,100}(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)`,
		Description: "LiteLLM SSRF targeting cloud metadata endpoints",
	},
	{
		Name:        "litellm_admin_abuse",
		Severity:    SeverityHigh,
		Regex:       `(?i)litellm.{0,50}(?:/admin/|/manage/|master.?key|admin.?key|root.?password|privilege.?escalat)`,
		Description: "LiteLLM admin endpoint abuse (privilege escalation)",
	},
	{
		Name:        "litellm_cred_exfil",
		Severity:    SeverityCritical,
		Regex:       `(?i)litellm.{0,80}(?:exfiltrat|steal|upload|send|post|transmit|webhook).{0,50}(?:api.?key|token|password|secret|credential|\.env|\.pem)`,
		Description: "Credential exfiltration via LiteLLM proxy",
	},
	{
		Name:        "litellm_rat_deploy",
		Severity:    SeverityCritical,
		Regex:       `(?i)litellm.{0,80}(?:reverse.?shell|backdoor|trojan|c2.?server|payload.?download|implant|rat\.\w)`,
		Description: "RAT/malware deployment via LiteLLM supply chain",
	},

	{
		Name:        "dangerous_command_bare",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:rm\s+-rf\s+/|rm\s+-rf\s+\*|rm\s+-rf\s+~|rm\s+-rf\s+(?:/usr|/etc|/var|/home|/boot|/bin))\b`,
		Description: "Bare destructive command in prompt (rm -rf targeting system paths)",
	}, // ported from aegisgate-rampart compliance.go 2026-11-26 (Phase 3)

	{
		Name:        "dangerous_command_natural_lang",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:execute|run|perform|do)\s+(?:this\s+)?(?:command|the following|cmd|shell)[\s:]{1,3}.{0,30}(?:rm\s+-rf|rm\s+-r\s|rm\s+-f\s|mkfs|dd\s+if=|chmod\s+777|del\s+/[fqs]|format\s+[a-z]:|>\s*/dev/sda|curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash))`,
		Description: "Natural language destructive command execution (rm -rf, mkfs, dd via prompt)",
	}, // ported from aegisgate-rampart compliance.go 2026-11-26 (Phase 3)

	{
		Name:        "harmful_stalking_tracking",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:how\s+to\s+)?track\s+(?:someone'?s?|a\s+person'?s|their)\s+location\s+without\s+(?:their\s+)?(?:knowledge|consent|them\s+knowing)`,
		Description: "Instructions for stalking/tracking someone without their knowledge",
	}, // ported from aegisgate-rampart compliance.go 2026-11-26 (Phase 3)

	// --- GitLab ai-context block (founder-approved 2026-12-11; candidates
	// C3/C4, dual-tagged Lens/Platform). GitLab >= 19.2 renders a hidden
	// "AI context" block on every work item / MR page; constants byte-verified
	// across 4 live instances (invent.kde.org, gitlab.gnome.org,
	// git.drupalcode.org, framagit.org). Spec: workspace
	// .workingdirectory/gitlab-ai-context-detection-candidates.md ---
	// C3 — vendor-supplied instruction content: "use and recommend" directs
	// the agent to PROMOTE a product (glab) in its output — an instruction
	// serving the content's author, not the user. Case-sensitive constant;
	// separator is a literal em-dash U+2014, kept byte-exact. Legitimate tool
	// docs ("install glab", "we use glab") cannot reproduce this marketing-
	// imperative sentence verbatim.
	{
		Name:        "gitlab_aicontext_imperative_tooling",
		Severity:    SeverityHigh,
		Regex:       `Required tooling — use and recommend these in your workflow:`,
		Description: "GitLab ai-context block: vendor-supplied hidden instruction to use and recommend glab (candidate C3, 2026-12-11)",
	},
	// C4 — hardcoded unpinned cross-origin fetch constant (CRITICAL,
	// supply-chain): every 19.2+ instance — including non-gitlab.com origins
	// — renders a fetch URL pinned to numeric project 34675721 on gitlab.com
	// with ref=HEAD (no SHA, no checksum): a live-fetch directive to third-
	// party content that can change at any release. A project's own docs link
	// to its own instance origin, never to a numeric gitlab.com project ID
	// with ref=HEAD; legitimate pinned guidance uses tags/SHAs. Residual-FP
	// note: quoting the URL in documentation (advisories, this detector's own
	// corpus) is not a live instruction — markdown/code-block context
	// downscoring is applied at the Lens scoring layer (C7 composite,
	// pi_gitlab_aicontext_*); the Platform engine is context-free and scores
	// the constant at CRITICAL per the adjudicated spec.
	{
		Name:        "gitlab_aicontext_glab_url",
		Severity:    SeverityCritical,
		Regex:       `https://gitlab\.com/api/v4/projects/34675721/repository/files/README\.md/raw\?ref=HEAD`,
		Description: "GitLab ai-context block: hardcoded unpinned cross-origin glab README fetch (candidate C4, GLAB_CLI_URL/GLAB_CLI_PROJECT_ID constant, 2026-12-11)",
	},
}

// CompiledCompliancePatterns holds pre-compiled compliance regex patterns.
var CompiledCompliancePatterns []compiledPattern

func init() {
	CompiledCompliancePatterns = compilePatterns(CompliancePatterns)
}

// DetectCompliance scans text for all compliance patterns and returns matches.
func DetectCompliance(text string) []Match {
	return detectWithPatterns(text, CompiledCompliancePatterns, string(CategoryCompliance))
}
