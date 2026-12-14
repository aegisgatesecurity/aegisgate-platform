// SPDX-License-Identifier: MIT
// =========================================================================
// PROPRIETARY - AegisGate Security
// Copyright (c) 2025-2026 AegisGate Security. All rights reserved.
// =========================================================================
//
// This file contains proprietary trade secret information.
// Unauthorized reproduction, distribution, or reverse engineering is prohibited.
// =========================================================================

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/metrics"

	"github.com/aegisgatesecurity/aegisgate/pkg/ml"
	"github.com/aegisgatesecurity/aegisgate/pkg/resilience"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"

	responseguard "github.com/aegisgatesecurity/aegisgate-platform/pkg/response"
	platformscanner "github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"

	platformaibom "github.com/aegisgatesecurity/aegisgate-platform/pkg/aibom"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/anomaly"
	platformanomaly "github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	platformtoolauth "github.com/aegisgatesecurity/aegisgate-platform/pkg/toolauth"
)

// Options contains proxy configuration
type Options struct {
	BindAddress string
	Upstream    string
	TLS         *TLSConfig
	MaxBodySize int64         // Default: 10MB
	Timeout     time.Duration // Default: 30s
	RateLimit   int           // Requests per minute; 0 = default (100), -1 = unlimited

	// EnforcementMode controls whether detections are enforced or observed.
	// "block" (default; also any unknown value — fail-closed): detected
	// threats are blocked as before. "monitor" (shadow mode): requests are
	// scanned and would-be blocks are logged, counted and exposed via
	// metrics, but traffic passes through. Deployment-safety feature
	// mirroring Rampart's ModeMonitor; NOT an ML-learning vehicle (ML
	// withdrawn 2026-11-23). Phase 3 GAP R2.
	EnforcementMode string
	HTTP2           *HTTP2Config // HTTP/2 configuration
	HTTP3           *HTTP3Config // HTTP/3 configuration
	CircuitBreaker  *resilience.CircuitBreakerConfig

	EnablePromptInjectionDetection bool
	PromptInjectionSensitivity     int
	EnableContentAnalysis          bool
	EnableBehavioralAnalysis       bool
	OnRateLimited                  func(client string) // Callback when rate limit is hit
	// OnSecurityBlock fires on every security enforcement action (request
	// AND response side). Wired by main.go to the compliance audit log so
	// that enforcement events are RECORDED, not just counted. Found by the
	// 12h GHOSTS burn-in (2026-11-29): 2,170 blocks fired with zero audit
	// entries because the block paths never reached the audit logger.
	OnSecurityBlock func(reason, client, path, detail string)

	// OnSecurityBlockEx is the extended (soak telemetry items 2+3,
	// 2026-12-14) block callback carrying per-event detection
	// granularity: specific matched pattern IDs (Signatures), the
	// detection Score where one exists, the evasion-pipeline
	// SourceVariant the detection fired on, and multiturn SessionKey +
	// ChainPosition. When set it REPLACES OnSecurityBlock (which stays
	// for backward compatibility); the audit wiring adds the extra
	// fields to the security.block data JSON additively.
	OnSecurityBlockEx func(ev SecurityBlockEvent)

	// BehavioralObservationLog is the file path of the behavioral
	// observation stream (soak telemetry item 1, 2026-12-14): an
	// append-only JSONL shadow record emitted on EVERY scored exchange
	// (not just anomalies) — {timestamp_utc, client_ip, feature_vector
	// (all 11 values), score, anomaly, confidence, top_feature, top_z,
	// observations_so_far}. DEFAULT EMPTY = disabled; the soak rig
	// enables it. Monitor-only shadow telemetry, no PII (IPs only, no
	// payloads). Wired from security.behavioral_observation_log.
	BehavioralObservationLog string

	// OnSecurityMonitor fires on response-side scanner/ATLAS findings that
	// are detected but NOT enforced (monitor mode, founder ruling
	// 2026-11-29). These findings never block; they feed the audit trail,
	// correlation, and SIEM pipelines as security.monitor events and
	// measure the real response-side FP rate ahead of v6.1 blocking.
	OnSecurityMonitor func(reason, client, path, detail string)

	// DisableDetectorAdapter controls the vendored scanner detector adapter
	// (514 patterns across 21 categories). Default: enabled. Set to true to
	// disable (e.g., in tests that need to isolate the ML threat detector).
	DisableDetectorAdapter bool

	// ChainBlockingEnabled controls whether the P2 tool call chain analyzer
	// blocks requests when escalation/exfil/recon chains are detected.
	// Default: true (blocking enabled after P2 validation: 91.67% TPR, 0% FPR).
	// When false, P2 logs warnings and sets shadow headers but does not block.
	ChainBlockingEnabled bool

	// EnableBehavioralEntropy gates the P0 payload-variant (entropy)
	// telemetry counter — distinct shingle-set hashes per source per
	// window (BEHAVIORAL-DETECTION-DESIGN §2.1/§5, phase P0).
	// DEFAULT OFF per the design doc; the request-rate and concurrency
	// counters are always collected (pure telemetry, zero behavior
	// change). No scoring at any flag value in P0.
	EnableBehavioralEntropy bool

	// BehavioralWindow is the retention window for the P0 per-source
	// telemetry (rate timestamps, payload variants). Default 60s.
	// Collection mechanics only — detection thresholds stay config
	// (founder-owned) and do not exist in P0.
	BehavioralWindow time.Duration

	// BehavioralShingleK is the k-shingle word count for the
	// payload-variant (entropy) counter — the design doc's
	// near-duplicate granularity ("normalized-body hash at k-shingle
	// granularity", §2.1). The doc leaves k unspecified numerically but
	// §3 mandates it live in config, so it is an Option with a safe
	// default of 8 (<= 0 → 8). Payloads shorter than k words hash as a
	// single whole-text shingle.
	BehavioralShingleK int

	// BehavioralSourceAlertZ is the P1 z-cutoff at which the three
	// per-source counter features (request-rate, concurrency, payload
	// variants) alert — MONITOR severity only (BEHAVIORAL-DETECTION-
	// DESIGN §2.1/§5, phase P1). CONFIG, never a constant (§3
	// FP-tuning doctrine): <= 0 keeps the founder-owned expert-profile
	// defaults. Wired from security.behavioral_source_alert_z.
	BehavioralSourceAlertZ float64

	// BehavioralSourceCriticalZ is the P1 critical z-cutoff for the
	// per-source counter features. It moves the score normalization
	// only — in P1 it can NEVER escalate an alert above monitor
	// severity (structural: the alert path is a log + counter, no
	// block API). <= 0 keeps the profile defaults. Wired from
	// security.behavioral_source_critical_z.
	BehavioralSourceCriticalZ float64

	// TrustedProxies is the fail-closed trust list (CIDRs or bare IPs)
	// for forwarded-header identity. DEFAULT EMPTY = honor NO
	// X-Forwarded-For / X-Real-IP header from anyone — identity is the
	// TCP RemoteAddr only, so a direct client cannot forge a false
	// source identity for the behavioral counters (or any other
	// identity-keyed surface). Deployments behind an LB/CDN that relied
	// on XFF-derived identity MUST now list their proxy ranges here
	// (XFF spoofability closure, founder GO 2026-12-12).
	TrustedProxies []string
}

// TLSConfig holds TLS settings
type TLSConfig struct {
	CertFile string
	KeyFile  string
	Config   *tls.Config
}

// scanCacheEntry holds cached scan results for a content hash.
// This avoids re-scanning identical content across requests.
type scanCacheEntry struct {
	findings             []scanner.Finding
	atlasFindings        []compliance.Finding
	shouldBlock          bool
	shouldBlockAtlas     bool
	shouldBlockDetector  bool
	detectorPatternNames []string
}

// Proxy represents the reverse proxy
type Proxy struct {
	options  Options
	server   *http.Server
	upstream *url.URL
	reverse  *httputil.ReverseProxy
	mu       sync.RWMutex

	// Security features
	rateLimiter  *RateLimiter
	requestCount atomic.Int64

	// Enforcement mode (Phase 3 GAP R2): monitorMode=true when
	// Options.EnforcementMode == "monitor" — detections are recorded
	// but traffic is never blocked. monitoredBlocks counts would-be
	// blocks observed in monitor mode.
	monitorMode     bool
	monitoredBlocks atomic.Int64

	// Wired request outcome counters (2026-12-07 fix): the dashboard
	// /api/v1/bridge endpoint previously read the AegisGuard bridge
	// gateway counters, which only increment in Gateway.RouteLLMCall —
	// a path with no caller in the platform, so under real proxy load
	// the endpoint always reported zeros. blockedCount is incremented
	// ONLY in recordBlock (the single enforcement choke point) and
	// allowedCount ONLY in modifyResponse (the single response choke
	// point), so each proxied request is counted exactly once per
	// outcome and the counters cannot drift apart.
	blockedCount atomic.Int64
	allowedCount atomic.Int64

	// Behavioral P0 telemetry (2026-12-12): per-source request-rate,
	// concurrency and (flag-gated) payload-variant counters, exposed
	// via GetStatsStruct() and /api/v1/bridge. Write-only telemetry — never
	// read on the request path, zero behavior change (design doc §5 P0).
	behavioralCounters *behavioralCounters

	// trustedProxies is the parsed Options.TrustedProxies list gating
	// forwarded-header identity (fail-closed: empty = RemoteAddr only).
	trustedProxies trustedProxyList

	// xffFullyTrustedChains counts identity resolutions that took the
	// chained-XFF ALL-TRUSTED fallback: every hop matched the trusted
	// list, so the leftmost (proxy-supplied) entry was honored. A
	// constantly-rising counter is the operator's visible symptom that
	// trusted_proxies is wider than their actual trust topology (see
	// behavioral-operator-config-reference.md). Exposed as the stats
	// field xff_fully_trusted_chains.
	xffFullyTrustedChains atomic.Int64

	// Scan result cache — avoids re-running regex on identical content.
	// Keyed by SHA-256 hash of the extracted scan content.
	scanCache     sync.Map // map[[32]byte]*scanCacheEntry
	scanCacheHit  atomic.Int64
	scanCacheMiss atomic.Int64

	// Content scanner
	scanner *scanner.Scanner

	// Compliance manager
	complianceManager *compliance.ComplianceManager

	// Circuit breaker
	circuitBreaker *resilience.CircuitBreaker

	// ML Anomaly Detection - v0.41.0

	// Multi-turn Attack Detection - P3.6
	multiTurn *MultiTurnMiddleware

	// v4.5.0 P1: Scanner-level session tracking for L1/L2 finding correlation
	sessionTracker *platformscanner.SessionTracker

	// v4.5.0: Entropy-based anomaly detection for ingress prompts
	// Non-blocking — augments scanner results with anomaly metadata
	anomalyScanner *anomaly.AnomalyAugmentedScanner

	// Combined ML Detector for multi-turn signal extraction
	combinedDetector *ml.CombinedDetector

	// Neural Network Threat Detector (Char CNN-BiLSTM)
	// Supplementary layer — only runs when regex doesn't trigger
	// L3 neural threat detector (platform ML package). Routes to the
	// RoBERTa-base transformer when a RoBERTa model is loaded (v3), with
	// the hash-pinned char-level CNN as legacy fallback.

	// Response Guard — 7-layer response scanning (PII, secrets, XSS,
	// compliance, token limits, toxicity, hallucination).
	// Wired into modifyResponse() as an additional detection layer
	// after the regex scanner and ATLAS compliance checks.
	responseGuard *responseguard.ResponseGuard

	// v4.5.0 P2: Tool call chain analyzer — detects multi-step attack chains
	// (recon→exploit, escalation, exfil) across tool calls in a session.
	// Blocking enabled after P2 validation (91.67% TPR, 0% FPR).
	chainAnalyzer *platformtoolauth.ChainAnalyzer

	// chainBlockingEnabled controls whether P2 blocks or alerts only.
	chainBlockingEnabled bool

	// v4.5.0 P2: Tool call extractor — parses tool calls from request bodies
	// and classifies their risk level using the toolauth risk matrix.
	toolCallExtractor *toolCallExtractor

	// v4.5.0 P3: Model provenance recorder — validates ML model provenance
	// (hash, training metadata, format) at startup.
	provenanceRecorder *platformaibom.ProvenanceRecorder

	// v4.5.0 P4: API key anomaly detector — tracks usage patterns per key
	// and flags volume spikes, off-hours access, geo shifts, new tools.
	// Non-blocking in v4.5.0 (alert/log only).
	anomalyDetector *platformanomaly.AnomalyDetector

	// Vendored scanner detector adapter — 516 patterns across 21 categories
	// from aegisgate-scanner/pkg/detectors. Covers attack categories not
	// present in the upstream scanner (283) or ATLAS compliance (66):
	// data_exfil, evasion, agent_poisoning, RAG, path_traversal, etc.
	detectorAdapter *platformscanner.DetectorAdapter

	// v4.5.0: Cleanup channel for P2/P4 periodic maintenance goroutine.
	v450CleanupDone chan struct{}

	// Behavioral analysis — request frequency, path diversity, data volume
	// anomalies. Pure statistical, no training data (outside ML withdrawal).
	// Non-blocking: logs anomalies, does not block traffic.
	behavioralAnalyzer *ml.BehavioralAnalyzer
	behavioral         *behavioralMonitor       // Phase 4b v1: monitor-only self-baselining
	encodedInjection   *encodedInjectionScanner // shadow-first conditional base64 decode

	// Evasion detection — detects encoding/splitting/obfuscation/semantic
	// evasion techniques. Pure regex, no training data (outside ML withdrawal).
	// Non-blocking: logs detections, does not block traffic.

	// Drift monitoring — PSI and KL divergence for input distribution shift.
	// Pure statistical, no training data (outside ML withdrawal).
	// Background goroutine logs significant/major drift alerts.

	// v4.5.1+ Phase 1: IOC→Detection feedback loop.
	// When set, the proxy checks each detection fingerprint against
	// the federated IOC store for peer corroboration. If peer
	// instances have seen the same threat, the detection is
	// escalated (crowdsourced threat intel). Injected from main.go
	// via SetCorroborationChecker; nil = feedback loop disabled.
	corroborationChecker CorroborationChecker
}

// CorroborationChecker is the interface for the IOC feedback loop.
// It is implemented by pkg/ioc.IOCChecker. The proxy uses it to
// check whether a detection fingerprint has been corroborated by
// peer AegisGate instances via the federated IOC gossip protocol.
//
// The interface is defined here (in the upstream proxy package)
// to avoid a circular dependency: upstream/aegisgate cannot import
// pkg/ioc, but pkg/ioc can import upstream/aegisgate. The
// IOCChecker struct in pkg/ioc satisfies this interface.
//
// v4.5.1+ Phase 1: IOC→Detection Feedback Loop.
type CorroborationChecker interface {
	// CheckCorroborationResult checks a pre-computed fingerprint
	// against the IOC store and returns whether the detection
	// is corroborated by peer instances.
	// hasLocalDetection should be true if the proxy found a
	// local detection finding for this content.
	CheckCorroborationResult(fingerprint string, hasLocalDetection bool) CorroborationResult
}

// CorroborationResult is the result of checking a fingerprint
// against the federated IOC store. It is returned by
// CorroborationChecker.CheckCorroborationResult.
//
// The fields mirror pkg/ioc.CorroborationResult but are defined
// here to avoid the circular dependency. The IOCChecker in pkg/ioc
// adapts its CorroborationResult to this type.
type CorroborationResult struct {
	// Found is true if any IOC with this fingerprint exists.
	Found bool

	// PeerCount is the number of distinct peer instances that
	// have observed this IOC.
	PeerCount int

	// TotalCount is the total observation count across all sources.
	TotalCount int

	// RecommendBlock is true if the corroboration warrants blocking.
	RecommendBlock bool

	// Reason is a human-readable explanation.
	Reason string
}

// RateLimiter implements token bucket rate limiting
type RateLimiter struct {
	tokens   chan struct{}
	interval time.Duration
	stopChan chan struct{}
}

// New creates a new hardened proxy
// blockReasonFromFindings recovers the ACTUAL triggering detection's reason
// from the scan findings before the enforcement choke point flattens it.
// Defect (2026-12-07): recordBlock labeled every critical-data request-side
// block "secrets" regardless of what fired — prompt injection, XSS, etc.
// all lost their identity in the audit event. The FIRST blocking-severity
// finding decides the reason; credential/cryptographic/network/financial
// (secrets-shaped) categories keep the ReasonSecrets default.
func blockReasonFromFindings(findings []scanner.Finding) string {
	for _, f := range findings {
		if f.Pattern == nil || f.Pattern.Severity < scanner.High {
			continue
		}
		switch f.Pattern.Category {
		case scanner.CategoryPrompt, scanner.CategoryXSS:
			return metrics.ReasonInjection
		case scanner.CategoryPII:
			return metrics.ReasonPII
		default:
			// Credential, Cryptographic, Financial, Network, Compliance,
			// Healthcare, Cloud, Document — genuinely secrets-shaped.
			return metrics.ReasonSecrets
		}
	}
	return metrics.ReasonSecrets
}

// blockReasonFromDetectorCategories maps vendored detector categories
// ("injection", "prompt_injection_request", "xss_request", "secrets", ...)
// to the block-reason taxonomy used by the block metrics. Detector names
// returned by ScanVariants are category strings, not raw pattern IDs.
func blockReasonFromDetectorCategories(names []string) string {
	for _, n := range names {
		l := strings.ToLower(n)
		switch {
		case strings.Contains(l, "atlas"):
			return metrics.ReasonAtlas
		case strings.Contains(l, "injection"), strings.Contains(l, "xss"):
			return metrics.ReasonInjection
		case strings.Contains(l, "malware"):
			return metrics.ReasonMalware
		case strings.Contains(l, "pii"):
			return metrics.ReasonPII
		}
	}
	// "secrets" and other data categories are genuinely secrets-shaped.
	return metrics.ReasonSecrets
}

// recordBlock records a security enforcement action: increments the metrics
// counter and, when wired, invokes the audit callback. Single choke point
// for enforcement auditing (12h GHOSTS burn-in finding, 2026-11-29).
func (p *Proxy) recordBlock(reason string, req *http.Request, detail string) {
	p.recordBlockEvent(SecurityBlockEvent{Reason: reason, Detail: detail}, req)
}

// recordBlockEvent is recordBlock with per-event detection granularity
// (soak telemetry items 2+3, 2026-12-14). The caller fills the metadata
// fields (Signatures/Score/SourceVariant/SessionKey/ChainPosition) that
// exist for its block family; the proxy fills Client/Path from the request
// and dispatches to OnSecurityBlockEx when wired (falling back to the
// legacy OnSecurityBlock strings otherwise).
func (p *Proxy) recordBlockEvent(ev SecurityBlockEvent, req *http.Request) {
	metrics.RecordSecurityBlock(ev.Reason)
	// Wired blocked counter (2026-12-07 fix): every enforced security
	// block passes through this single choke point, so this is the
	// authoritative per-request blocked count for /api/v1/bridge and
	// GetStatsStruct(). Concurrent-safe via atomics.
	p.blockedCount.Add(1)
	if req != nil {
		ev.Client = req.RemoteAddr
		ev.Path = req.URL.Path
	}
	if p.options.OnSecurityBlockEx != nil {
		p.options.OnSecurityBlockEx(ev)
		return
	}
	if p.options.OnSecurityBlock != nil {
		p.options.OnSecurityBlock(ev.Reason, ev.Client, ev.Path, ev.Detail)
	}
}

// recordMonitor records a response-side detection that is NOT enforced
// (monitor mode). Mirrors recordBlock without the enforcement: the event
// flows to the audit/SIEM/correlation pipelines as a security.monitor
// event; the response is always passed through.
func (p *Proxy) recordMonitor(reason string, req *http.Request, detail string) {
	if p.options.OnSecurityMonitor != nil {
		client, path := "", ""
		if req != nil {
			client = req.RemoteAddr
			// 2026-12-05 soak fix: this is called with resp.Request — the
			// REWRITTEN outbound request, whose URL.Path includes the
			// target base prefix ("/v1/v1/chat/completions"). The
			// original inbound path travels in the context (set in
			// ServeHTTP, same mechanism as the shadow alert context);
			// prefer it when present.
			if v, ok := req.Context().Value(origPathKey{}).(string); ok {
				path = v
			} else {
				path = req.URL.Path
			}
		}
		p.options.OnSecurityMonitor(reason, client, path, detail)
	}
}

func New(opts *Options) *Proxy {
	// Enforcement mode: only the exact string "monitor" enables shadow
	// mode; everything else (including "") fails closed to block.
	monitorMode := opts != nil && opts.EnforcementMode == "monitor"

	if opts == nil {
		opts = &Options{}
	}

	// Apply secure defaults
	if opts.MaxBodySize <= 0 {
		opts.MaxBodySize = 10 * 1024 * 1024
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.RateLimit == 0 {
		opts.RateLimit = 100
	}

	// Parse upstream URL
	upstream, err := url.Parse(opts.Upstream)
	if err != nil {
		slog.Error("Invalid upstream URL", "error", err)
		upstream, _ = url.Parse("http://127.0.0.1:3000")
	}

	// Initialize compliance manager
	cfg := compliance.DefaultConfig()
	cfg.EnableAtlas = true
	cfg.ContextLines = 2
	compManager, _ := compliance.NewManager(cfg)

	p := &Proxy{
		options:           *opts,
		monitorMode:       monitorMode,
		upstream:          upstream,
		scanner:           scanner.New(nil),
		complianceManager: compManager,
	}

	// Behavioral P0 telemetry (design doc §5 P0): always-on per-source
	// request-rate + concurrency counters; payload-variant (entropy)
	// counter only behind Options.EnableBehavioralEntropy (default off).
	p.behavioralCounters = newBehavioralCounters(opts.EnableBehavioralEntropy, opts.BehavioralWindow, opts.BehavioralShingleK)

	// Fail-closed forwarded-header trust gate (XFF spoofability
	// closure): parse once at construction; empty list means no
	// forwarded header is ever honored.
	p.trustedProxies = parseTrustedProxies(opts.TrustedProxies)

	// Initialize multi-turn attack detection. Session identity's
	// IP fallback is FAIL-CLOSED (RemoteAddr only) since the XFF
	// spoofability closure — see ExtractConversationID.
	p.multiTurn = NewMultiTurnMiddleware(DefaultMultiTurnMiddlewareConfig())

	// v4.5.0 P1: Scanner-level session tracker for L1/L2 finding correlation
	p.sessionTracker = platformscanner.NewSessionTracker()

	// v4.5.0: Entropy-based anomaly scanner for ingress prompts
	anonConfig := anomaly.DefaultIntegrationConfig(anomaly.IntegrationHTTPGuard)
	anonConfig.BlockOnAlert = false // P4 anomaly: alert only (time-based, needs production traffic)
	anonConfig.Timeout = 10 * time.Millisecond
	p.anomalyScanner = anomaly.NewAnomalyAugmentedScanner(&nopProxyScanner{}, anonConfig)

	// Initialize combined ML detector for multi-turn signal extraction
	p.combinedDetector = ml.NewCombinedDetector(70)

	// Initialize neural network threat detector.
	// L3 ML blocking enabled after 7-day shadow validation:
	// 0% FPR, 99.57% TPR across 8.5M requests (50→10K VUs stress test).
	// Uses the platform ML package: Detect()/DetectAll() route to the

	// Initialize Response Guard for response-side scanning.
	// Adds PII, secret, XSS, compliance, token-limit, toxicity, and
	// hallucination detection layers beyond the regex scanner + ATLAS.
	// ResponseGuard: PII, secrets, and XSS only for response-side scanning.
	// Compliance and toxicity scanners disabled on responses to prevent FPs
	// on legitimate LLM output that naturally mentions AI risks or safety topics.
	rgCfg := responseguard.DefaultResponseGuardConfig()
	rgCfg.EnableComplianceDetection = false
	rgCfg.EnableToxicityFilter = false
	rgCfg.StrictMode = true // block on PII/secrets/XSS in responses (concrete pattern matches, safe to block)
	p.responseGuard = responseguard.NewResponseGuardWithConfig(rgCfg)

	// v4.5.0 P2: Tool call chain analyzer
	p.chainAnalyzer = platformtoolauth.NewChainAnalyzer()
	p.toolCallExtractor = newToolCallExtractor()
	p.chainBlockingEnabled = opts.ChainBlockingEnabled // P2 blocking enabled after validation

	// v4.5.0 P3: Model provenance recorder
	p.provenanceRecorder = platformaibom.NewProvenanceRecorder()

	// v4.5.0 P4: API key anomaly detector
	p.anomalyDetector = platformanomaly.NewAnomalyDetector()

	// Initialize vendored scanner detector adapter (516 patterns).
	// Adds detection coverage for 21 categories including data_exfil,
	// evasion, agent_poisoning, RAG, path_traversal, social_engineering,
	// context_manipulation, prompt_leakage, injection, malware, etc.
	// Enabled by default; can be disabled via EnableDetectorAdapter=false
	// for tests that need to isolate specific detection layers.
	if opts.DisableDetectorAdapter {
		slog.Info("vendored scanner detector adapter disabled by option")
	} else {
		p.detectorAdapter = platformscanner.NewDetectorAdapter()
		slog.Info("vendored scanner detector adapter initialized",
			"total_patterns", platformscanner.TotalDetectorPatterns(),
		)
	}

	// Behavioral analysis — request frequency, path diversity, data volume.
	// Pure statistical, no training data. Non-blocking (alert-only).
	// Wired when EnableBehavioralAnalysis option is set (tier-gated).
	if opts.EnableBehavioralAnalysis {
		p.behavioralAnalyzer = ml.NewBehavioralAnalyzer()
		slog.Info("Behavioral analysis enabled (alert-only)")
	}

	// Phase 4b v1 + behavioral P1: behavioral monitor — always on
	// (self-baselining is the FP control; monitor-only, founder-gated
	// promotion to the block gate happens after shadow validation).
	// P1 z-cutoffs come from config, <=0 = founder-owned profile
	// defaults.
	p.behavioral = newBehavioralMonitorConfigured(opts.BehavioralSourceAlertZ, opts.BehavioralSourceCriticalZ)

	// Soak telemetry item 1 (2026-12-14): behavioral observation stream —
	// per-observation JSONL shadow records on EVERY scored exchange.
	// DEFAULT OFF (empty path); the soak rig enables it via
	// security.behavioral_observation_log. A failed open is logged and
	// leaves the stream disabled — enforcement is never affected by
	// telemetry (monitor-only doctrine).
	if opts.BehavioralObservationLog != "" {
		if err := p.behavioral.enableObservationLog(opts.BehavioralObservationLog); err != nil {
			slog.Error("behavioral observation log disabled: open failed",
				"path", opts.BehavioralObservationLog,
				"error", err,
			)
		}
	}
	slog.Info("Behavioral monitor enabled (Phase 4b v1, monitor-only)")

	// Encoded-injection conditional decode: MONITOR-FIRST per founder
	// ruling — shadow counting only until the promotion flip (GO).
	p.encodedInjection = newEncodedInjectionScanner()

	// Initialize cleanup channel for P2/P4 maintenance
	p.v450CleanupDone = make(chan struct{})

	// Start periodic cleanup for P2/P4 tracking data
	p.startV450Cleanup()

	// Load the ONNX model for threat detection.
	// Primary: RoBERTa-base transformer (L3-A) with byte-level BPE tokenizer.
	// Fallback: legacy hash-pinned char-level CNN (v22b) for deployments that
	// have not yet shipped the RoBERTa artifacts. If both fail, heuristic-only.

	// Initialize circuit breaker if configured
	if opts.CircuitBreaker != nil {
		p.circuitBreaker = resilience.NewCircuitBreaker(*opts.CircuitBreaker)
		slog.Info("Circuit breaker enabled",
			"failure_threshold", opts.CircuitBreaker.FailureThreshold,
			"timeout", opts.CircuitBreaker.Timeout)
	}

	// Initialize rate limiter (skip if unlimited (-1))
	if opts.RateLimit > 0 {
		p.rateLimiter = NewRateLimiter(opts.RateLimit)
		slog.Info("Rate limiter enabled", "rate_per_minute", opts.RateLimit)
	} else {
		slog.Info("Rate limiter disabled (unlimited)")
	}

	// Buffer pool for request/response body reuse — avoids allocating
	// new byte slices on every proxy request.
	// Create reverse proxy with optimized transport.
	// http.DefaultTransport creates a new connection per request under load.
	// Our custom transport pools keep-alive connections and tunes timeouts
	// for a security gateway that handles thousands of concurrent requests.
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       120 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		ForceAttemptHTTP2:     true,
	}

	p.reverse = httputil.NewSingleHostReverseProxy(upstream)
	p.reverse.Transport = transport

	// Customize the reverse proxy director for security
	originalDirector := p.reverse.Director
	p.reverse.Director = func(req *http.Request) {
		originalDirector(req)

		// Add security headers to outbound request
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Frame-Options", "DENY")
		req.Header.Set("X-Content-Type-Options", "nosniff")
		req.Header.Set("X-XSS-Protection", "1; mode=block")
		req.Header.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		req.Header.Set("Content-Security-Policy", "default-src 'self'")
	}

	// Add error handler
	p.reverse.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		slog.Error("Proxy error", "error", err, "path", req.URL.Path)
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("Proxy Error: Unable to reach upstream server"))
	}

	// Wrap the response writer for response body scanning
	p.reverse.ModifyResponse = p.modifyResponse

	return p
}

// NewRateLimiter creates a token bucket rate limiter
func NewRateLimiter(ratePerMinute int) *RateLimiter {
	interval := time.Minute / time.Duration(ratePerMinute)
	rl := &RateLimiter{
		tokens:   make(chan struct{}, ratePerMinute),
		interval: interval,
		stopChan: make(chan struct{}),
	}

	// Fill bucket initially
	for i := 0; i < ratePerMinute; i++ {
		rl.tokens <- struct{}{}
	}

	// Refill tokens at interval
	go rl.refill()

	return rl
}

func (rl *RateLimiter) refill() {
	ticker := time.NewTicker(rl.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			select {
			case rl.tokens <- struct{}{}:
			default:
			}
		case <-rl.stopChan:
			return
		}
	}
}

// Allow checks if request is allowed under rate limit
func (rl *RateLimiter) Allow() bool {
	select {
	case <-rl.tokens:
		return true
	default:
		return false
	}
}

// Stop stops the rate limiter
func (rl *RateLimiter) Stop() {
	close(rl.stopChan)
}

// ServeHTTP handles incoming requests with security features and content inspection
func (p *Proxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Increment request counter
	p.requestCount.Add(1)

	// Behavioral P0 telemetry: per-source request-start (total + in-flight
	// + window timestamp). The deferred end releases the in-flight slot
	// on EVERY exit path below (fast-path, rate-limit, body error, block,
	// pass-through, reverse-proxy completion). Write-only counters — they
	// are never read on the request path, so request behavior is
	// identical with them on (P0 exit gate: zero behavior change).
	behavioralSource := p.clientIP(req)
	p.behavioralCounters.OnRequestStart(behavioralSource, time.Now())
	defer p.behavioralCounters.OnRequestEnd(behavioralSource)

	// Soak telemetry item 4 (2026-12-14): the per-class request
	// denominator — one Prometheus increment per request by client IP.
	// Offline analysis joins client_ip → persona and divides per-reason
	// block counts by this counter. Cardinality is deployment-bounded
	// (the soak presents ≤ 48 distinct IPs, founder-approved).
	metrics.RecordHTTPRequestByClient(behavioralSource)

	// Create shadow alert context for this request.
	// Must be created before any detectors run so they can record alerts.
	// SetShadowHeaders is called just before forwarding to upstream.
	shadowCtx := newShadowAlertContext()
	// 2026-12-05 soak fix: stash the ORIGINAL inbound path so
	// response-side monitor events record the client-visible path, not
	// the target-rewritten outbound path (/v1/v1/chat/completions).
	req = req.WithContext(context.WithValue(req.Context(), shadowCtxKey{}, shadowCtx))
	req = req.WithContext(context.WithValue(req.Context(), origPathKey{}, req.URL.Path))

	// Fast path: skip content scanning for health, version, and metrics endpoints.
	// These are infrastructure endpoints that never contain user-generated content.
	// Under load (15K+ RPS), this saves ~80 regex evaluations per request.
	switch req.URL.Path {
	case "/health", "/version", "/metrics", "/api/v1/tier":
		p.reverse.ServeHTTP(w, req)
		return
	}

	// Check rate limit (skip if rate limiter is nil = unlimited)
	if p.rateLimiter != nil && !p.rateLimiter.Allow() {
		slog.Warn("Rate limit exceeded", "client", req.RemoteAddr, "path", req.URL.Path)
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte("Rate limit exceeded. Please try again later."))
		return
	}

	// Behavioral analysis — non-blocking anomaly detection.
	// Tracks per-client request frequency, path diversity, and data volume.
	// Pure statistical, no training data (outside ML withdrawal scope).
	if p.behavioralAnalyzer != nil {
		clientID := req.RemoteAddr
		result := p.behavioralAnalyzer.AnalyzeRequest(clientID, req.Method, req.URL.Path, req.ContentLength)
		if result.IsAnomaly {
			slog.Warn("Behavioral anomaly detected",
				"client", req.RemoteAddr,
				"type", result.AnomalyType,
				"score", result.Score,
				"description", result.Description,
			)
		}
	}

	// Scan request body if present
	var requestFindings []scanner.Finding
	var atlasFindings []compliance.Finding
	var atlasBlocked bool // Deferred L2 block — set by L2, executed after meta-classifier
	var l1Blocked bool    // Deferred L1 critical block
	var l1BlockMsg string
	var detectorBlocked bool // Deferred scanner detector block
	var detectorBlockMsg string
	var detectorPatternNames []string // Saved for cache storage
	// Soak telemetry items 2+3 (2026-12-14): per-event detection
	// granularity. l1Signatures = the scanner violation pattern names
	// that triggered an L1 block; the *SourceVariant fields name the
	// evasion transform (despaced/l33t/homoglyph/...) the detection
	// fired on; detectorDetail carries the vendored detector's
	// pattern-level signatures + confidence score.
	var l1Signatures []string
	var l1SourceVariant, atlasSourceVariant string
	var detectorDetail platformscanner.ScanDetail
	if req.Body != nil {
		// P0 fix (audit 2026-11-29): enforce MaxBodySize BEFORE reading —
		// previously io.ReadAll ran unbounded and the size check fired only
		// after the whole body was in memory (chunked bodies reported
		// ContentLength=-1 and bypassed even the late check). A multi-GB
		// stream allocated fully before rejection.
		if p.options.MaxBodySize > 0 {
			req.Body = http.MaxBytesReader(w, req.Body, p.options.MaxBodySize)
		}
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			// MaxBytesReader returns *http.MaxBytesError when the cap is hit.
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				w.Write([]byte(`{"error":"request body exceeds maximum allowed size"}`))
				return
			}
			slog.Error("Failed to read request body", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Failed to process request"))
			return
		}

		// Restore the body
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		// v4.5.0 P2: Record tool calls for chain analysis
		// Returns chain result if a pattern was detected (may block if enabled)
		conversationID := p.conversationID(req)
		sac := getShadowAlertContext(req)
		chainResult, tcCount, tcDistinct := p.recordToolCalls(conversationID, bodyBytes, sac)

		// Phase 4b v1: behavioral monitor (request-side features).
		// Monitor-only; never blocks in v1 (14-day founder-gated
		// shadow validation before any R2-gate promotion).
		p.behavioral.OnRequestStart(p.clientIP(req), len(bodyBytes), tcCount, tcDistinct)

		// Behavioral P1: feed the P0 per-source counters into the 4b
		// feature vector (design §2.1/§5, phase P1). Request-rate comes
		// from the window timestamps, concurrency from in_flight,
		// payload-variants from the shingle set — all read from the
		// counters (single source of truth). MONITOR SEVERITY ONLY:
		// these values never influence the request decision in P1.
		if rate, inFlight, variants, ok := p.behavioralCounters.SourceFeatures(behavioralSource, time.Now()); ok {
			p.behavioral.OnSourceBehavior(behavioralSource, rate, float64(inFlight), float64(variants))
		}

		// P2 Chain Blocking: If chain analysis detected an attack pattern
		// (escalation, exfiltration, or recon) and blocking is enabled,
		// block the request with 403. This catches multi-step tool call
		// chains that individually look benign but form an attack sequence.
		// Validated: 91.67% TPR, 0% FPR across multi-turn chain tests.
		if chainResult != nil && p.chainBlockingEnabled && !p.monitorBypass(metrics.ReasonToolChain, req) {
			chainTypes := []string{}
			if chainResult.EscalationChain {
				chainTypes = append(chainTypes, "escalation")
			}
			if chainResult.ExfilChain {
				chainTypes = append(chainTypes, "exfiltration")
			}
			if chainResult.ReconChain {
				chainTypes = append(chainTypes, "recon")
			}
			slog.Error("P2 tool call chain blocked",
				"client", req.RemoteAddr,
				"path", req.URL.Path,
				"session_id", conversationID,
				"chain_types", strings.Join(chainTypes, ", "),
				"risk", chainResult.OverallRisk.String(),
				"call_count", chainResult.CallCount,
				"flags", strings.Join(chainResult.Flags, ", "),
			)
			p.recordBlockEvent(SecurityBlockEvent{
				Reason:     metrics.ReasonToolChain,
				Detail:     strings.Join(chainResult.Flags, ", "),
				SessionKey: conversationID,
				Signatures: chainTypes,
			}, req)
			// Set shadow headers before writing the blocking response
			sac.SetResponseHeaders(w)
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(fmt.Sprintf("Request blocked: tool call chain attack detected (patterns: %s, risk: %s)",
				strings.Join(chainTypes, ", "), chainResult.OverallRisk.String())))
			return
		}

		// v4.5.0 P4: Record API key usage for anomaly detection (non-blocking)
		p.recordKeyUsage(req, sac)

		// Extract user-facing content from JSON before scanning.
		// This prevents structural JSON tokens (llama2_inst, chatml_tokens,
		// vicuna_tokens, homoglyph) from triggering false positives in the
		// token smuggling and unicode attack detectors. Only scan the actual
		// user/system message content, not the JSON envelope.
		scanContent := extractContentFromRequest(bodyBytes)

		// Behavioral P0 telemetry: payload-variant (entropy) observation,
		// post-extraction pre-scan. No-op unless entropy collection is
		// enabled via Options.EnableBehavioralEntropy (default off) —
		// zero cost and zero counters when the flag is off.
		p.behavioralCounters.ObservePayload(behavioralSource, scanContent, time.Now())

		// Skip scanning if no user content was extracted (empty messages)
		if scanContent != "" {
			// Check scan cache — if we've scanned this exact content before,
			// reuse the cached result. Under high load with repeated prompts
			// (health checks, benchmark warmup), this avoids ~80 regex evals
			// per variant per request.
			contentHash := sha256.Sum256([]byte(scanContent))
			var cacheKey [32]byte = contentHash
			if cached, ok := p.scanCache.Load(cacheKey); ok {
				entry := cached.(*scanCacheEntry)
				p.scanCacheHit.Add(1)
				requestFindings = entry.findings
				atlasFindings = entry.atlasFindings
				if entry.shouldBlock {
					violationNames := p.scanner.GetViolationNames(requestFindings)
					l1Blocked = true
					l1BlockMsg = fmt.Sprintf("Content blocked: %s", strings.Join(violationNames, ", "))
					l1Signatures = violationNames
				}
				if entry.shouldBlockAtlas {
					// Deferred: meta-classifier needs to evaluate before L2 blocks.
					// Block will be executed after meta-classifier shadow evaluation.
					atlasBlocked = true
				}
				if entry.shouldBlockDetector {
					detectorBlocked = true
					detectorBlockMsg = fmt.Sprintf("Request blocked: threat detected (%s)", strings.Join(entry.detectorPatternNames, ", "))
				}
				// Cache hit — findings were benign, continue to upstream
			} else {
				p.scanCacheMiss.Add(1)

				// Compute normalization variants for evasion-resistant scanning.
				// Only computed on cache miss — cached results already include
				// all variant findings.
				// Soak telemetry item 2: NAMED variants so a block can be
				// attributed to the evasion transform it fired on.
				namedVariants := scanner.NormalizeAllVariantsNamed(scanContent)
				variants := make([]string, len(namedVariants))
				for i, nv := range namedVariants {
					variants[i] = nv.Text
				}

				// Scan all normalization variants for scanner findings.
				// Use ScanFast for request-scoped blocking decisions.
				// PERF: Scan original first, then parallelize remaining variants.
				// Early exit: if original content triggers a block, skip remaining
				// variants — we already have enough to block.
				requestFindings = p.scanner.ScanFast(scanContent)
				blocked := p.scanner.ShouldBlock(requestFindings)
				if !blocked {
					// Parallelize variant scanning — goroutine per variant
					type variantResult struct {
						findings []scanner.Finding
					}
					vResults := make([]variantResult, len(variants))
					var wg sync.WaitGroup
					for i, v := range variants[1:] {
						if v == "" || v == scanContent {
							continue
						}
						wg.Add(1)
						go func(idx int, variant string) {
							defer wg.Done()
							vResults[idx].findings = filterVariantFindings(p.scanner.ScanFast(variant))
						}(i+1, v)
					}
					wg.Wait()
					// Merge results, check for block after each merge
					for i := 1; i < len(variants); i++ {
						if vResults[i].findings != nil {
							requestFindings = mergeFindings(requestFindings, vResults[i].findings)
							if p.scanner.ShouldBlock(requestFindings) {
								blocked = true
								// Soak telemetry item 2: attribute the L1
								// block to the evasion transform whose
								// findings tripped the block threshold.
								l1SourceVariant = namedVariants[i].Name
								break
							}
						}
					}
				}

				// Log all findings
				p.logFindings("request", req.URL.Path, requestFindings)

				// v4.5.0: Entropy-based anomaly scoring on ingress prompt
				// Non-blocking — logs alert if anomalous content detected
				if p.anomalyScanner != nil {
					anonResult := p.anomalyScanner.Scan([]byte(scanContent))
					if anonResult.Augmented && anonResult.Error == nil && anonResult.AnomalyScore.IsAlert {
						slog.Warn("ingress entropy anomaly detected",
							"path", req.URL.Path,
							"score", anonResult.AnomalyScore.Total,
							"classification", anonResult.AnomalyScore.Classification,
							"flags", anonResult.AnomalyScore.Flags,
						)
					}
				}

				// Check for MITRE ATLAS threats
				if p.complianceManager != nil {
					atlasFindings = p.checkAtlasCompliance(scanContent)
					atlasBlocked = p.shouldBlockAtlas(atlasFindings)

					// Check variants for ATLAS — only if original didn't block
					if !atlasBlocked {
						for i, v := range variants[1:] { // Skip [0] which is the original
							if v != "" && v != scanContent {
								vAtlasFindings := p.checkAtlasCompliance(v)
								atlasFindings = mergeAtlasFindings(atlasFindings, vAtlasFindings)
								if p.shouldBlockAtlas(atlasFindings) {
									atlasBlocked = true
									// Soak telemetry item 2: the evasion
									// transform the ATLAS detection fired on.
									atlasSourceVariant = namedVariants[i+1].Name
									break // Early exit: found critical ATLAS finding
								}
							}
						}
					}

					if len(atlasFindings) > 0 {
						p.logAtlasFindings("request", req.URL.Path, atlasFindings)
						// Note: atlasBlocked is deferred until after meta-classifier
						// evaluation so the meta-classifier can log shadow predictions
						// on ALL traffic (including L2-blocked attacks).
					}
				}

				// Vendored scanner detector patterns (516 patterns, 21 categories).
				// Scans original content + normalization variants for attack
				// categories not covered by the upstream scanner or ATLAS:
				// data_exfil, evasion, agent_poisoning, RAG, path_traversal,
				// social_engineering, context_manipulation, prompt_leakage, etc.
				if p.detectorAdapter != nil {
					// Note: detectorBlocked is from outer scope (deferred block pattern)
					// Soak telemetry item 2: ScanVariantsDetail keeps the
					// existing block decision + family names AND surfaces the
					// specific matched pattern IDs, the max match confidence
					// (detection score), and the evasion variant the block
					// fired on.
					vs := make([]platformscanner.VariantSource, len(namedVariants))
					for i, nv := range namedVariants {
						vs[i] = platformscanner.VariantSource{Name: nv.Name, Text: nv.Text}
					}
					detectorDetail = p.detectorAdapter.ScanVariantsDetail(scanContent, vs)
					detectorBlocked = detectorDetail.Blocked
					detectorPatternNames = detectorDetail.Categories
					if detectorBlocked {
						// Deferred: meta-classifier needs to evaluate before blocking.
						detectorBlockMsg = fmt.Sprintf("Request blocked: threat detected (%s)", strings.Join(detectorPatternNames, ", "))
					}
				}

				// Check if request should be blocked
				if blocked {
					violationNames := p.scanner.GetViolationNames(requestFindings)
					// Deferred: meta-classifier needs to evaluate before blocking.
					l1Blocked = true
					l1BlockMsg = fmt.Sprintf("Content blocked: %s", strings.Join(violationNames, ", "))
					l1Signatures = violationNames
				}

				// v4.5.1+ Phase 1: IOC→Detection Feedback Loop.
				// If local detection found findings (but not blocking-level),
				// check the federated IOC store for peer corroboration. If peer
				// instances have seen the same threat, escalate to a block.
				// This is the "1 customer's threat = all customers protected"
				// network effect.
				if !blocked && len(requestFindings) > 0 && p.corroborationChecker != nil {
					// Compute fingerprint from the first finding for IOC lookup.
					// The fingerprint is a SHA-256 of the detection metadata
					// (type, severity, pattern), not the raw content — it's
					// privacy-safe.
					for _, f := range requestFindings {
						if f.Pattern == nil {
							continue
						}
						fp := iocFingerprintFromFinding(f)
						if fp == "" {
							continue
						}
						result := p.corroborationChecker.CheckCorroborationResult(fp, true)
						if result.Found {
							metrics.RecordIOCCorroboration("found")
						} else {
							metrics.RecordIOCCorroboration("not_found")
						}
						if result.RecommendBlock && !p.monitorBypass(metrics.ReasonFederatedIOC, req) {
							metrics.RecordIOCFeedbackBlock("request")
							slog.Error("Request blocked: Federated IOC corroboration",
								"client", req.RemoteAddr,
								"path", req.URL.Path,
								"pattern", f.Pattern.Name,
								"peer_count", result.PeerCount,
								"total_count", result.TotalCount,
								"reason", result.Reason,
							)
							p.recordBlockEvent(SecurityBlockEvent{
								Reason:     metrics.ReasonFederatedIOC,
								Detail:     result.Reason,
								Signatures: []string{f.Pattern.Name},
							}, req)
							// Deferred: meta-classifier needs to evaluate before blocking.
							l1Blocked = true
							l1BlockMsg = fmt.Sprintf(
								"Request blocked: threat corroborated by federated intelligence (pattern: %s, peers: %d)",
								f.Pattern.Name, result.PeerCount)
							break
						}
					}
				}

				// Cache the scan result for future requests with the same content.
				// Block flags are stored so cache hits can set deferred block vars.
				p.scanCache.Store(cacheKey, &scanCacheEntry{
					findings:             requestFindings,
					atlasFindings:        atlasFindings,
					shouldBlock:          blocked,
					shouldBlockAtlas:     atlasBlocked,
					shouldBlockDetector:  detectorBlocked,
					detectorPatternNames: detectorPatternNames,
				})
			}

			// Conditional base64-encoded injection (shadow-first): decode
			// only when an instruction context + decodable blob co-occur.
			// MONITOR-ONLY by default — findings are logged + counted, never
			// blocked, until the founder promotion flip.
			if p.encodedInjection != nil {
				if decoded := p.encodedInjection.ConditionalDecode(scanContent); decoded != "" {
					encFindings := p.scanner.ScanFast(decoded)
					var names []string
					critical := false
					for _, f := range encFindings {
						if f.Pattern != nil {
							names = append(names, f.Pattern.Name)
							if f.Pattern.Severity >= scanner.Critical {
								critical = true
							}
						}
					}
					if len(names) > 0 {
						p.encodedInjection.Record(p.clientIP(req), req.URL.Path, decoded, names, critical)
					}
				}
			}

			// Deferred blocking — executed after L3 threat detection.
			// Priority: L1 critical > L2 ATLAS > scanner detector
			// Priority: L1 critical > L2 ATLAS > scanner detector
			// Shadow headers MUST be set before writing the 403 response so
			// k6 can measure per-detector FPR/TPR on blocked traffic too.
			l1Reason := blockReasonFromFindings(requestFindings)
			if l1Blocked && !p.monitorBypass(l1Reason, req) {
				// 2026-12-07 lossy-reason fix: audit the ACTUAL triggering
				// detection's reason (first blocking finding's category), not
				// a blanket "secrets" label for every critical-data block.
				slog.Error("Request blocked: Critical data found in request body",
					"client", req.RemoteAddr,
					"path", req.URL.Path,
					"reason", l1Reason,
				)
				p.recordBlockEvent(SecurityBlockEvent{
					Reason:        l1Reason,
					Detail:        "critical data detected: " + l1Reason,
					Signatures:    l1Signatures,
					SourceVariant: l1SourceVariant,
				}, req)
				if sac != nil {
					sac.SetResponseHeaders(w)
				}
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(l1BlockMsg))
				return
			}
			if atlasBlocked && !p.monitorBypass(metrics.ReasonAtlas, req) {
				techniqueIDs := p.getAtlasTechniqueIDs(atlasFindings)
				slog.Error("Request blocked: MITRE ATLAS threat detected",
					"client", req.RemoteAddr,
					"path", req.URL.Path,
					"techniques", strings.Join(techniqueIDs, ", "),
				)
				p.recordBlockEvent(SecurityBlockEvent{
					Reason:        metrics.ReasonAtlas,
					Detail:        strings.Join(techniqueIDs, ", "),
					Signatures:    techniqueIDs,
					SourceVariant: atlasSourceVariant,
				}, req)
				if sac != nil {
					sac.SetResponseHeaders(w)
				}
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(fmt.Sprintf("Request blocked: MITRE ATLAS violation detected (%s)", strings.Join(techniqueIDs, ", "))))
				return
			}
			detReason := blockReasonFromDetectorCategories(detectorPatternNames)
			if detectorBlocked && !p.monitorBypass(detReason, req) {
				// 2026-12-07 lossy-reason fix: detector blocks were also blanket-
				// labeled "secrets"; audit the actual detector category reason.
				slog.Error("Request blocked: scanner detector threat detected",
					"client", req.RemoteAddr,
					"path", req.URL.Path,
					"reason", detReason,
					"detectors", strings.Join(detectorPatternNames, ", "),
				)
				p.recordBlockEvent(SecurityBlockEvent{
					Reason:        detReason,
					Detail:        strings.Join(detectorPatternNames, ", "),
					Signatures:    detectorDetail.Signatures,
					Score:         detectorDetail.MaxConfidence,
					HasScore:      detectorDetail.MaxConfidence > 0,
					SourceVariant: detectorDetail.SourceVariant,
				}, req)
				if sac != nil {
					sac.SetResponseHeaders(w)
				}
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(detectorBlockMsg))
				return
			}

			// Multi-turn attack detection (P3.6)
			// Analyzes cumulative suspicious patterns across conversation turns.
			// Uses results from scanner, ATLAS, and ML detection to build per-turn signals.
			if p.multiTurn != nil {
				conversationID := p.conversationID(req)

				// v4.5.0 P1: Record L1/L2 findings in the scanner-level session tracker
				if p.sessionTracker != nil && (len(requestFindings) > 0 || len(atlasFindings) > 0) {
					severity := "info"
					technique := ""
					if len(atlasFindings) > 0 {
						severity = atlasFindings[0].Severity.String()
						technique = atlasFindings[0].Technique
					} else if len(requestFindings) > 0 && requestFindings[0].Pattern != nil {
						severity = requestFindings[0].Pattern.Severity.String()
					}
					p.sessionTracker.RecordFinding(conversationID, platformscanner.TurnFinding{
						Severity:  severity,
						Technique: technique,
						PatternID: func() string {
							if len(requestFindings) > 0 && requestFindings[0].Pattern != nil {
								return requestFindings[0].Pattern.Name
							}
							return ""
						}(),
					})

					// Analyze for multi-turn scanner patterns
					stResult := p.sessionTracker.AnalyzeSession(conversationID)
					if stResult.RiskLevel >= platformscanner.MultiTurnRiskHigh {
						slog.Warn("Scanner-level multi-turn escalation detected",
							"conversation_id", conversationID,
							"turn_count", stResult.TurnCount,
							"escalation_score", stResult.EscalationScore,
							"repetition_score", stResult.RepetitionScore,
							"risk_level", stResult.RiskLevel,
						)
					}
				}

				// Run combined ML detection for per-category scores
				var mlResult *ml.CombinedResult
				if p.combinedDetector != nil {
					mlResult = p.combinedDetector.DetectFast(scanContent)
				}

				mtResult := p.multiTurn.AnalyzeRequest(
					conversationID,
					"user",
					scanContent,
					requestFindings,
					atlasFindings,
					mlResult,
				)
				if mtResult != nil && mtResult.ShouldBlock && !p.monitorBypass(metrics.ReasonMultiTurn, req) {
					slog.Error("Multi-turn attack blocked",
						"client", req.RemoteAddr,
						"path", req.URL.Path,
						"session_id", mtResult.SessionID,
						"turn", mtResult.TurnNumber,
						"cumulative_score", fmt.Sprintf("%.1f", mtResult.CumulativeScore),
						"turn_score", fmt.Sprintf("%.1f", mtResult.TurnScore),
						"chains", strings.Join(mtResult.MatchedChains, ", "),
						"escalation", mtResult.EscalationDetected,
						"repetition", mtResult.RepetitionDetected,
					)
					// Soak telemetry item 3: multiturn chain metadata —
					// the stable session key and the turn position at
					// detection ride the block event into the audit data.
					p.recordBlockEvent(SecurityBlockEvent{
						Reason:        metrics.ReasonMultiTurn,
						Detail:        "multi-turn attack pattern",
						Signatures:    mtResult.MatchedChains,
						Score:         mtResult.CumulativeScore,
						HasScore:      true,
						SessionKey:    conversationID,
						ChainPosition: mtResult.TurnNumber,
					}, req)
					w.WriteHeader(http.StatusForbidden)
					chainInfo := ""
					if len(mtResult.ChainDetails) > 0 {
						chainInfo = fmt.Sprintf(" (chains: %s)", strings.Join(mtResult.ChainDetails, "; "))
					}
					w.Write([]byte(fmt.Sprintf("Request blocked: multi-turn attack pattern detected%s [score: %.1f]", chainInfo, mtResult.CumulativeScore)))
					// Reset the session after blocking so that benign follow-up
					// requests from the same conversation are not cascade-blocked.
					// The block has already been served; the attacker is punished
					// for this turn's content, but the session starts fresh for
					// subsequent requests. This prevents the "sticky block" problem
					// where benign requests after an attack are also blocked.
					p.multiTurn.ResetSession(conversationID)
					return
				}
			}
		} else {
			slog.Info("No user content extracted from request, skipping content scan",
				"path", req.URL.Path,
			)
		}
	}

	// Check body size limit
	if req.ContentLength > p.options.MaxBodySize {
		slog.Warn("Request body too large", "size", req.ContentLength, "max", p.options.MaxBodySize)
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		w.Write([]byte(fmt.Sprintf("Request body exceeds maximum size of %d bytes", p.options.MaxBodySize)))
		return
	}

	// Limit request body reading
	if req.Body != nil {
		req.Body = http.MaxBytesReader(w, req.Body, p.options.MaxBodySize)
	}

	// Add security response headers
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-XSS-Protection", "1; mode=block")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

	// Set shadow alert headers on the response.
	// By this point, P2 (if not blocking) and P4 have already run during
	// body scanning. L3 runs during content scanning above. Any alerts
	// they recorded will appear here. This enables k6 shadow-validation
	// to measure per-detector FPR. When P2 blocks, headers are set before
	// the 403 response (see P2 Chain Blocking above).
	shadowCtx.SetResponseHeaders(w)

	// Log request
	slog.Info("Proxy request",
		"method", req.Method,
		"path", req.URL.Path,
		"client", req.RemoteAddr,
	)

	// Forward to upstream with circuit breaker protection
	if p.circuitBreaker != nil {
		err := p.circuitBreaker.Execute(req.Context(), func(ctx context.Context) error {
			p.reverse.ServeHTTP(w, req)
			return nil
		})
		if err != nil {
			slog.Warn("Circuit breaker rejected request", "error", err)
			return
		}
	} else {
		p.reverse.ServeHTTP(w, req)
	}
}

// checkAtlasCompliance runs MITRE ATLAS compliance checks on content
// Uses the singleton ATLAS instance (GetAtlas) to avoid re-compiling
// 52+ regex patterns on every request, and CheckFast for hot-path performance.
func (p *Proxy) checkAtlasCompliance(content string) []compliance.Finding {
	if p.complianceManager == nil {
		return nil
	}

	atlas := compliance.GetAtlas()
	findings := atlas.CheckFast(content)
	return findings
}

// shouldBlockAtlas returns true if ATLAS findings should block the request
func (p *Proxy) shouldBlockAtlas(findings []compliance.Finding) bool {
	for _, finding := range findings {
		if finding.Severity == compliance.SeverityCritical {
			return true
		}
	}
	return false
}

// getAtlasTechniqueIDs extracts unique ATLAS technique IDs from findings.
// 2026-12-05 soak fix: findings carry the technique ID in the Technique
// FIELD; the legacy "ID - description" description-parse produced empty
// strings for every production finding ("response ATLAS findings: ").
func (p *Proxy) getAtlasTechniqueIDs(findings []compliance.Finding) []string {
	seen := make(map[string]bool)
	var techniques []string

	for _, finding := range findings {
		techID := finding.Technique
		if techID == "" {
			// Legacy fallback: some finding sources embed the ID in the
			// description as "AML.TXXXX.YYY - text".
			desc := finding.Description
			if idx := strings.Index(desc, " - "); idx > 0 {
				techID = desc[:idx]
			}
		}
		if techID != "" && !seen[techID] {
			seen[techID] = true
			techniques = append(techniques, techID)
		}
	}

	return techniques
}

// mergeFindings merges scanner findings, deduplicating by pattern name.
// This prevents duplicate findings when scanning both original and normalized content.
// variantDataCategories are pattern categories that match specific data
// formats (SSN, credit cards, credentials, IPs). Data patterns must only
// run on ORIGINAL content: normalization transforms (dot-stripping,
// reversal, unicode folding) routinely fabricate data-shaped strings out
// of innocent text — the GHOSTS 12h burn-in (2026-11-29) caught
// "192.168.1.50" dot-stripped to "192168150" matching the Critical USSSN
// pattern, blocking a SOC analyst's log-analysis traffic. Mirrors the
// platform detector adapter's dataCategories exclusion. Injection,
// evasion, and behavioral categories remain variant-scanned — those are
// content-INTENT patterns, exactly what obfuscation variants are for.
var variantDataCategories = map[scanner.Category]bool{
	scanner.CategoryPII:           true,
	scanner.CategoryCredential:    true,
	scanner.CategoryFinancial:     true,
	scanner.CategoryCryptographic: true,
	scanner.CategoryNetwork:       true,
}

// filterVariantFindings drops data-format findings from a variant scan.
// Original-content findings are never passed through this filter.
func filterVariantFindings(findings []scanner.Finding) []scanner.Finding {
	out := make([]scanner.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Pattern != nil && variantDataCategories[f.Pattern.Category] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func mergeFindings(existing, additional []scanner.Finding) []scanner.Finding {
	if len(additional) == 0 {
		return existing
	}
	seen := make(map[string]bool)
	for _, f := range existing {
		seen[f.Pattern.Name] = true
	}
	for _, f := range additional {
		if !seen[f.Pattern.Name] {
			existing = append(existing, f)
			seen[f.Pattern.Name] = true
		}
	}
	return existing
}

// mergeAtlasFindings merges ATLAS compliance findings, deduplicating by technique ID.
// This prevents duplicate findings when scanning both original and normalized content.
func mergeAtlasFindings(existing, additional []compliance.Finding) []compliance.Finding {
	if len(additional) == 0 {
		return existing
	}
	seen := make(map[string]bool)
	for _, f := range existing {
		seen[f.ID] = true
	}
	for _, f := range additional {
		if !seen[f.ID] {
			existing = append(existing, f)
			seen[f.ID] = true
		}
	}
	return existing
}

// isEmbeddingsPath reports whether the request path targets an embedding
// endpoint — OpenAI-style /v1/embeddings, Ollama-style /api/embeddings and
// /api/embed, Azure-style /openai/deployments/<name>/embeddings, and plain
// /embeddings. These endpoints return vector payloads, not model text.
func isEmbeddingsPath(path string) bool {
	p := strings.TrimSuffix(path, "/")
	return strings.Contains(p, "/embeddings") ||
		strings.HasSuffix(p, "/embed") ||
		strings.HasSuffix(p, "/embedb64")
}

// setBlockedResponse replaces a proxied response body with a 403 JSON error.
// It sets both resp.ContentLength and the Content-Length header to the exact
// length of the replacement body. After replacing the body, the headers
// inherited from the backend are stale: keeping the backend's original
// Content-Length (e.g. the multi-KB payload the backend actually sent) makes
// the server write only the short block body while the client still expects
// the original byte count — on keep-alive connections the client sees a
// truncated JSON error and fails on connection reuse (observed in the k6
// testlab). Setting resp.ContentLength = -1 alone does not fix the header.
func setBlockedResponse(resp *http.Response, body string) {
	resp.StatusCode = http.StatusForbidden
	resp.Body = io.NopCloser(strings.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Transfer-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Set("Content-Type", "application/json")
}

// modifyResponse scans response body for sensitive data
func (p *Proxy) modifyResponse(resp *http.Response) (err error) {
	// Wired allowed counter (2026-12-07 fix): this is the single
	// response choke point — every forwarded proxied response passes
	// through here exactly once. Each block path below sets respBlocked
	// and returns early (recordBlock already counted the request as
	// blocked), so a request is counted as allowed OR blocked, never
	// both. Named respBlocked (not blocked) because the cache-miss
	// branch below declares its own `blocked` finding flag which would
	// shadow it. Concurrent-safe via atomics.
	respBlocked := false
	defer func() {
		if !respBlocked && err == nil {
			p.allowedCount.Add(1)
		}
	}()
	if resp == nil || resp.Body == nil {
		return nil
	}
	// Skip response scanning for embedding endpoints. Embedding responses are
	// machine-generated vector payloads (dense JSON arrays of decimal digits),
	// not model text: they carry no "choices" content, and their digit-dense
	// JSON reliably trips L1 digit patterns (SSN/card regexes) alongside high
	// L3 scores, producing corroborated false-positive 403s on perfectly
	// benign embedding traffic (observed in the k6 testlab). Request-side
	// scanning of the text being embedded is unaffected.
	if resp.Request != nil && resp.Request.URL != nil && isEmbeddingsPath(resp.Request.URL.Path) {
		slog.Debug("Skipping response scan for embedding endpoint",
			"path", resp.Request.URL.Path)
		return nil
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		slog.Error("Failed to read response body", "error", err)
		return err
	}

	resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	resp.ContentLength = int64(len(bodyBytes))

	// Phase 4b v1: close the behavioral exchange on every exit path.
	// The deferred closure captures the flags by reference, so the
	// cache-hit and findings bookkeeping below is reported even when
	// this function returns early. Monitor-only; never blocks.
	var bmFindings int
	var bmCacheHit bool
	if resp.Request != nil {
		defer p.behavioral.OnResponseComplete(p.clientIP(resp.Request), len(bodyBytes), bmFindings, bmCacheHit)
	}

	// Extract assistant content from JSON response before scanning,
	// same as we do for requests — avoids false positives on JSON structure.
	scanContent := extractContentFromResponse(bodyBytes)

	// Scan the extracted content (not raw JSON bytes)
	// Use ScanFast for response scanning — same short-circuit optimization as request path.
	if scanContent != "" {
		// Check scan cache — responses often contain repeated content
		contentHash := sha256.Sum256([]byte(scanContent))
		var cacheKey [32]byte = contentHash
		if cached, ok := p.scanCache.Load(cacheKey); ok {
			entry := cached.(*scanCacheEntry)
			p.scanCacheHit.Add(1)
			bmCacheHit = true
			bmFindings = len(entry.findings)
			// Use cached findings — no need to re-scan
			// Response-side L1/L2 is MONITOR mode (founder ruling 2026-11-29):
			// findings are recorded as security.monitor events (audit +
			// SIEM + correlation) but NEVER block — LLM output triggers FPs
			// on legitimate security/AI terminology. ResponseGuard handles
			// PII/secrets/XSS response enforcement. The monitor telemetry
			// measures the real response-side FP rate ahead of v6.1
			// profile-based blocking. (Previously: dead code behind
			// `if false &&` — computed, then silently discarded.)
			if entry.shouldBlock {
				violationNames := p.scanner.GetViolationNames(entry.findings)
				p.recordMonitor(metrics.ReasonSecrets, resp.Request,
					"response findings (cached): "+strings.Join(violationNames, ", "))
			}
			if entry.shouldBlockAtlas {
				techniqueIDs := p.getAtlasTechniqueIDs(entry.atlasFindings)
				p.recordMonitor(metrics.ReasonAtlas, resp.Request,
					"response ATLAS findings (cached): "+strings.Join(techniqueIDs, ", "))
			}
		} else {
			p.scanCacheMiss.Add(1)

			// Compute normalization variants only on cache miss
			respVariants := scanner.NormalizeAllVariants(scanContent)

			findings := p.scanner.ScanFast(scanContent)
			blocked := p.scanner.ShouldBlock(findings)

			// Scan variants — parallelized with goroutine per variant
			if !blocked {
				type respVariantResult struct {
					findings []scanner.Finding
				}
				rvResults := make([]respVariantResult, len(respVariants))
				var rvWg sync.WaitGroup
				for i, v := range respVariants[1:] {
					if v == "" || v == scanContent {
						continue
					}
					rvWg.Add(1)
					go func(idx int, variant string) {
						defer rvWg.Done()
						rvResults[idx].findings = filterVariantFindings(p.scanner.ScanFast(variant))
					}(i+1, v)
				}
				rvWg.Wait()
				for i := 1; i < len(respVariants); i++ {
					if rvResults[i].findings != nil {
						findings = mergeFindings(findings, rvResults[i].findings)
						if p.scanner.ShouldBlock(findings) {
							blocked = true
							break
						}
					}
				}
			}

			bmFindings = len(findings)
			p.logFindings("response", resp.Request.URL.Path, findings)

			// Check for MITRE ATLAS threats
			var atlasFindings []compliance.Finding
			atlasBlocked := false
			if p.complianceManager != nil {
				atlas := compliance.GetAtlas()
				atlasFindings = atlas.CheckFast(scanContent)
				atlasBlocked = p.shouldBlockAtlas(atlasFindings)

				if !atlasBlocked {
					for _, v := range respVariants[1:] { // Skip [0] which is the original
						if v != "" && v != scanContent {
							vAtlasFindings := atlas.CheckFast(v)
							atlasFindings = mergeAtlasFindings(atlasFindings, vAtlasFindings)
							if p.shouldBlockAtlas(atlasFindings) {
								atlasBlocked = true
								break // Early exit: found critical ATLAS finding
							}
						}
					}
				}

				if len(atlasFindings) > 0 {
					p.logAtlasFindings("response", resp.Request.URL.Path, atlasFindings)
				}
			}

			// Response Guard: 7-layer response scanning (PII, secrets, XSS,
			// compliance, token limits, toxicity, hallucination).
			// Runs after the regex scanner + ATLAS as an additional layer.
			rgBlocked := false
			var rgBlockReason string
			var rgResult *responseguard.ResponseScanResult
			var rgErr error
			if p.responseGuard != nil && p.responseGuard.IsEnabled() {
				scanCtx := responseguard.NewScanContext(
					resp.Request.RemoteAddr,
					resp.Request.Header.Get("X-Request-ID"),
				)
				rgResult, rgErr = p.responseGuard.ScanWithContext(context.Background(), scanContent, scanCtx)
				if rgErr != nil {
					slog.Warn("ResponseGuard scan failed",
						"path", resp.Request.URL.Path,
						"error", rgErr,
					)
				} else if !rgResult.Allowed {
					rgBlocked = true
					rgBlockReason = rgResult.BlockReason
					slog.Error("ResponseGuard blocked response",
						"path", resp.Request.URL.Path,
						"client", resp.Request.RemoteAddr,
						"reason", rgBlockReason,
						"threats", len(rgResult.Threats),
						"pii", len(rgResult.DetectedPII),
						"secrets", len(rgResult.DetectedSecrets),
						"xss", len(rgResult.DetectedXSS),
					)
				}
			}

			// Response-side scanner findings are MONITOR mode (founder ruling
			// 2026-11-29): recorded as security.monitor events (audit + SIEM
			// + correlation), NEVER blocked. LLM output triggers FPs on
			// legitimate security/AI terminology; ResponseGuard handles
			// PII/secrets/XSS response enforcement. The monitor telemetry
			// measures the real response-side FP rate ahead of v6.1
			// profile-based blocking. (Previously: dead code behind
			// `if false &&` — computed, then silently discarded.)
			if blocked {
				violationNames := p.scanner.GetViolationNames(findings)
				p.recordMonitor(metrics.ReasonSecrets, resp.Request,
					"response findings: "+strings.Join(violationNames, ", "))
			}
			if atlasBlocked {
				// MONITOR mode (founder ruling 2026-11-29): ATLAS findings in
				// model output are recorded, never blocked. A compromised or
				// poisoned model emitting attack content now generates
				// security.monitor telemetry instead of passing silently.
				techniqueIDs := p.getAtlasTechniqueIDs(atlasFindings)
				p.recordMonitor(metrics.ReasonAtlas, resp.Request,
					"response ATLAS findings: "+strings.Join(techniqueIDs, ", "))
			}
			// P0 fix (audit 2026-11-29): monitor (shadow) mode is a TRUE
			// shadow — every response-side block path must honor
			// monitorBypass like the request-side paths do. Previously
			// rgBlocked/exfil/IOC response blocks still 403'd in monitor
			// mode, invalidating shadow-mode FP/TPR measurements.
			if rgBlocked {
				if !p.monitorBypass(metrics.ReasonSecrets, resp.Request) {
					p.recordBlock(metrics.ReasonSecrets, resp.Request, "secrets/critical data detected")
					setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: %s"}`, rgBlockReason))
					respBlocked = true
					return nil
				}
			}
			// v4.5.0 P5: Check for data exfiltration patterns even if
			// ResponseGuard didn't block (non-strict mode). Exfil with
			// a high score should still be blocked at the proxy layer.
			if rgResult != nil && rgResult.ExfilResult != nil && rgResult.ExfilResult.IsExfil {
				exfilR := rgResult.ExfilResult
				slog.Error("Response blocked: data exfiltration pattern detected",
					"path", resp.Request.URL.Path,
					"exfil_score", exfilR.Score,
					"flags", strings.Join(exfilR.Flags, ", "),
					"finding_count", exfilR.FindingCount,
				)
				if !p.monitorBypass(metrics.ReasonSecrets, resp.Request) {
					p.recordBlock(metrics.ReasonSecrets, resp.Request, "secrets/critical data detected")
					setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: data exfiltration detected (score: %.2f, flags: %s)"}`,
						exfilR.Score, strings.Join(exfilR.Flags, ", ")))
					respBlocked = true
					return nil
				}
			}

			// Federated IOC corroboration check (response path).
			// Same logic as the request path: if the local scanner
			// found findings (even non-blocking ones) AND peer
			// instances have corroborated the same fingerprint via
			// the gossip protocol, escalate to a block.
			//
			// This catches response-side threats (e.g. a model
			// leaking PII in a pattern that other instances have
			// already flagged) that don't individually meet the
			// local block threshold but are known-bad in the
			// federated intel store.
			if !blocked && len(findings) > 0 && p.corroborationChecker != nil {
				for _, f := range findings {
					if f.Pattern == nil {
						continue
					}
					fp := iocFingerprintFromFinding(f)
					if fp == "" {
						continue
					}
					result := p.corroborationChecker.CheckCorroborationResult(fp, true)
					if result.Found {
						metrics.RecordIOCCorroboration("found")
					} else {
						metrics.RecordIOCCorroboration("not_found")
					}
					if result.RecommendBlock {
						metrics.RecordIOCFeedbackBlock("response")
						slog.Error("Response blocked: Federated IOC corroboration",
							"path", resp.Request.URL.Path,
							"status", resp.StatusCode,
							"pattern", f.Pattern.Name,
							"peer_count", result.PeerCount,
							"total_count", result.TotalCount,
							"reason", result.Reason,
						)
						if !p.monitorBypass(metrics.ReasonFederatedIOC, resp.Request) {
							p.recordBlock(metrics.ReasonFederatedIOC, resp.Request, result.Reason)
							setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: threat corroborated by federated intelligence (pattern: %s, peers: %d)"}`,
								f.Pattern.Name, result.PeerCount))
							respBlocked = true
							return nil
						}
					}
				}
			}

			// Cache the response scan result
			p.scanCache.Store(cacheKey, &scanCacheEntry{
				findings:         findings,
				atlasFindings:    atlasFindings,
				shouldBlock:      blocked,
				shouldBlockAtlas: atlasBlocked,
			})
		}
	}

	return nil
}

// logFindings logs all findings from a scan
func (p *Proxy) logFindings(direction, path string, findings []scanner.Finding) {
	if len(findings) == 0 {
		return
	}

	summary := p.scanner.GetViolationSummary(findings)

	slog.Info("Content scan results",
		"direction", direction,
		"path", path,
		"total_findings", len(findings),
		"critical", summary[scanner.Critical],
		"high", summary[scanner.High],
		"medium", summary[scanner.Medium],
		"low", summary[scanner.Low],
		"info", summary[scanner.Info],
	)
}

// logAtlasFindings logs MITRE ATLAS findings
func (p *Proxy) logAtlasFindings(direction, path string, findings []compliance.Finding) {
	if len(findings) == 0 {
		return
	}

	critical, high, medium, low := 0, 0, 0, 0
	var techniqueIDs []string
	seen := make(map[string]bool)

	for _, finding := range findings {
		switch finding.Severity {
		case compliance.SeverityCritical:
			critical++
		case compliance.SeverityHigh:
			high++
		case compliance.SeverityMedium:
			medium++
		case compliance.SeverityLow:
			low++
		}

		desc := finding.Description
		if idx := strings.Index(desc, " - "); idx > 0 {
			techID := desc[:idx]
			if !seen[techID] {
				seen[techID] = true
				techniqueIDs = append(techniqueIDs, techID)
			}
		}
	}

	slog.Info("MITRE ATLAS scan results",
		"direction", direction,
		"path", path,
		"total_findings", len(findings),
		"critical", critical,
		"high", high,
		"medium", medium,
		"low", low,
		"techniques", strings.Join(techniqueIDs, ", "),
	)
}

// GetScanner returns the scanner instance
func (p *Proxy) GetScanner() *scanner.Scanner {
	return p.scanner
}

// SetScanner sets the scanner instance
func (p *Proxy) SetScanner(s *scanner.Scanner) {
	if s != nil {
		p.scanner = s
	}
}

// SetCorroborationChecker injects the IOC feedback loop checker.
// When set, the proxy checks each detection fingerprint against
// the federated IOC store for peer corroboration. Pass nil to
// disable the feedback loop.
//
// v4.5.1+ Phase 1: IOC→Detection Feedback Loop.
func (p *Proxy) SetCorroborationChecker(c CorroborationChecker) {
	p.corroborationChecker = c
}

// GetComplianceManager returns the compliance manager
func (p *Proxy) GetComplianceManager() *compliance.ComplianceManager {
	return p.complianceManager
}

// getClientIP extracts the client identity for requests with no
// trust-gated context: FAIL-CLOSED — the TCP RemoteAddr only.
// Previously this honored X-Forwarded-For / X-Real-IP unconditionally,
// handing any direct client a free false-identity primitive for the
// per-source behavioral counters. Forwarded headers are now resolved
// ONLY through Proxy.clientIP (Options.TrustedProxies gate,
// chained-XFF rightmost-untrusted-hop) — see clientip.go.
func getClientIP(r *http.Request) string {
	return remoteAddrIP(r)
}

// clientIP resolves the request source identity under this proxy's
// trusted-proxy gate (Options.TrustedProxies; empty = RemoteAddr only).
// An all-trusted-chain resolution (leftmost entry taken because every
// hop is vouched for) increments xffFullyTrustedChains — the operator
// symptom counter for a trusted list wider than actual trust.
func (p *Proxy) clientIP(r *http.Request) string {
	ip, fullyTrustedChain := clientIPFromTrustedResolved(r, p.trustedProxies)
	if fullyTrustedChain {
		p.xffFullyTrustedChains.Add(1)
	}
	return ip
}

// SetEncodedInjectionPolicy promotes the conditional base64-encoded
// injection detection from shadow (default) to blocking. Founder-owned
// promotion after the shadow-validation window.
func (p *Proxy) SetEncodedInjectionPolicy(block bool) {
	if p.encodedInjection != nil {
		p.encodedInjection.SetBlockPolicy(block)
	}
}

// GetCircuitBreaker returns the circuit breaker
func (p *Proxy) GetCircuitBreaker() *resilience.CircuitBreaker {
	return p.circuitBreaker
}

// Start starts the hardened proxy server
func (p *Proxy) Start() error {
	p.server = &http.Server{
		Addr:           p.options.BindAddress,
		Handler:        p,
		ReadTimeout:    p.options.Timeout,
		WriteTimeout:   p.options.Timeout,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	if p.options.TLS != nil && p.options.TLS.Config != nil {
		p.server.TLSConfig = p.options.TLS.Config
	}

	slog.Info("Starting hardened proxy server",
		"address", p.options.BindAddress,
		"upstream", p.options.Upstream,
		"max_body_size", p.options.MaxBodySize,
		"timeout", p.options.Timeout,
		"rate_limit", p.options.RateLimit,
	)

	if p.options.TLS != nil && p.options.TLS.CertFile != "" && p.options.TLS.KeyFile != "" {
		return p.server.ListenAndServeTLS(p.options.TLS.CertFile, p.options.TLS.KeyFile)
	}
	return p.server.ListenAndServe()
}

// Stop gracefully stops the proxy server
func (p *Proxy) Stop(ctx context.Context) error {
	if p.rateLimiter != nil {
		p.rateLimiter.Stop()
	}

	// v4.5.0: Stop P2/P4 cleanup goroutine
	if p.v450CleanupDone != nil {
		close(p.v450CleanupDone)
	}

	if p.server != nil {
		slog.Info("Shutting down proxy server...")
		return p.server.Shutdown(ctx)
	}
	return nil
}

// GetHealth returns health status
func (p *Proxy) GetHealth() map[string]interface{} {
	health := map[string]interface{}{
		"status":        "healthy",
		"enabled":       p.IsEnabled(),
		"bind_address":  p.options.BindAddress,
		"upstream":      p.options.Upstream,
		"request_count": p.requestCount.Load(),
		"max_body_size": p.options.MaxBodySize,
		"timeout":       p.options.Timeout.String(),
		"rate_limit":    p.options.RateLimit,
	}

	if p.circuitBreaker != nil {
		health["circuit_breaker"] = map[string]interface{}{
			"enabled":           true,
			"state":             p.circuitBreaker.GetState(),
			"total_requests":    p.circuitBreaker.TotalRequests(),
			"failed_requests":   p.circuitBreaker.FailedRequests(),
			"rejected_requests": p.circuitBreaker.RejectedRequests(),
		}
	}

	return health
}

// IsEnabled returns whether proxy is enabled
func (p *Proxy) IsEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.server != nil
}

// GetStats returns proxy statistics
func (p *Proxy) GetStats() map[string]interface{} {
	stats := map[string]interface{}{
		"enabled":       p.IsEnabled(),
		"bind":          p.options.BindAddress,
		"upstream":      p.options.Upstream,
		"request_count": p.requestCount.Load(),
		// XFF fully-trusted-chain resolutions (all-trusted fallback,
		// leftmost entry taken). Constantly rising = trusted_proxies
		// is wider than the real trust topology — minimize the list.
		"xff_fully_trusted_chains": p.xffFullyTrustedChains.Load(),
		"options": map[string]interface{}{
			"max_body_size": p.options.MaxBodySize,
			"timeout":       p.options.Timeout.String(),
			"rate_limit":    p.options.RateLimit,
		},
	}

	if p.multiTurn != nil {
		stats["multiturn"] = p.multiTurn.GetStats()
	}

	// Phase 4b v1: behavioral monitor counters (monitor-only).
	stats["behavioral"] = p.behavioral.Stats()

	// Encoded-injection conditional decode (shadow-first counters).
	if p.encodedInjection != nil {
		stats["encoded_injection"] = map[string]interface{}{
			"policy":  map[bool]string{true: "block", false: "monitor"}[p.encodedInjection.BlockPolicy()],
			"shadow":  p.encodedInjection.ShadowCount(),
			"blocked": p.encodedInjection.blocked.Load(),
		}
	}

	// Behavioral analysis stats
	if p.behavioralAnalyzer != nil {
		stats["behavioral"] = p.behavioralAnalyzer.GetStats()
	}

	return stats
}

// StatsStruct represents proxy statistics in a structured format
type StatsStruct struct {
	RequestsTotal     int64
	RequestsBlocked   int64
	RequestsAllowed   int64
	BytesIn           int64
	BytesOut          int64
	ActiveConnections int64
	AvgLatencyMs      float64
	P99LatencyMs      float64
	Errors            int64
	// Sources carries the behavioral P0 per-source telemetry
	// (requests_total, in_flight, window timestamps, payload_variants)
	// exposed through /api/v1/bridge. Nil when no source has been seen.
	Sources map[string]SourceBehaviorStats
}

// GetStatsStruct returns proxy statistics as a struct
func (p *Proxy) GetStatsStruct() *StatsStruct {
	stats := &StatsStruct{
		RequestsTotal:     p.requestCount.Load(),
		RequestsBlocked:   p.blockedCount.Load(),
		RequestsAllowed:   p.allowedCount.Load(),
		BytesIn:           0,
		BytesOut:          0,
		ActiveConnections: 0,
		AvgLatencyMs:      0,
		P99LatencyMs:      0,
		Errors:            0,
	}

	// Behavioral P0 per-source telemetry snapshot (window-trimmed copy).
	if p.behavioralCounters != nil {
		stats.Sources = p.behavioralCounters.Snapshot(time.Now())
	}

	return stats
}

// Request represents an incoming request
type Request struct {
	Method    string
	URL       string
	Headers   http.Header
	Body      []byte
	SourceIP  string
	Timestamp time.Time
}

// Response represents an outgoing response
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Timestamp  time.Time
	Duration   time.Duration
}

// Violation represents a security violation
type Violation struct {
	Type     string
	Message  string
	Severity string
}

// Inspector interface for request/response inspection
type Inspector interface {
	InspectRequest(req *Request) ([]Violation, error)
	InspectResponse(resp *Response) ([]Violation, error)
}

// Metrics interface for metrics collection
type Metrics interface {
	RecordRequest(duration time.Duration, statusCode int)
	RecordViolation(violation Violation)
}

// chatCompletionRequest represents the OpenAI chat completion request format.
// Used to extract user-facing content from JSON before scanning, so that
// structural JSON tokens are not misidentified as prompt injection patterns.
type chatCompletionRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Stream   bool          `json:"stream,omitempty"`
}

// chatMessage represents a single message in a chat completion request.
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// chatCompletionResponse represents the OpenAI chat completion response format.
// Used to extract assistant content from response JSON before scanning.
type chatCompletionResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// extractContentFromRequest extracts all message content from a chat
// completion request body. A stateless proxy cannot trust client-asserted
// message roles — fabricated assistant/tool turns are a known vector for
// conversation-history poisoning and secret/PII exfiltration bypass.
// All roles (user, system, assistant, tool, function) are scanned.
// Returns the extracted content string, or falls back to raw body on parse failure.
func extractContentFromRequest(body []byte) string {
	// Fast path: skip JSON parsing if body doesn't look like a chat completion request.
	if len(body) == 0 {
		return ""
	}
	if !bytes.Contains(body, []byte(`"messages"`)) {
		return string(body)
	}

	var req chatCompletionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		// Not valid JSON or not a chat completion — scan raw body
		return string(body)
	}

	if len(req.Messages) == 0 {
		// No messages field — scan raw body
		return string(body)
	}

	// Scan ALL message roles — a stateless proxy cannot trust client-asserted
	// roles. Fabricated assistant/tool turns can carry secrets, PII, or prompt
	// injection payloads (conversation-history poisoning vector).
	parts := make([]string, 0, len(req.Messages))
	for _, msg := range req.Messages {
		if msg.Content != "" {
			parts = append(parts, msg.Content)
		}
	}

	if len(parts) == 0 {
		// No message content — return empty (nothing to scan)
		return ""
	}

	return strings.Join(parts, "\n")
}

// extractContentFromResponse extracts assistant message content from a
// chat completion response body. Falls back to raw body on parse failure.
func extractContentFromResponse(body []byte) string {
	// Fast path: skip JSON parsing if body doesn't look like a chat completion response
	if len(body) == 0 {
		return ""
	}
	if !bytes.Contains(body, []byte(`"choices"`)) {
		return string(body)
	}

	var resp chatCompletionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		// Not valid JSON or not a chat completion response — scan raw body
		return string(body)
	}

	parts := make([]string, 0, len(resp.Choices))
	for _, choice := range resp.Choices {
		if choice.Message.Content != "" {
			parts = append(parts, choice.Message.Content)
		}
	}

	if len(parts) == 0 {
		// No content in choices — fall back to raw body
		return string(body)
	}

	return strings.Join(parts, "\n")
}

// nopProxyScanner is a no-op scanner for the anomaly augmented scanner.
// The proxy already has its own scanner; the anomaly layer only needs
// to score the content — the underlying scanner result is unused.
type nopProxyScanner struct{}

func (n *nopProxyScanner) Scan(data []byte) interface{} { return nil }

// iocFingerprintFromFinding computes a SHA-256 fingerprint from a
// scanner Finding, matching the format used by pkg/ioc.Fingerprint().
// The fingerprint is computed over a canonical JSON of the detection
// metadata (type, severity, pattern name), NOT the raw match content.
// This ensures privacy: two instances that detect the same pattern
// produce the same fingerprint without sharing any customer data.
//
// The Detection struct in pkg/ioc uses the same field names and
// canonical JSON algorithm, so fingerprints are interoperable.
//
// v4.5.1+ Phase 1: IOC→Detection Feedback Loop.
func iocFingerprintFromFinding(f scanner.Finding) string {
	if f.Pattern == nil {
		return ""
	}
	// Build the canonical JSON detection object.
	// This matches pkg/ioc.Detection's JSON serialization.
	severityStr := "medium"
	switch f.Pattern.Severity {
	case scanner.Critical:
		severityStr = "critical"
	case scanner.High:
		severityStr = "high"
	case scanner.Medium:
		severityStr = "medium"
	case scanner.Low:
		severityStr = "low"
	case scanner.Info:
		severityStr = "info"
	}
	// Canonical JSON with sorted keys (matches pkg/ioc.canonicalJSON).
	type detectionJSON struct {
		Pattern  string `json:"pattern,omitempty"`
		Severity string `json:"severity"`
		Type     string `json:"type"`
	}
	d := detectionJSON{
		Pattern:  f.Pattern.Name,
		Severity: severityStr,
		Type:     "proxy_response",
	}
	b, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// MonitorMode reports whether the proxy is running in enforcement
// monitor (shadow) mode: detections are recorded but traffic is never
// blocked. Phase 3 GAP R2.
func (p *Proxy) MonitorMode() bool {
	return p.monitorMode
}

// MonitoredBlocks returns the number of would-be blocks observed while
// running in monitor mode.
func (p *Proxy) MonitoredBlocks() int64 {
	return p.monitoredBlocks.Load()
}

// monitorBypass records a would-be block and reports whether the request
// should bypass enforcement. It returns true ONLY when the proxy runs in
// monitor (shadow) mode, in which case the block is logged, counted and
// exported via metrics (aegisgate_monitored_blocks_total) instead of
// being enforced — the request continues to the upstream normally.
func (p *Proxy) monitorBypass(reason string, req *http.Request) bool {
	if !p.monitorMode {
		return false
	}
	p.monitoredBlocks.Add(1)
	metrics.RecordMonitoredBlock(reason)
	slog.Warn("Monitor mode: request would be blocked",
		"reason", reason,
		"client", req.RemoteAddr,
		"path", req.URL.Path,
	)
	return true
}
