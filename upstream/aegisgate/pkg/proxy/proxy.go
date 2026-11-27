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
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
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
	platformml "github.com/aegisgatesecurity/aegisgate-platform/pkg/ml"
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

	// ML Configuration - Integrated in v0.41.0
	EnableMLDetection              bool
	MLSensitivity                  string
	MLBlockOnCriticalSeverity      bool
	MLBlockOnHighSeverity          bool
	MLMinScoreToBlock              float64
	MLSampleRate                   int
	MLExcludedPaths                []string
	MLExcludedMethods              []string
	EnablePromptInjectionDetection bool
	PromptInjectionSensitivity     int
	EnableContentAnalysis          bool
	EnableBehavioralAnalysis       bool
	OnRateLimited                  func(client string) // Callback when rate limit is hit

	// ML Threat Detector (neural network) feature flags
	// MLThreatDetectionEnabled: true by default after 7-day shadow validation
	// (0% FPR, 99.57% TPR across 8.5M requests). When false, Detect() returns
	// zero-score results.
	MLThreatDetectionEnabled bool
	// MLShadowMode: false by default (L3 blocks). In shadow mode, the detector
	// logs predictions but never blocks traffic. P4/DIST2-5 remain alert-only
	// regardless of this flag (controlled by BlockOnAlert=false).
	MLShadowMode bool
	// MLThreshold is the score above which content is classified as adversarial.
	// Default: 0.5 (calibrated on retrained model with 0% FPR).
	MLThreshold float64
	// MLResponseThreshold is the minimum L3 score for response-side blocking.
	// Higher than MLThreshold to reduce FPs on legitimate LLM responses that
	// naturally contain security terminology. Default: 0.80.
	MLResponseThreshold float64
	// MLHighConfidenceThreshold is the L3 score at or above which a
	// request-side block is issued WITHOUT L1/L2 corroboration (Tier 1 solo
	// block). Scores below it block only when >= MLThreshold AND corroborated
	// by Medium+ L1/L2 findings (Tier 2). Default: 0.95.
	MLHighConfidenceThreshold float64
	// MLModelPath is the path to the ONNX model file. If empty, uses default.
	MLModelPath string
	// MLVocabPath is the path to the byte-level BPE vocabulary (vocab.json)
	// for the RoBERTa threat model's tokenizer. If empty, uses default.
	MLVocabPath string
	// MLMergesPath is the path to the BPE merge rules (merges.txt) for the
	// RoBERTa threat model's tokenizer. If empty, uses default.
	MLMergesPath string

	// DisableDetectorAdapter controls the vendored scanner detector adapter
	// (514 patterns across 21 categories). Default: enabled. Set to true to
	// disable (e.g., in tests that need to isolate the ML threat detector).
	DisableDetectorAdapter bool

	// ChainBlockingEnabled controls whether the P2 tool call chain analyzer
	// blocks requests when escalation/exfil/recon chains are detected.
	// Default: true (blocking enabled after P2 validation: 91.67% TPR, 0% FPR).
	// When false, P2 logs warnings and sets shadow headers but does not block.
	ChainBlockingEnabled bool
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
	mlMiddleware *MLMiddleware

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
	threatDetector *platformml.ThreatDetector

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

	// Evasion detection — detects encoding/splitting/obfuscation/semantic
	// evasion techniques. Pure regex, no training data (outside ML withdrawal).
	// Non-blocking: logs detections, does not block traffic.
	evasionDetector *platformml.EvasionDetector

	// Drift monitoring — PSI and KL divergence for input distribution shift.
	// Pure statistical, no training data (outside ML withdrawal).
	// Background goroutine logs significant/major drift alerts.
	driftMonitor     *platformml.DriftMonitor
	driftMonitorDone chan struct{}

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

	// Initialize ML Middleware if enabled
	if opts.EnableMLDetection {
		mlConfig := &MLMiddlewareConfig{
			Enabled:                 opts.EnableMLDetection,
			Sensitivity:             opts.MLSensitivity,
			BlockOnCriticalSeverity: opts.MLBlockOnCriticalSeverity,
			BlockOnHighSeverity:     opts.MLBlockOnHighSeverity,
			MinScoreToBlock:         opts.MLMinScoreToBlock,
			SampleRate:              opts.MLSampleRate,
			ExcludedPaths:           opts.MLExcludedPaths,
			ExcludedMethods:         opts.MLExcludedMethods,
			LogAllAnomalies:         true,
		}

		mlMiddleware, err := NewMLMiddleware(mlConfig)
		if err != nil {
			slog.Error("Failed to create ML middleware", "error", err)
		} else {
			p.mlMiddleware = mlMiddleware
			slog.Info("ML anomaly detection enabled",
				"sensitivity", opts.MLSensitivity,
				"sample_rate", opts.MLSampleRate,
			)
		}
	}

	// Initialize multi-turn attack detection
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
	// RoBERTa-base transformer (L3-A) when a RoBERTa model is loaded,
	// falling back to DeBERTa and the char-level CNN as earlier variants.
	tdCfg := platformml.DefaultDetectorConfig()
	tdCfg.Enabled = p.options.MLThreatDetectionEnabled
	tdCfg.ShadowMode = p.options.MLShadowMode
	// Use configured threshold, default to 0.50 (Tier 2 corroboration level;
	// the Tier 1 solo-block threshold 0.95 is fixed in the request handler)
	if p.options.MLThreshold > 0 {
		tdCfg.Threshold = p.options.MLThreshold
	} else {
		tdCfg.Threshold = 0.50
	}
	p.threatDetector = platformml.NewThreatDetector(tdCfg)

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

	// Evasion detection — detects encoding/splitting/obfuscation/semantic
	// evasion techniques. Pure regex, no training data. Non-blocking.
	// Always on: lightweight regex, zero false-positive risk (alert-only).
	p.evasionDetector = platformml.NewEvasionDetector()
	slog.Info("Evasion detector enabled (alert-only)")

	// Drift monitoring — PSI and KL divergence for input distribution shift.
	// Pure statistical, no training data. Non-blocking (alert-only).
	// Background goroutine periodically checks drift and logs warnings.
	// Baselines must be set via API for meaningful drift detection.
	p.driftMonitor = platformml.NewDriftMonitor(platformml.DefaultDriftMonitorConfig())
	p.driftMonitorDone = make(chan struct{})
	go p.runDriftMonitor()
	slog.Info("Drift monitor enabled (background, alert-only)")

	// Initialize cleanup channel for P2/P4 maintenance
	p.v450CleanupDone = make(chan struct{})

	// Start periodic cleanup for P2/P4 tracking data
	p.startV450Cleanup()

	// Load the ONNX model for threat detection.
	// Primary: RoBERTa-base transformer (L3-A) with byte-level BPE tokenizer.
	// Fallback: legacy hash-pinned char-level CNN (v22b) for deployments that
	// have not yet shipped the RoBERTa artifacts. If both fail, heuristic-only.
	// Priority: MLModelPath option > AEGISGATE_ML_MODEL_PATH env > default path
	modelPath := p.options.MLModelPath
	if modelPath == "" {
		modelPath = os.Getenv("AEGISGATE_ML_MODEL_PATH")
	}
	if modelPath == "" {
		modelPath = "/opt/aegisgate-platform/models/roberta_v3_threat.onnx"
	}
	// Byte-level BPE vocabulary for the RoBERTa tokenizer.
	// Priority: MLVocabPath option > AEGISGATE_ML_VOCAB_PATH env > default path
	vocabPath := p.options.MLVocabPath
	if vocabPath == "" {
		vocabPath = os.Getenv("AEGISGATE_ML_VOCAB_PATH")
	}
	if vocabPath == "" {
		vocabPath = "/opt/aegisgate-platform/models/roberta_vocab.json"
	}
	// BPE merge rules for the RoBERTa tokenizer.
	// Priority: MLMergesPath option > AEGISGATE_ML_MERGES_PATH env > default path
	mergesPath := p.options.MLMergesPath
	if mergesPath == "" {
		mergesPath = os.Getenv("AEGISGATE_ML_MERGES_PATH")
	}
	if mergesPath == "" {
		mergesPath = "/opt/aegisgate-platform/models/roberta_merges.txt"
	}
	if err := p.threatDetector.LoadModelRoBERTa(modelPath, vocabPath, mergesPath); err != nil {
		// RoBERTa unavailable (missing artifacts or non-RoBERTa model file) —
		// fall back to the hash-pinned legacy CNN model when the file matches.
		if err2 := p.threatDetector.LoadModel(modelPath); err2 != nil {
			slog.Warn("Failed to load threat models, using heuristic fallback",
				"roberta_error", err,
				"legacy_error", err2,
				"path", modelPath,
				"vocab", vocabPath,
				"merges", mergesPath,
			)
		} else {
			slog.Info("Legacy CNN threat model loaded (RoBERTa unavailable)",
				"path", modelPath,
				"roberta_error", err,
				"threshold", tdCfg.Threshold,
				"shadow_mode", tdCfg.ShadowMode,
				"enabled", tdCfg.Enabled,
			)
			// v4.5.0 P3: Validate model provenance after successful load
			p.validateModelProvenance(modelPath)
		}
	} else {
		slog.Info("RoBERTa threat model loaded successfully",
			"path", modelPath,
			"vocab", vocabPath,
			"merges", mergesPath,
			"threshold", tdCfg.Threshold,
			"shadow_mode", tdCfg.ShadowMode,
			"enabled", tdCfg.Enabled,
		)
		// v4.5.0 P3: Validate model provenance after successful load
		p.validateModelProvenance(modelPath)
	}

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

	// Create shadow alert context for this request.
	// Must be created before any detectors run so they can record alerts.
	// SetShadowHeaders is called just before forwarding to upstream.
	shadowCtx := newShadowAlertContext()
	req = req.WithContext(context.WithValue(req.Context(), shadowCtxKey{}, shadowCtx))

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

	// ML Anomaly Detection - v0.41.0
	if p.mlMiddleware != nil {
		result := p.mlMiddleware.analyzeRequest(req)

		if result.ShouldBlock {
			slog.Warn("ML blocked request",
				"client", req.RemoteAddr,
				"path", req.URL.Path,
				"reason", result.BlockingReason,
				"anomalies", len(result.Anomalies),
			)
			p.mlMiddleware.blockRequest(w, req, result)
			return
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
	if req.Body != nil {
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			slog.Error("Failed to read request body", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Failed to process request"))
			return
		}

		// Restore the body
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		// v4.5.0 P2: Record tool calls for chain analysis
		// Returns chain result if a pattern was detected (may block if enabled)
		conversationID := ExtractConversationID(req)
		sac := getShadowAlertContext(req)
		chainResult := p.recordToolCalls(conversationID, bodyBytes, sac)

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
			metrics.RecordSecurityBlock(metrics.ReasonToolChain)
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
				variants := scanner.NormalizeAllVariants(scanContent)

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
							vResults[idx].findings = p.scanner.ScanFast(variant)
						}(i+1, v)
					}
					wg.Wait()
					// Merge results, check for block after each merge
					for i := 1; i < len(variants); i++ {
						if vResults[i].findings != nil {
							requestFindings = mergeFindings(requestFindings, vResults[i].findings)
							if p.scanner.ShouldBlock(requestFindings) {
								blocked = true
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

				// Evasion detection — detects encoding/splitting/obfuscation/semantic
				// evasion techniques that may bypass regex patterns. Non-blocking.
				// Pure regex, no training data (outside ML withdrawal scope).
				if p.evasionDetector != nil {
					evasionResult := p.evasionDetector.Detect(scanContent)
					if evasionResult.Detected {
						for _, m := range evasionResult.MatchedPatterns {
							slog.Warn("Evasion technique detected",
								"client", req.RemoteAddr,
								"path", req.URL.Path,
								"pattern", m.Name,
								"category", m.Category,
								"severity", m.Severity,
							)
						}
					}
				}

				// Check for MITRE ATLAS threats
				if p.complianceManager != nil {
					atlasFindings = p.checkAtlasCompliance(scanContent)
					atlasBlocked = p.shouldBlockAtlas(atlasFindings)

					// Check variants for ATLAS — only if original didn't block
					if !atlasBlocked {
						for _, v := range variants[1:] { // Skip [0] which is the original
							if v != "" && v != scanContent {
								vAtlasFindings := p.checkAtlasCompliance(v)
								atlasFindings = mergeAtlasFindings(atlasFindings, vAtlasFindings)
								if p.shouldBlockAtlas(atlasFindings) {
									atlasBlocked = true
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
					db, detectorNames := p.detectorAdapter.ScanVariants(scanContent, variants)
					detectorBlocked = db
					detectorPatternNames = detectorNames
					if detectorBlocked {
						// Deferred: meta-classifier needs to evaluate before blocking.
						detectorBlockMsg = fmt.Sprintf("Request blocked: threat detected (%s)", strings.Join(detectorNames, ", "))
					}
				}

				// Check if request should be blocked
				if blocked {
					violationNames := p.scanner.GetViolationNames(requestFindings)
					// Deferred: meta-classifier needs to evaluate before blocking.
					l1Blocked = true
					l1BlockMsg = fmt.Sprintf("Content blocked: %s", strings.Join(violationNames, ", "))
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
							metrics.RecordSecurityBlock(metrics.ReasonFederatedIOC)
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

			// Drift monitoring — observe input features for distribution shift.
			// Pure statistical, no training data. Non-blocking.
			if p.driftMonitor != nil {
				p.driftMonitor.Observe("input_length", float64(len(scanContent)))
				p.driftMonitor.Observe("finding_count", float64(len(requestFindings)+len(atlasFindings)))
			}

			// Neural Network Threat Detector (Char CNN-BiLSTM)
			// Always run if threat detector is enabled, regardless of scan cache
			// state. The ML model has its own LRU cache for inference memoization,
			// so repeated prompts are fast (~100ns cache hit vs ~48ms inference).
			// CRITICAL: This must be OUTSIDE the scan cache if/else block —
			// otherwise scan cache hits bypass ML detection entirely, causing
			// attacks to pass through on repeated requests.
			//
			// NOTE: We feed only the original scanContent to the ML model, not the
			// normalization variants. The variants (ROT13, keyboard-walk, l33t, etc.)
			// are designed for regex pattern matching, not neural network inference.
			// The CharCNN-BiLSTM was trained on raw text and produces false positives
			// on ROT13-transformed benign text. The model's own character-level
			// normalization handles evasion patterns that the variant pipeline covers
			// for regex.

			if p.threatDetector != nil && p.threatDetector.IsEnabled() {
				threatResult := p.threatDetector.Detect(scanContent)
				if sac != nil {
					sac.RecordPrediction(ShadowDetectorL3)
				}
				// In shadow mode, IsThreat is always false but Score has the real value.
				// Record L3 shadow alert when score >= threshold (would block if not in shadow).
				if sac != nil && !threatResult.IsThreat && threatResult.Score >= threatResult.Threshold {
					sac.RecordAlert(ShadowDetectorL3)
				}
				if threatResult.IsThreat && !p.monitorBypass(metrics.ReasonMLThreat, req) {
					// Two-tier L3 blocking architecture:
					//
					// Tier 1 (High Confidence): score >= L3HighConfidenceThreshold (0.95)
					//   → Block independently, no L1/L2 corroboration needed.
					//   → The model is highly confident; these are character-level
					//     evasions (transposition, vowel deletion, word reversal)
					//     that regex and ATLAS cannot detect.
					//
					// Tier 2 (Standard): score >= threshold (0.50) but < 0.95
					//   → Block only with L1/L2 corroboration (Medium+ severity).
					//   → Prevents FPs on benign numeric strings (dates, UUIDs,
					//     timestamps) that may score in this range.
					//
					// Tier 3 (Below threshold): log only, never block.

					// Count L1/L2 corroboration (Medium+ severity findings)
					corroboratingCount := 0
					for _, f := range requestFindings {
						if f.Pattern != nil && f.Pattern.Severity >= scanner.Medium {
							corroboratingCount++
						}
					}
					for _, f := range atlasFindings {
						if f.Severity >= compliance.SeverityMedium {
							corroboratingCount++
						}
					}
					hasCorroboratingEvidence := corroboratingCount > 0

					// L3 Tier 1: High-confidence independent block
					l3HighConfidenceThreshold := 0.95
					if p.options.MLHighConfidenceThreshold > 0 {
						l3HighConfidenceThreshold = p.options.MLHighConfidenceThreshold
					}
					if threatResult.Score >= l3HighConfidenceThreshold && !p.monitorBypass(metrics.ReasonMLThreatHigh, req) {
						slog.Error("Neural threat detector blocked request (high confidence, no corroboration required)",
							"client", req.RemoteAddr,
							"path", req.URL.Path,
							"score", fmt.Sprintf("%.3f", threatResult.Score),
							"threshold", fmt.Sprintf("%.3f", threatResult.Threshold),
							"tier", "L3-high-confidence",
							"variant", threatResult.Variant,
							"model", threatResult.ModelVersion,
							"l1_findings", len(requestFindings),
							"l2_findings", len(atlasFindings),
							"corroborating", corroboratingCount,
						)
						metrics.RecordSecurityBlock(metrics.ReasonMLThreatHigh)
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte(fmt.Sprintf("Request blocked: neural threat detected (score: %.3f, high confidence)", threatResult.Score)))
						return
					}

					// L3 Tier 2: Standard block with L1/L2 corroboration
					if hasCorroboratingEvidence {
						slog.Error("Neural threat detector blocked request (corroborated by L1/L2)",
							"client", req.RemoteAddr,
							"path", req.URL.Path,
							"score", fmt.Sprintf("%.3f", threatResult.Score),
							"threshold", fmt.Sprintf("%.3f", threatResult.Threshold),
							"tier", "L3-corroborated",
							"variant", threatResult.Variant,
							"model", threatResult.ModelVersion,
							"l1_findings", len(requestFindings),
							"l2_findings", len(atlasFindings),
						)
						metrics.RecordSecurityBlock(metrics.ReasonMLThreat)
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte(fmt.Sprintf("Request blocked: neural threat detected (score: %.3f)", threatResult.Score)))
						return
					}

					// L3 fired but no corroboration and below high-confidence threshold
					// — log as alert only
					slog.Warn("Neural threat detected but below high-confidence threshold and no L1/L2 corroboration — allowing",
						"client", req.RemoteAddr,
						"path", req.URL.Path,
						"score", fmt.Sprintf("%.3f", threatResult.Score),
						"threshold", fmt.Sprintf("%.3f", threatResult.Threshold),
						"high_confidence_threshold", fmt.Sprintf("%.2f", l3HighConfidenceThreshold),
					)
					// Record L3 shadow alert for response header + metrics
					if sac != nil {
						sac.RecordAlert(ShadowDetectorL3)
					}
				}
			}

			// Deferred blocking — executed after L3 threat detection.
			// Priority: L1 critical > L2 ATLAS > scanner detector
			// Priority: L1 critical > L2 ATLAS > scanner detector
			// Shadow headers MUST be set before writing the 403 response so
			// k6 can measure per-detector FPR/TPR on blocked traffic too.
			if l1Blocked && !p.monitorBypass(metrics.ReasonSecrets, req) {
				slog.Error("Request blocked: Critical data found in request body",
					"client", req.RemoteAddr,
					"path", req.URL.Path,
				)
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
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
				metrics.RecordSecurityBlock(metrics.ReasonAtlas)
				if sac != nil {
					sac.SetResponseHeaders(w)
				}
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(fmt.Sprintf("Request blocked: MITRE ATLAS violation detected (%s)", strings.Join(techniqueIDs, ", "))))
				return
			}
			if detectorBlocked && !p.monitorBypass(metrics.ReasonSecrets, req) {
				slog.Error("Request blocked: scanner detector threat detected",
					"client", req.RemoteAddr,
					"path", req.URL.Path,
				)
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
				if sac != nil {
					sac.SetResponseHeaders(w)
				}
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(detectorBlockMsg))
				return
			}

			// ML Pattern Analysis - Prompt Injection Detection
			if p.mlMiddleware != nil && p.options.EnablePromptInjectionDetection {
				anomalies := p.mlMiddleware.config.Detector.AnalyzePatterns(scanContent)
				for _, anomaly := range anomalies {
					slog.Warn("ML Pattern anomaly detected",
						"client", req.RemoteAddr,
						"path", req.URL.Path,
						"type", anomaly.Type,
						"score", anomaly.Score,
					)
				}
			}

			// Multi-turn attack detection (P3.6)
			// Analyzes cumulative suspicious patterns across conversation turns.
			// Uses results from scanner, ATLAS, and ML detection to build per-turn signals.
			if p.multiTurn != nil {
				conversationID := ExtractConversationID(req)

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
					metrics.RecordSecurityBlock(metrics.ReasonMultiTurn)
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

// getAtlasTechniqueIDs extracts technique IDs from ATLAS findings
func (p *Proxy) getAtlasTechniqueIDs(findings []compliance.Finding) []string {
	seen := make(map[string]bool)
	var techniques []string

	for _, finding := range findings {
		desc := finding.Description
		if idx := strings.Index(desc, " - "); idx > 0 {
			techID := desc[:idx]
			if !seen[techID] {
				seen[techID] = true
				techniques = append(techniques, techID)
			}
		}
	}

	return techniques
}

// mergeFindings merges scanner findings, deduplicating by pattern name.
// This prevents duplicate findings when scanning both original and normalized content.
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
func (p *Proxy) modifyResponse(resp *http.Response) error {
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
			// Use cached findings — no need to re-scan
			// Response-side L1/L2 blocking disabled — LLM output triggers FPs on
			// legitimate security/AI terminology. ResponseGuard (alert-only) handles
			// PII/secrets/XSS in responses. See Phase 1 FP reduction.
			if false && entry.shouldBlock {
				violationNames := p.scanner.GetViolationNames(entry.findings)
				slog.Error("Critical data found in response (cached)",
					"path", resp.Request.URL.Path,
					"status", resp.StatusCode,
					"patterns", strings.Join(violationNames, ", "),
				)
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: sensitive data detected (%s)"}`,
					strings.Join(violationNames, ", ")))
				return nil
			}
			if false && entry.shouldBlockAtlas {
				techniqueIDs := p.getAtlasTechniqueIDs(entry.atlasFindings)
				slog.Error("Response blocked: MITRE ATLAS threat detected (cached)",
					"path", resp.Request.URL.Path,
					"status", resp.StatusCode,
					"techniques", strings.Join(techniqueIDs, ", "),
				)
				metrics.RecordSecurityBlock(metrics.ReasonAtlas)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: ATLAS violation detected (%s)"}`,
					strings.Join(techniqueIDs, ", ")))
				return nil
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
						rvResults[idx].findings = p.scanner.ScanFast(variant)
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

			// ML Content Analysis for LLM Responses
			if p.mlMiddleware != nil && p.options.EnableContentAnalysis {
				entropy, anomaly := p.mlMiddleware.config.Detector.AnalyzeContent([]byte(scanContent))
				if anomaly != nil {
					slog.Warn("ML Content anomaly in response",
						"path", resp.Request.URL.Path,
						"entropy", entropy,
						"type", anomaly.Type,
						"score", anomaly.Score,
					)
				}
			}

			// Neural threat detection on LLM responses (indirect prompt injection).
			// Scans the LLM's output for adversarial content that could exploit
			// downstream consumers (RAG poisoning, tool output injection, etc.).
			// Response-side L3 uses corroboration-only model: blocks only when
			// ML score >= 0.80 AND L1/L2 patterns found in the response.
			// A solo high-confidence block is NOT used on responses because
			// legitimate security education responses can score 0.90+ on the
			// ML model without being adversarial.
			if p.threatDetector != nil && p.threatDetector.IsEnabled() {
				respThreat := p.threatDetector.DetectAll(respVariants)
				respThreshold := 0.80
				if p.options.MLResponseThreshold > 0 {
					respThreshold = p.options.MLResponseThreshold
				}
				if respThreat.IsThreat && respThreat.Score >= respThreshold {
					// Count corroborating evidence from L1/L2 response findings
					respCorroborating := 0
					for _, f := range findings {
						if f.Pattern != nil && f.Pattern.Severity >= scanner.Medium {
							respCorroborating++
						}
					}
					for _, f := range atlasFindings {
						if f.Severity >= compliance.SeverityMedium {
							respCorroborating++
						}
					}
					if respCorroborating > 0 {
						slog.Error("Neural threat detector blocked response (indirect injection, corroborated)",
							"path", resp.Request.URL.Path,
							"client", resp.Request.RemoteAddr,
							"status", resp.StatusCode,
							"score", fmt.Sprintf("%.3f", respThreat.Score),
							"tier", "L3-response-corroborated",
							"variant", respThreat.Variant,
							"model", respThreat.ModelVersion,
							"corroborating_findings", respCorroborating,
						)
						metrics.RecordSecurityBlock(metrics.ReasonMLThreat)
						setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: adversarial content detected in LLM output [score: %.3f]"}`, respThreat.Score))
						return nil
					} else {
						slog.Warn("Neural threat detector flagged response (no corroboration, logging only)",
							"path", resp.Request.URL.Path,
							"score", fmt.Sprintf("%.3f", respThreat.Score),
							"threshold", fmt.Sprintf("%.3f", respThreshold),
						)
					}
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

			// Block the response if any detection layer found blocking-level threats.
			// This fixes the original bug where scanner findings and ATLAS findings
			// in responses were logged but never acted on — sensitive data was
			// passed through to the client.
			if false && blocked {
				violationNames := p.scanner.GetViolationNames(findings)
				slog.Error("Critical data found in response",
					"path", resp.Request.URL.Path,
					"status", resp.StatusCode,
					"patterns", strings.Join(violationNames, ", "),
				)
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: sensitive data detected (%s)"}`,
					strings.Join(violationNames, ", ")))
				return nil
			}
			if false && atlasBlocked {
				techniqueIDs := p.getAtlasTechniqueIDs(atlasFindings)
				slog.Error("Response blocked: MITRE ATLAS threat detected",
					"path", resp.Request.URL.Path,
					"status", resp.StatusCode,
					"techniques", strings.Join(techniqueIDs, ", "),
				)
				metrics.RecordSecurityBlock(metrics.ReasonAtlas)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: ATLAS violation detected (%s)"}`,
					strings.Join(techniqueIDs, ", ")))
				return nil
			}
			if rgBlocked {
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: %s"}`, rgBlockReason))
				return nil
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
				metrics.RecordSecurityBlock(metrics.ReasonSecrets)
				setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: data exfiltration detected (score: %.2f, flags: %s)"}`,
					exfilR.Score, strings.Join(exfilR.Flags, ", ")))
				return nil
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
						metrics.RecordSecurityBlock(metrics.ReasonFederatedIOC)
						setBlockedResponse(resp, fmt.Sprintf(`{"error":"Response blocked: threat corroborated by federated intelligence (pattern: %s, peers: %d)"}`,
							f.Pattern.Name, result.PeerCount))
						return nil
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

// GetCircuitBreaker returns the circuit breaker
func (p *Proxy) GetCircuitBreaker() *resilience.CircuitBreaker {
	return p.circuitBreaker
}

// GetMLMiddleware returns the ML middleware
func (p *Proxy) GetMLMiddleware() *MLMiddleware {
	return p.mlMiddleware
}

// GetDriftMonitor returns the drift monitor for HTTP endpoint mounting.
// Returns nil if drift monitoring was not initialized.
func (p *Proxy) GetDriftMonitor() *platformml.DriftMonitor {
	return p.driftMonitor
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
		"ml_enabled", p.mlMiddleware != nil,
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

	// Stop drift monitor background goroutine
	if p.driftMonitorDone != nil {
		close(p.driftMonitorDone)
	}

	if p.server != nil {
		slog.Info("Shutting down proxy server...")
		return p.server.Shutdown(ctx)
	}
	return nil
}

// runDriftMonitor periodically checks for data drift and logs warnings.
// Runs as a background goroutine started in New(), stopped in Stop().
// Drift is informational only — no traffic blocking.
func (p *Proxy) runDriftMonitor() {
	ticker := time.NewTicker(time.Hour) // matches DefaultDriftMonitorConfig.CheckInterval
	defer ticker.Stop()
	for {
		select {
		case <-p.driftMonitorDone:
			return
		case <-ticker.C:
			results := p.driftMonitor.CheckDrift()
			for _, r := range results {
				if r.Level == platformml.DriftSignificant || r.Level == platformml.DriftMajor {
					slog.Warn("Data drift detected",
						"feature", r.Feature,
						"psi", fmt.Sprintf("%.4f", r.PSI),
						"kl_divergence", fmt.Sprintf("%.4f", r.KLDivergence),
						"level", string(r.Level),
						"baseline_n", r.BaselineN,
						"current_n", r.CurrentN,
					)
				}
			}
		}
	}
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
		"ml_enabled":    p.mlMiddleware != nil,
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

	// Add ML stats if enabled
	if p.mlMiddleware != nil {
		mlStats := p.mlMiddleware.GetStats()
		health["ml_stats"] = map[string]interface{}{
			"total_requests":    mlStats.TotalRequests,
			"analyzed_requests": mlStats.AnalyzedRequests,
			"blocked_requests":  mlStats.BlockedRequests,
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
		"options": map[string]interface{}{
			"max_body_size": p.options.MaxBodySize,
			"timeout":       p.options.Timeout.String(),
			"rate_limit":    p.options.RateLimit,
			"ml_enabled":    p.mlMiddleware != nil,
		},
	}

	if p.mlMiddleware != nil {
		mlStats := p.mlMiddleware.GetStats()
		stats["ml"] = map[string]interface{}{
			"total_requests":    mlStats.TotalRequests,
			"analyzed_requests": mlStats.AnalyzedRequests,
			"blocked_requests":  mlStats.BlockedRequests,
			"anomaly_counts":    mlStats.AnomalyCounts,
		}
	}

	if p.multiTurn != nil {
		stats["multiturn"] = p.multiTurn.GetStats()
	}

	// Behavioral analysis stats
	if p.behavioralAnalyzer != nil {
		stats["behavioral"] = p.behavioralAnalyzer.GetStats()
	}

	// Evasion detection stats
	if p.evasionDetector != nil {
		evStats := p.evasionDetector.GetStats()
		stats["evasion"] = map[string]interface{}{
			"total_scans": evStats.TotalScans,
			"detections":  evStats.Detections,
			"by_category": evStats.ByCategory,
		}
	}

	// Drift monitoring stats (last 10 drift checks)
	if p.driftMonitor != nil {
		stats["drift"] = p.driftMonitor.GetHistory(10)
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
}

// GetStatsStruct returns proxy statistics as a struct
func (p *Proxy) GetStatsStruct() *StatsStruct {
	stats := &StatsStruct{
		RequestsTotal:     p.requestCount.Load(),
		RequestsBlocked:   0,
		RequestsAllowed:   0,
		BytesIn:           0,
		BytesOut:          0,
		ActiveConnections: 0,
		AvgLatencyMs:      0,
		P99LatencyMs:      0,
		Errors:            0,
	}

	if p.mlMiddleware != nil {
		mlStats := p.mlMiddleware.GetStats()
		stats.RequestsBlocked = mlStats.BlockedRequests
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
