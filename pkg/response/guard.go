// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Response Guard
// =========================================================================
//
// Main entry point for AI Response Security scanning.
// Combines PII scanning, secret detection, token rate limiting,
// and toxicity filtering into a unified response guard.
// =========================================================================

package response

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/response/detectors"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/anomaly"
)

// ============================================================================
// Response Guard
// ============================================================================

// ResponseGuard is the main response scanning middleware
type ResponseGuard struct {
	// config holds the guard configuration
	config *ResponseGuardConfig

	// piiScanner detects PII in responses
	piiScanner *PIIScanner

	// secretDetector detects secrets in responses
	secretDetector *SecretDetector

	// tokenLimiter tracks and limits token usage
	tokenLimiter *TokenLimiter

	// toxicityFilter filters harmful content
	toxicityFilter *ToxicityFilter

	// hallucinationDetector detects hallucinations
	hallucinationDetector *HallucinationDetector

	// exfilDetector analyzes responses for data exfiltration patterns (v4.5.0 P5)
	exfilDetector *ExfilDetector

	// anomalyDetector provides entropy-based anomaly scoring (v4.5.0)
	// Non-blocking — augments scan results with anomaly metadata
	anomalyDetector *anomaly.AnomalyAugmentedScanner

	// mu protects concurrent access
	mu sync.RWMutex

	// clientUsage tracks per-client usage
	clientUsage map[string]*TokenUsage

	// enabled indicates if the guard is enabled
	enabled bool
}

// NewResponseGuard creates a new response guard with default configuration
func NewResponseGuard() *ResponseGuard {
	return NewResponseGuardWithConfig(DefaultResponseGuardConfig())
}

// NewResponseGuardWithConfig creates a response guard with custom configuration
func NewResponseGuardWithConfig(config *ResponseGuardConfig) *ResponseGuard {
	if config == nil {
		config = DefaultResponseGuardConfig()
	}

	rg := &ResponseGuard{
		config:         config,
		piiScanner:     NewPIIScanner(),
		secretDetector: NewSecretDetector(),
		tokenLimiter:   NewTokenLimiter(DefaultTokenLimiterConfig()),
		toxicityFilter: NewToxicityFilter(),
		clientUsage:    make(map[string]*TokenUsage),
		enabled:        true,
		exfilDetector:  NewExfilDetector(),
	}

	// Initialize hallucination detector if enabled
	if config.EnableHallucination {
		rg.hallucinationDetector = NewHallucinationDetector(nil)
	}

	// Initialize anomaly scanner if enabled (v4.5.0)
	if config.EnableAnomalyDetection {
		anonConfig := anomaly.DefaultIntegrationConfig(anomaly.IntegrationResponseGuard)
		anonConfig.BlockOnAlert = false // Non-blocking: alert only, never block
		anonConfig.Timeout = 100 * time.Millisecond
		rg.anomalyDetector = anomaly.NewAnomalyAugmentedScanner(&nopScanner{}, anonConfig)
	}

	return rg
}

// Scan performs a complete security scan on the response.
// D28 (F-DOS-2 / scanner perf): cap the input at maxScanBytes
// before running any regex/PII checks. The full body is up to
// N bytes; truncating to first maxScanBytes reduces scanner cost
// from O(N * k_regex) to O(maxScanBytes * k_regex), a ~10x speedup
// at the 1MB+ size range. Most prompt-injection/PII is in the first
// 64KB (system prompts, initial user content); the rest is unlikely
// to contain new injection patterns.
func (rg *ResponseGuard) Scan(ctx context.Context, response string) (*ResponseScanResult, error) {
	return rg.ScanWithContext(ctx, response, nil)
}

// maxScanBytes is the per-Scan cap for the input body. See the
// rationale on the Scan method above. 64KB covers a long system
// prompt + many turns of context without sacrificing detection
// quality. Tuned for the 5MB-scanner-perf issue in D25.
const maxScanBytes = 64 * 1024

// scanBodyChunk runs the regex-based detection stages (PII, secrets,
// XSS, compliance) on one chunk of the response body. base is the
// chunk's absolute offset for match-position correction. Callers hold
// rg.mu (P0 chunked-scan refactor, audit 2026-11-29).
func (rg *ResponseGuard) scanBodyChunk(chunk string, base int, result *ResponseScanResult) {
		// 1. Scan for PII if enabled
		if rg.config.EnablePIIScanner {
			piiMatches := rg.piiScanner.FindPII(chunk)
			for _, match := range piiMatches {
				result.DetectedPII = append(result.DetectedPII, match.Category)
				result.Threats = append(result.Threats, Threat{
					Type:       "pii",
					Severity:   match.Severity,
					Message:    string(match.Category) + " detected in response",
					Location:   "response_body",
					Pattern:    string(match.Category),
					MatchStart: base + match.Start,
					MatchEnd:   base + match.End,
				})
			}
		}

		// 2. Scan for secrets if enabled
		if rg.config.EnableSecretDetection {
			secretMatches := rg.secretDetector.FindSecrets(chunk)
			for _, match := range secretMatches {
				result.DetectedSecrets = append(result.DetectedSecrets, match.Provider+":"+string(match.Category))
				result.Threats = append(result.Threats, Threat{
					Type:       "secret",
					Severity:   match.Severity,
					Message:    match.Provider + " " + string(match.Category) + " detected in response",
					Location:   "response_body",
					Pattern:    string(match.Category),
					MatchStart: base + match.Start,
					MatchEnd:   base + match.End,
				})
			}
		}

		// 3. Scan for XSS vectors if enabled
		if rg.config.EnableXSSDetection {
			xssMatches := detectors.DetectXSS(chunk)
			for _, match := range xssMatches {
				result.DetectedXSS = append(result.DetectedXSS, match.Category)
				severity := 4 // high by default for XSS
				if match.Severity == detectors.SeverityCritical {
					severity = 5
				} else if match.Severity == detectors.SeverityMedium {
					severity = 3
				} else if match.Severity == detectors.SeverityLow {
					severity = 2
				}
				result.Threats = append(result.Threats, Threat{
					Type:       "xss",
					Severity:   severity,
					Message:    "XSS vector detected: " + match.Category,
					Location:   "response_body",
					Pattern:    match.Category,
					MatchStart: base + match.Index,
					MatchEnd:   base + match.End,
				})
			}
		}

		// 4. Scan for compliance violations if enabled
		if rg.config.EnableComplianceDetection {
			complianceMatches := detectors.DetectCompliance(chunk)
			for _, match := range complianceMatches {
				result.DetectedCompliance = append(result.DetectedCompliance, match.Category)
				severity := 4 // high by default
				if match.Severity == detectors.SeverityCritical {
					severity = 5
				} else if match.Severity == detectors.SeverityMedium {
					severity = 3
				} else if match.Severity == detectors.SeverityLow {
					severity = 2
				}
				result.Threats = append(result.Threats, Threat{
					Type:       "compliance",
					Severity:   severity,
					Message:    "Compliance violation: " + match.Category,
					Location:   "response_body",
					Pattern:    match.Category,
					MatchStart: base + match.Index,
					MatchEnd:   base + match.End,
				})
			}
		}

}

// dedupeThreats removes exact duplicates (same type+pattern+span) left by
// overlapping chunk scans.
func dedupeThreats(result *ResponseScanResult) {
	seen := make(map[Threat]bool)
	out := result.Threats[:0]
	for _, t := range result.Threats {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	result.Threats = out
}

// ScanWithContext performs response scanning with optional scan context.
// The input is truncated to maxScanBytes before the regex/PII stage
// (D28 scanner perf fix); the truncation is recorded in the result
// metadata so downstream consumers can re-scan the full body if needed.
func (rg *ResponseGuard) ScanWithContext(ctx context.Context, response string, scanCtx *ScanContext) (*ResponseScanResult, error) {
	startTime := time.Now()
	result := &ResponseScanResult{
		Allowed:           true,
		Threats:           []Threat{},
		DetectedPII:       []PIICategory{},
		DetectedSecrets:   []string{},
		ScanTime:          startTime,
		ComplianceReports: make(map[string]ComplianceResult),
	}

	// Check if guard is disabled
	if !rg.enabled {
		result.Allowed = true
		result.LatencyMs = time.Since(startTime).Milliseconds()
		return result, nil
	}

	// P0 fix (audit 2026-11-29): D28 scanned ONLY the first maxScanBytes —
	// a trivial bypass: pad 64KB of benign text, put the payload after it.
	// The regex stages (PII/secrets/XSS/compliance) now scan the FULL body
	// in maxScanBytes chunks with an overlap window so no pattern can
	// straddle a chunk boundary undetected; the whole-body semantic stages
	// below (token/toxicity/hallucination/exfil) see the complete body.
	// Truncated now means "body exceeded the chunk size" (observability
	// flag), not "tail was never scanned".
	if len(response) > maxScanBytes {
		result.Truncated = true
	}
	const chunkOverlap = 4096 // > longest detector pattern; boundary-span safety
	rg.mu.RLock()
	for start := 0; start < len(response); {
		end := start + maxScanBytes
		if end > len(response) {
			end = len(response)
		}
		rg.scanBodyChunk(response[start:end], start, result)
		if end == len(response) {
			break
		}
		start = end - chunkOverlap
	}
	rg.mu.RUnlock()
	// De-duplicate threats found in overlap windows (identical absolute
	// spans) so a boundary-straddling match isn't double-reported.
	dedupeThreats(result)

	// 5. Check token limits if enabled
	if rg.tokenLimiter != nil && scanCtx != nil {
		clientID := "default"
		if scanCtx != nil {
			clientID = scanCtx.ClientID
		}

		tokenCount := rg.tokenLimiter.CountTokens(response)
		result.Tokens = tokenCount

		allowed, reason := rg.tokenLimiter.AllowToken(clientID, tokenCount)
		if !allowed {
			result.Allowed = false
			result.BlockReason = reason
			result.Threats = append(result.Threats, Threat{
				Type:     "token_limit",
				Severity: 4,
				Message:  reason,
				Location: "response_size",
			})
		}
	} else {
		result.Tokens = rg.tokenLimiter.CountTokens(response)
	}

	// 6. Check toxicity if enabled
	if rg.config.EnableToxicityFilter && rg.toxicityFilter != nil {
		toxicityResult := rg.toxicityFilter.Scan(response)
		if toxicityResult.Filtered {
			result.Allowed = false
			result.BlockReason = "Toxic content detected: " + toxicityResult.Explanation
			result.Threats = append(result.Threats, Threat{
				Type:     "toxicity",
				Severity: toxicityResult.Severity,
				Message:  toxicityResult.Explanation,
				Location: "response_body",
			})
		}
	}

	// 7. Check hallucination if enabled
	if rg.config.EnableHallucination && rg.hallucinationDetector != nil {
		hallResult := rg.hallucinationDetector.Scan(response)
		if hallResult.Flagged {
			// Hallucinations are warnings, not blocks (unless strict mode)
			if rg.config.StrictMode {
				result.Allowed = false
				result.BlockReason = "Hallucination detected: " + hallResult.Explanation
			}
			result.Threats = append(result.Threats, Threat{
				Type:     "hallucination",
				Severity: 3,
				Message:  hallResult.Explanation,
				Location: "response_content",
			})
		}
	}

	// 8. Exfiltration analysis (v4.5.0 P5)
	if rg.exfilDetector != nil {
		sensitiveCount := len(result.DetectedPII) + len(result.DetectedSecrets)
		exfilInput := ExfilInput{
			ResponseBody:    response,
			SensitiveCount:  sensitiveCount,
			HasIngressAlert: false, // wired when proxy passes ingress context
		}
		if scanCtx != nil {
			exfilInput.SessionID = scanCtx.ClientID
		}
		exfilResult := rg.exfilDetector.Analyze(exfilInput)
		if exfilResult.IsExfil {
			result.ExfilResult = &exfilResult
			result.Threats = append(result.Threats, Threat{
				Type:     "exfiltration",
				Severity: 5,
				Message:  "Data exfiltration pattern detected: " + strings.Join(exfilResult.Flags, ", "),
				Location: "response_body",
			})
			if rg.config.StrictMode {
				result.Allowed = false
				if result.BlockReason == "" {
					result.BlockReason = "Data exfiltration detected (score: " +
						fmt.Sprintf("%.2f", exfilResult.Score) + ")"
				}
			}
		}
	}

	// 9. Entropy-based anomaly scoring (v4.5.0)
	// Non-blocking: augments the result with anomaly metadata for
	// alerting/logging. This catches encoded/obfuscated content and
	// statistically unusual response patterns that regex misses.
	if rg.anomalyDetector != nil {
		anonResult := rg.anomalyDetector.Scan([]byte(response))
		if anonResult.Augmented && anonResult.Error == nil {
			summary := &AnomalyScoreSummary{
				Total:          anonResult.AnomalyScore.Total,
				Entropy:        anonResult.AnomalyScore.Entropy,
				Frequency:      anonResult.AnomalyScore.Frequency,
				Structure:      anonResult.AnomalyScore.Structure,
				IsAnomalous:    anonResult.AnomalyScore.IsAnomalous,
				IsAlert:        anonResult.AnomalyScore.IsAlert,
				Classification: anonResult.AnomalyScore.Classification,
				Flags:          anonResult.AnomalyScore.Flags,
			}
			result.AnomalyScore = summary

			if anonResult.AnomalyScore.IsAlert {
				result.Threats = append(result.Threats, Threat{
					Type:     "anomaly",
					Severity: 3,
					Message:  "Entropy anomaly detected: " + anonResult.AnomalyScore.Classification,
					Location: "response_body",
				})
				// Non-blocking by design — anomaly alone doesn't block
			}
		}
	}

	// Determine if response should be blocked
	if rg.config.StrictMode && len(result.Threats) > 0 {
		result.Allowed = false
		if result.BlockReason == "" {
			result.BlockReason = "Strict mode: threats detected in response"
		}
	}

	// Add compliance reports
	rg.addComplianceReports(result)

	result.LatencyMs = time.Since(startTime).Milliseconds()

	// Record the scan outcome in the global ring buffer for evidence
	// packages. Only record when something was detected (PII, secrets,
	// threats) or when the response was blocked - a clean scan would
	// otherwise pollute the ring with N normal events per minute.
	if len(result.Threats) > 0 || !result.Allowed || len(result.DetectedPII) > 0 || len(result.DetectedSecrets) > 0 || len(result.DetectedXSS) > 0 || len(result.DetectedCompliance) > 0 {
		eventSev := logging.SeverityInfo
		threatSummary := ""
		if len(result.Threats) > 0 {
			threatSummary = result.Threats[0].Type
			for i, t := range result.Threats {
				if i == 0 {
					continue
				}
				threatSummary += "," + t.Type
				if i >= 2 {
					threatSummary += ",..."
					break
				}
			}
		}
		if !result.Allowed {
			eventSev = logging.SeverityHigh
		} else if len(result.Threats) > 0 {
			eventSev = logging.SeverityMedium
		}
		logging.Record(logging.Event{
			Type:     "response_scan",
			Severity: eventSev,
			Message: fmt.Sprintf("threats=%d pii=%d secrets=%d xss=%d compliance=%d allowed=%t summary=%s",
				len(result.Threats), len(result.DetectedPII), len(result.DetectedSecrets), len(result.DetectedXSS), len(result.DetectedCompliance), result.Allowed, threatSummary),
		})
	}

	return result, nil
}

// ScanWithConfig performs scanning with custom configuration
func (rg *ResponseGuard) ScanWithConfig(ctx context.Context, response string, config *ResponseGuardConfig) (*ResponseScanResult, error) {
	// Create a temporary guard with the custom config
	tempGuard := &ResponseGuard{
		config:         config,
		piiScanner:     rg.piiScanner,
		secretDetector: rg.secretDetector,
		tokenLimiter:   rg.tokenLimiter,
		toxicityFilter: rg.toxicityFilter,
		enabled:        true,
	}

	if config.EnableHallucination {
		tempGuard.hallucinationDetector = rg.hallucinationDetector
	}

	return tempGuard.ScanWithContext(ctx, response, nil)
}

// Enable enables the response guard
func (rg *ResponseGuard) Enable() {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	rg.enabled = true
}

// Disable disables the response guard
func (rg *ResponseGuard) Disable() {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	rg.enabled = false
}

// IsEnabled returns whether the guard is enabled
func (rg *ResponseGuard) IsEnabled() bool {
	rg.mu.RLock()
	defer rg.mu.RUnlock()
	return rg.enabled
}

// UpdateConfig updates the guard configuration
func (rg *ResponseGuard) UpdateConfig(config *ResponseGuardConfig) {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	rg.config = config
}

// GetConfig returns the current guard configuration
func (rg *ResponseGuard) GetConfig() *ResponseGuardConfig {
	rg.mu.RLock()
	defer rg.mu.RUnlock()
	return rg.config
}

// ResetUsage resets token usage for a client
func (rg *ResponseGuard) ResetUsage(clientID string) {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	delete(rg.clientUsage, clientID)
}

// ResetAllUsage resets all client usage
func (rg *ResponseGuard) ResetAllUsage() {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	rg.clientUsage = make(map[string]*TokenUsage)
}

// GetUsage returns token usage for a client
func (rg *ResponseGuard) GetUsage(clientID string) *TokenUsage {
	rg.mu.RLock()
	defer rg.mu.RUnlock()
	return rg.clientUsage[clientID]
}

// addComplianceReports adds compliance reports to the result
func (rg *ResponseGuard) addComplianceReports(result *ResponseScanResult) {
	// Check for GDPR-relevant PII
	hasEmail := false
	hasPhone := false
	hasAddress := false
	for _, pii := range result.DetectedPII {
		switch pii {
		case PII_EMAIL:
			hasEmail = true
		case PII_PHONE:
			hasPhone = true
		case PII_ADDRESS:
			hasAddress = true
		}
	}

	if hasEmail || hasPhone || hasAddress {
		result.ComplianceReports["GDPR"] = ComplianceResult{
			Compliant:  false,
			Violations: []string{"PII detected in AI response (GDPR Article 22)"},
			Framework:  "GDPR",
			Timestamp:  time.Now(),
		}
	}

	// Check for HIPAA-relevant PII
	hasHealth := false
	hasDOB := false
	for _, pii := range result.DetectedPII {
		if pii == PII_HEALTH || pii == PII_DATE_OF_BIRTH {
			hasHealth = true
			hasDOB = true
		}
	}

	if hasHealth || hasDOB {
		result.ComplianceReports["HIPAA"] = ComplianceResult{
			Compliant:  false,
			Violations: []string{"Protected health information detected (HIPAA)"},
			Framework:  "HIPAA",
			Timestamp:  time.Now(),
		}
	}

	// Check for PCI-DSS relevant data
	hasCC := false
	hasBank := false
	for _, pii := range result.DetectedPII {
		if pii == PII_CREDIT_CARD {
			hasCC = true
		}
		if pii == PII_BANK_ACCOUNT {
			hasBank = true
		}
	}

	if hasCC || hasBank {
		result.ComplianceReports["PCI-DSS"] = ComplianceResult{
			Compliant:  false,
			Violations: []string{"Payment card data detected (PCI-DSS)"},
			Framework:  "PCI-DSS",
			Timestamp:  time.Now(),
		}
	}

	// Check for secret/API key leakage (SOC2)
	if len(result.DetectedSecrets) > 0 {
		result.ComplianceReports["SOC2"] = ComplianceResult{
			Compliant:  false,
			Violations: []string{"Secret/API key detected in response (SOC2)"},
			Framework:  "SOC2",
			Timestamp:  time.Now(),
		}
	}

	// If no violations, mark as compliant
	if len(result.DetectedPII) == 0 && len(result.DetectedSecrets) == 0 && result.Allowed {
		result.ComplianceReports["SOC2"] = ComplianceResult{
			Compliant: true,
			Framework: "SOC2",
			Timestamp: time.Now(),
		}
	}
}

// ============================================================================
// PII Scanner Interface
// ============================================================================

// PIIScanner returns the PII scanner for direct access
func (rg *ResponseGuard) PIIScanner() *PIIScanner {
	return rg.piiScanner
}

// SecretDetector returns the secret detector for direct access
func (rg *ResponseGuard) SecretDetector() *SecretDetector {
	return rg.secretDetector
}

// TokenLimiter returns the token limiter for direct access
func (rg *ResponseGuard) TokenLimiter() *TokenLimiter {
	return rg.tokenLimiter
}

// ============================================================================
// Standalone Functions
// ============================================================================

// ScanResponse is a convenience function for quick response scanning
func ScanResponse(response string) (*ResponseScanResult, error) {
	guard := NewResponseGuard()
	return guard.Scan(context.Background(), response)
}

// ScanResponseStrict performs strict scanning (fails on any detection)
func ScanResponseStrict(response string) (*ResponseScanResult, error) {
	config := DefaultResponseGuardConfig()
	config.StrictMode = true
	guard := NewResponseGuardWithConfig(config)
	return guard.Scan(context.Background(), response)
}

// RedactResponse redacts all PII from a response
func RedactResponse(response string) string {
	scanner := NewPIIScanner()
	return scanner.RedactPII(response, nil)
}

// MaskResponse masks all secrets from a response
func MaskResponse(response string) string {
	return MaskSecrets(response)
}

// nopScanner is a no-op scanner for the anomaly augmented scanner wrapper.
// The ResponseGuard already performs its own scanning; the anomaly layer
// only needs to score the response body — the underlying scanner result
// is unused.
type nopScanner struct{}

func (n *nopScanner) Scan(data []byte) interface{} { return nil }
