// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-scanner/pkg/scanner/scanner.go
// (ScanOptions-driven artifact orchestration — ScanArtifact/ScanArtifacts/
// detectAll/applyFilters/cache conversions — ported 2026-11-26, Phase 1D
// wiring. ML layers omitted: neural ML is withdrawn platform-wide
// 2026-11-23 and can never re-enable, so only the regex + entropy layers
// run. Findings are materialized as scanner.GitFinding, matching the
// pkg/output and pkg/baseline contracts already ported.)
// =========================================================================

// Package artifactscan orchestrates file-system artifact scanning over
// the detectors engine: it takes the artifacts produced by pkg/artifacts
// walkers and produces output.Report records consumable by the pkg/output
// formatters, pkg/baseline suppression, and the pkg/scancache cache.
package artifactscan

import (
	"sync"
	"time"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/config"
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/output"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scancache"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// ProgressFunc is called to report scanning progress.
// scanned is the number of files scanned so far, total is the total
// number of files to scan.
type ProgressFunc func(scanned, total int)

// Engine drives artifact scanning. Zero-value is not usable; use New.
type Engine struct {
	mu sync.Mutex
}

// New creates an artifact scan engine.
func New() *Engine {
	return &Engine{}
}

// ComputeCacheHeader builds a scancache.CacheHeader for use with the
// content-hash cache. It captures the scanner version and a hash of all
// pattern definitions. Any change to patterns or scanner version
// invalidates cached results. ML is withdrawn, so MLEnabled is always
// false.
func ComputeCacheHeader(scannerVersion string) scancache.CacheHeader {
	defs := platformdetectors.AllPatternDefs()
	patternStrs := make([]string, len(defs))
	for i, d := range defs {
		patternStrs[i] = d.Name + "|" + d.Regex
	}
	return scancache.CacheHeader{
		Version:        scancache.CacheVersion,
		ScannerVersion: scannerVersion,
		PatternSetHash: scancache.PatternSetHash(patternStrs),
		MLEnabled:      false,
	}
}

// ScanArtifact scans a single artifact and returns findings.
//
// If a cache is provided and the artifact content is non-empty, the
// engine first checks the cache for a stored result keyed by
// SHA-256(content). On a cache hit, the raw findings are returned from
// cache and only option-based filters are re-applied (severity,
// disable-rules, max-findings, inline suppressions). On a cache miss,
// all detection layers run and the raw findings are stored in the cache
// before returning.
func (e *Engine) ScanArtifact(art platformartifacts.Artifact, opts config.ScanOptions, cache *scancache.Cache) []scanner.GitFinding {
	// Try cache first.
	if cache != nil && art.Content != "" {
		contentHash := scancache.ContentHash(art.Content)
		if cached := cache.Get(contentHash); cached != nil {
			findings := fromCacheFindings(cached, art)
			return e.applyFilters(art, findings, opts)
		}
		// Cache miss — run full detection, then cache raw findings.
		rawFindings := e.detectAll(art)
		cache.Put(contentHash, toCacheFindings(rawFindings), art.Size)
		return e.applyFilters(art, rawFindings, opts)
	}

	// No cache — run detection and apply filters.
	rawFindings := e.detectAll(art)
	return e.applyFilters(art, rawFindings, opts)
}

// ScanArtifacts scans multiple artifacts and returns a combined Report.
func (e *Engine) ScanArtifacts(arts []platformartifacts.Artifact, opts config.ScanOptions, cache *scancache.Cache, progress ProgressFunc) *output.Report {
	start := time.Now()

	result := &output.Report{
		Stats: output.ScanStats{
			BySeverity: make(map[platformdetectors.Severity]int),
			ByCategory: make(map[string]int),
			ByLayer:    make(map[string]int),
		},
	}

	if opts.Concurrency > 1 && len(arts) > 1 {
		e.scanConcurrent(arts, opts, cache, progress, result)
	} else {
		e.scanSequential(arts, opts, cache, progress, result)
	}

	result.Duration = time.Since(start)

	// Collect cache stats if caching was enabled.
	if cache != nil {
		hits, misses := cache.Stats()
		result.Stats.CacheHits = hits
		result.Stats.CacheMisses = misses
	}

	return result
}

// scanSequential scans artifacts one at a time.
func (e *Engine) scanSequential(arts []platformartifacts.Artifact, opts config.ScanOptions, cache *scancache.Cache, progress ProgressFunc, result *output.Report) {
	total := len(arts)
	for _, art := range arts {
		findings := e.ScanArtifact(art, opts, cache)
		e.recordFindings(result, art, findings)
		if progress != nil {
			progress(result.Stats.FilesScanned, total)
		}
	}
}

// scanConcurrent scans artifacts using a worker pool.
func (e *Engine) scanConcurrent(arts []platformartifacts.Artifact, opts config.ScanOptions, cache *scancache.Cache, progress ProgressFunc, result *output.Report) {
	total := len(arts)

	type fileResult struct {
		Findings []scanner.GitFinding
		Art      platformartifacts.Artifact
	}

	numWorkers := opts.Concurrency
	if numWorkers > len(arts) {
		numWorkers = len(arts)
	}

	jobs := make(chan int, len(arts))
	results := make(chan fileResult, len(arts))

	// Start workers.
	var wg sync.WaitGroup
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				findings := e.ScanArtifact(arts[idx], opts, cache)
				results <- fileResult{Findings: findings, Art: arts[idx]}
			}
		}()
	}

	// Send jobs.
	for i := range arts {
		jobs <- i
	}
	close(jobs)

	// Wait for all workers to finish, then close results.
	go func() {
		wg.Wait()
		close(results)
	}()

	// Collect results.
	for fr := range results {
		e.recordFindings(result, fr.Art, fr.Findings)
		if progress != nil {
			e.mu.Lock()
			progress(result.Stats.FilesScanned, total)
			e.mu.Unlock()
		}
	}
}

// recordFindings adds findings to the result and updates stats.
func (e *Engine) recordFindings(result *output.Report, art platformartifacts.Artifact, findings []scanner.GitFinding) {
	e.mu.Lock()
	defer e.mu.Unlock()

	result.Stats.FilesScanned++

	if len(findings) > 0 {
		result.Stats.FilesWithFindings++
		result.Stats.TotalFindings += len(findings)

		for _, f := range findings {
			result.Stats.BySeverity[f.Severity]++
			result.Stats.ByCategory[f.Category]++
			result.Stats.ByLayer[f.DetectionLayer]++
		}

		result.Findings = append(result.Findings, findings...)
	}
}

// detectAll runs all detection layers (regex, entropy) and returns
// raw, unfiltered findings. This is the expensive part that caching
// avoids. ML layers are withdrawn and never run.
func (e *Engine) detectAll(art platformartifacts.Artifact) []scanner.GitFinding {
	var findings []scanner.GitFinding

	// --- Layer 1: Regex detection (language-aware) ---
	regexFindings := e.scanRegex(art)

	// --- Layer 1b: Known example suppression ---
	// Suppress findings that match known documentation/test values.
	// This is part of raw detection (not option-based filtering) because
	// it depends only on the content, not on scan options.
	regexFindings = e.suppressKnownExamples(regexFindings)

	findings = append(findings, regexFindings...)

	// --- Layer 1c: Entropy detection (unknown secrets) ---
	entropyFindings := e.scanEntropy(art, regexFindings)
	findings = append(findings, entropyFindings...)

	return findings
}

// applyFilters applies option-based filtering to raw findings.
// These filters are NOT part of the cache key — changing them does not
// invalidate the cache. This includes: disabled rules, severity
// threshold, max findings per file, and inline suppressions.
func (e *Engine) applyFilters(art platformartifacts.Artifact, findings []scanner.GitFinding, opts config.ScanOptions) []scanner.GitFinding {
	// Filter out disabled rules.
	if len(opts.DisableRules) > 0 {
		findings = filterDisabledRules(findings, opts.DisableRules)
	}

	// --- Filter by minimum severity ---
	if opts.MinSeverity != "" {
		findings = filterBySeverity(findings, opts.MinSeverity)
	}

	// --- Limit findings per file ---
	if opts.MaxFindingsPerFile > 0 && len(findings) > opts.MaxFindingsPerFile {
		findings = findings[:opts.MaxFindingsPerFile]
	}

	// --- Apply inline suppressions ---
	if art.Content != "" {
		suppressions := scanner.ParseSuppressions(art.Content)
		if len(suppressions) > 0 {
			findings = scanner.ApplySuppressions(findings, suppressions)
		}
	}

	return findings
}

// scanRegex runs the regex detection engine on an artifact.
//
// Uses language-aware scanning: detects the file's language from its
// extension and filters patterns accordingly. This reduces false
// positives (e.g., Python patterns don't run on YAML files) and
// improves performance (fewer regex passes per file).
func (e *Engine) scanRegex(art platformartifacts.Artifact) []scanner.GitFinding {
	// Detect language from file path for language-aware filtering.
	lang := platformdetectors.LanguageFromPath(art.Path)
	matches := platformdetectors.DetectAllWithLanguage(art.Content, lang)
	if len(matches) == 0 {
		return nil
	}

	findings := make([]scanner.GitFinding, 0, len(matches))
	for _, m := range matches {
		line, col := scanner.ByteOffsetToLineCol(art.Content, m.Index)
		endLine, endCol := scanner.ByteOffsetToLineCol(art.Content, m.End)

		finding := scanner.GitFinding{
			Artifact:       art.Path,
			ArtifactClass:  art.Class,
			RuleID:         m.Category,
			Category:       m.Category,
			Severity:       m.Severity,
			Confidence:     m.Confidence,
			Message:        scanner.FormatRegexMessage(m.Category, m.Severity),
			Line:           line,
			Column:         col,
			EndLine:        endLine,
			EndColumn:      endCol,
			MatchedText:    scanner.TruncateMatchText(m.Value, 200),
			DetectionLayer: "regex",
			Remediation:    scanner.RemediationFor(m.Category, m.Category, m.Severity),
		}
		findings = append(findings, finding)
	}

	return findings
}

// scanEntropy runs Shannon entropy detection on an artifact to catch
// unknown secrets that don't match any regex pattern. It avoids
// double-reporting regions already flagged by regex.
func (e *Engine) scanEntropy(art platformartifacts.Artifact, regexFindings []scanner.GitFinding) []scanner.GitFinding {
	entropyMatches := platformdetectors.DetectEntropy(art.Content)
	if len(entropyMatches) == 0 {
		return nil
	}

	// Build a set of line ranges already covered by regex findings
	// to avoid duplicate detections.
	type rangeKey struct{ start, end int }
	covered := make(map[rangeKey]bool, len(regexFindings))
	for _, f := range regexFindings {
		covered[rangeKey{f.Line, f.EndLine}] = true
	}

	var findings []scanner.GitFinding
	for _, m := range entropyMatches {
		line, col := scanner.ByteOffsetToLineCol(art.Content, m.Index)
		endLine, endCol := scanner.ByteOffsetToLineCol(art.Content, m.End)

		// Skip if this region is already covered by a regex finding.
		if covered[rangeKey{line, endLine}] {
			continue
		}

		findings = append(findings, scanner.GitFinding{
			Artifact:       art.Path,
			ArtifactClass:  art.Class,
			RuleID:         "entropy_high_string",
			Category:       "entropy",
			Severity:       m.Severity,
			Confidence:     m.Confidence,
			Message:        "High-entropy string detected (potential unknown secret)",
			Line:           line,
			Column:         col,
			EndLine:        endLine,
			EndColumn:      endCol,
			MatchedText:    scanner.TruncateMatchText(m.Value, 200),
			DetectionLayer: "entropy",
			Remediation:    "Review this high-entropy string. If it is a secret, remove it and rotate it. If it is benign, add an inline suppression: // aegisgate-ignore: entropy_high_string",
		})
	}

	return findings
}

// suppressKnownExamples filters out findings that match known
// documentation example values, test tokens, and placeholder data.
// Suppressed findings have their confidence reduced to 0.1 but are
// still returned (just with lower confidence) so they remain visible
// in verbose output.
func (e *Engine) suppressKnownExamples(findings []scanner.GitFinding) []scanner.GitFinding {
	if len(findings) == 0 {
		return findings
	}
	filtered := findings[:0]
	for _, f := range findings {
		if platformdetectors.IsKnownExample(f.MatchedText) || platformdetectors.IsExampleByContent(f.MatchedText) {
			// Reduce confidence but keep the finding.
			f.Confidence = 0.1
			f.Message = f.Message + " (known example/test value)"
		}
		filtered = append(filtered, f)
	}
	return filtered
}

// ---------------------------------------------------------------------
// Filter helpers
// ---------------------------------------------------------------------

// filterBySeverity removes findings below the minimum severity.
func filterBySeverity(findings []scanner.GitFinding, min platformdetectors.Severity) []scanner.GitFinding {
	rank := map[platformdetectors.Severity]int{
		platformdetectors.SeverityCritical: 4,
		platformdetectors.SeverityHigh:     3,
		platformdetectors.SeverityMedium:   2,
		platformdetectors.SeverityLow:      1,
		platformdetectors.SeverityInfo:     0,
	}

	minRank, ok := rank[min]
	if !ok {
		return findings // unknown severity, don't filter
	}

	filtered := findings[:0]
	for _, f := range findings {
		if r, ok := rank[f.Severity]; ok && r >= minRank {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// filterDisabledRules removes findings whose rule ID is in the disabled list.
func filterDisabledRules(findings []scanner.GitFinding, disabled []string) []scanner.GitFinding {
	if len(disabled) == 0 {
		return findings
	}
	disabledSet := make(map[string]bool, len(disabled))
	for _, r := range disabled {
		disabledSet[r] = true
	}
	filtered := findings[:0]
	for _, f := range findings {
		if !disabledSet[f.RuleID] {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// ---------------------------------------------------------------------
// Cache conversion helpers
// ---------------------------------------------------------------------

// toCacheFindings converts GitFinding slice to cache-friendly format.
// Only detection-layer fields are preserved — option-based fields (like
// artifact path) are re-applied on cache hit via fromCacheFindings.
func toCacheFindings(findings []scanner.GitFinding) []scancache.CacheFinding {
	if len(findings) == 0 {
		return nil
	}
	result := make([]scancache.CacheFinding, len(findings))
	for i, f := range findings {
		result[i] = scancache.CacheFinding{
			RuleID:         f.RuleID,
			Category:       f.Category,
			Severity:       string(f.Severity),
			Confidence:     f.Confidence,
			Message:        f.Message,
			Line:           f.Line,
			Column:         f.Column,
			EndLine:        f.EndLine,
			EndColumn:      f.EndColumn,
			MatchedText:    f.MatchedText,
			DetectionLayer: f.DetectionLayer,
		}
	}
	return result
}

// fromCacheFindings converts cached findings back to GitFinding slice,
// re-applying the artifact path and class from the current artifact.
// Remediation is recomputed (it is derived data).
func fromCacheFindings(cached []scancache.CacheFinding, art platformartifacts.Artifact) []scanner.GitFinding {
	if len(cached) == 0 {
		return nil
	}
	findings := make([]scanner.GitFinding, len(cached))
	for i, c := range cached {
		sev := platformdetectors.Severity(c.Severity)
		findings[i] = scanner.GitFinding{
			Artifact:       art.Path,
			ArtifactClass:  art.Class,
			RuleID:         c.RuleID,
			Category:       c.Category,
			Severity:       sev,
			Confidence:     c.Confidence,
			Message:        c.Message,
			Line:           c.Line,
			Column:         c.Column,
			EndLine:        c.EndLine,
			EndColumn:      c.EndColumn,
			MatchedText:    c.MatchedText,
			DetectionLayer: c.DetectionLayer,
			Remediation:    scanner.RemediationFor(c.Category, c.RuleID, sev),
		}
	}
	return findings
}
