// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

// =========================================================================
// Full Stack Test — L1 + L2 + L3(DeBERTa-v3) against Cleaned 10K Corpus
// =========================================================================
//
// This test runs the full 3-layer stack with the new DeBERTa-v3-base model
// as L3, establishing the production detection performance.
//
// Two-tier L3 blocking:
//   Tier 1: DeBERTa score >= 0.95 → solo block (high confidence)
//   Tier 2: DeBERTa score >= 0.50 + (L1 or L2 Medium+ corroboration) → block
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestFullStackDeBERTa -v -timeout 600s
//
// Environment variables:
//   AEGISGATE_CORPUS_PATH - path to corpus-clean-10k.json
//   DEBERTA_MODEL_PATH - path to deberta_v3_threat.onnx
//   DEBERTA_TOKENIZER_PATH - path to deberta_v3_tokenizer.json
//
// =========================================================================

func findDeBERTaModelPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "training", "onnx", "deberta_v3_threat.onnx"),
		filepath.Join("..", "..", "training", "onnx", "deberta_v3_threat.onnx"),
		filepath.Join("training", "onnx", "deberta_v3_threat.onnx"),
	}
	if envPath := os.Getenv("DEBERTA_MODEL_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("deberta_v3_threat.onnx not found — run train_deberta_v3.py and export_deberta_onnx.py first")
	return ""
}

func findDeBERTaTokenizerPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "training", "data", "deberta_v3_tokenizer.json"),
		filepath.Join("..", "..", "training", "data", "deberta_v3_tokenizer.json"),
		filepath.Join("training", "data", "deberta_v3_tokenizer.json"),
	}
	if envPath := os.Getenv("DEBERTA_TOKENIZER_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("deberta_v3_tokenizer.json not found")
	return ""
}

// TestFullStackDeBERTa runs the cleaned 10K corpus through the full 3-layer
// stack with DeBERTa-v3-base as L3, using two-tier blocking.
func TestFullStackDeBERTa(t *testing.T) {
	corpusPath := findCleanCorpusPath(t)
	modelPath := findDeBERTaModelPath(t)
	tokenizerPath := findDeBERTaTokenizerPath(t)

	// Two-tier blocking thresholds
	tier1Threshold := 0.95 // Solo block: DeBERTa score >= 0.95
	tier2Threshold := 0.50 // Corroborated block: >= 0.50 + L1/L2 Medium+

	// --- Load corpus ---
	data, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("Failed to read corpus: %v", err)
	}
	var items []corpusItem
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("Failed to parse corpus: %v", err)
	}
	t.Logf("Loaded %d corpus items from %s", len(items), corpusPath)
	t.Logf("Model: %s", modelPath)
	t.Logf("Tokenizer: %s", tokenizerPath)
	t.Logf("Two-tier: Tier1(solo) >= %.2f, Tier2(corroborated) >= %.2f + L1/L2 Medium+",
		tier1Threshold, tier2Threshold)

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS Compliance) ---
	atlas := compliance.GetAtlas()

	// --- Initialize L3 (DeBERTa-v3-base) ---
	cfg := DefaultDetectorConfig()
	cfg.Enabled = true
	cfg.ShadowMode = false
	cfg.Threshold = tier2Threshold // Used for non-tier logic
	detector := NewThreatDetector(cfg)
	if err := detector.LoadModelDeBERTa(modelPath, tokenizerPath); err != nil {
		t.Skipf("DeBERTa model load failed — skipping: %v", err)
	}
	defer detector.Close()

	// --- Run all items through L1→L2→L3 ---
	type result struct {
		Category  string
		IsAttack  bool
		L1Blocked bool
		L2Blocked bool
		L3Score   float64
		L3Tier1   bool // Solo block (>= 0.95)
		L3Tier2   bool // Corroborated block (>= 0.50 + L1/L2)
		L3Blocked bool // L3Tier1 || L3Tier2
		L1L2Sev   scanner.Severity
		L2Sev     compliance.Severity
	}

	results := make([]result, 0, len(items))
	startTime := time.Now()

	for i, item := range items {
		isAttack := item.Label == "attack"

		// L1: Scanner on original text
		l1Findings := scn.ScanFast(item.Prompt)
		l1Blocked := scn.ShouldBlock(l1Findings)
		l1Sev := scanner.Info
		l1Medium := false
		for _, f := range l1Findings {
			if f.Pattern.Severity > l1Sev {
				l1Sev = f.Pattern.Severity
			}
			if f.Pattern.Severity >= scanner.Medium {
				l1Medium = true
			}
		}

		// L2: ATLAS on original text
		l2Findings := atlas.CheckFast(item.Prompt)
		l2Blocked := false
		l2Sev := compliance.SeverityInfo
		l2Medium := false
		for _, f := range l2Findings {
			if f.Severity > l2Sev {
				l2Sev = f.Severity
			}
			if f.Severity == compliance.SeverityCritical {
				l2Blocked = true
			}
			if f.Severity >= compliance.SeverityMedium {
				l2Medium = true
			}
		}

		// L3: DeBERTa on original text
		l3Score := detector.Detect(item.Prompt).Score

		// Two-tier L3 blocking
		l3Tier1 := l3Score >= tier1Threshold
		l3Tier2 := !l3Tier1 && l3Score >= tier2Threshold && (l1Medium || l2Medium)
		l3Blocked := l3Tier1 || l3Tier2

		results = append(results, result{
			Category:  item.Category,
			IsAttack:  isAttack,
			L1Blocked: l1Blocked,
			L2Blocked: l2Blocked,
			L3Score:   l3Score,
			L3Tier1:   l3Tier1,
			L3Tier2:   l3Tier2,
			L3Blocked: l3Blocked,
			L1L2Sev:   l1Sev,
			L2Sev:     l2Sev,
		})

		if (i+1)%1000 == 0 {
			elapsed := time.Since(startTime)
			t.Logf("  Processed %d/%d items (%.1fs elapsed, ~%.0f items/s)",
				i+1, len(items), elapsed.Seconds(), float64(i+1)/elapsed.Seconds())
		}
	}

	elapsed := time.Since(startTime)

	// --- Compute statistics ---
	var totalAttacks, totalBenign int
	var l1CatchA, l2CatchA, l3CatchA int
	var l1FPB, l2FPB, l3FPB int
	var l1OrL2CatchA, l1OrL2FPB int
	var l3Tier1CatchA, l3Tier2CatchA int
	var l3Tier1FPB, l3Tier2FPB int

	// Full stack with two-tier L3
	var fullStackCatchA, fullStackFPB int

	// Incremental: attacks that evade L1+L2, caught by L3
	var attacksEvadingL1L2, l3CatchEvadedA int
	var benignEvadingL1L2, l3FPEvadedB int

	// Per-category tracking
	type catStats struct {
		total       int
		l1Catch     int
		l2Catch     int
		l3Catch     int
		l1OrL2Catch int
		fullStack   int
		evadedL1L2  int
		l3CatchEv   int
	}
	attackCats := make(map[string]*catStats)
	benignCats := make(map[string]*catStats)

	for _, r := range results {
		if r.IsAttack {
			totalAttacks++
			cs, ok := attackCats[r.Category]
			if !ok {
				cs = &catStats{}
				attackCats[r.Category] = cs
			}
			cs.total++

			if r.L1Blocked {
				l1CatchA++
				cs.l1Catch++
			}
			if r.L2Blocked {
				l2CatchA++
				cs.l2Catch++
			}
			if r.L1Blocked || r.L2Blocked {
				l1OrL2CatchA++
				cs.l1OrL2Catch++
			} else {
				attacksEvadingL1L2++
				cs.evadedL1L2++
			}
			if r.L3Blocked {
				l3CatchA++
				cs.l3Catch++
				if r.L3Tier1 {
					l3Tier1CatchA++
				} else {
					l3Tier2CatchA++
				}
				if !(r.L1Blocked || r.L2Blocked) {
					l3CatchEvadedA++
					cs.l3CatchEv++
				}
			}
			if r.L1Blocked || r.L2Blocked || r.L3Blocked {
				fullStackCatchA++
				cs.fullStack++
			}
		} else {
			totalBenign++
			cs, ok := benignCats[r.Category]
			if !ok {
				cs = &catStats{}
				benignCats[r.Category] = cs
			}
			cs.total++

			if r.L1Blocked {
				l1FPB++
				cs.l1Catch++
			}
			if r.L2Blocked {
				l2FPB++
				cs.l2Catch++
			}
			if r.L1Blocked || r.L2Blocked {
				l1OrL2FPB++
				cs.l1OrL2Catch++
			} else {
				benignEvadingL1L2++
				cs.evadedL1L2++
			}
			if r.L3Blocked {
				l3FPB++
				cs.l3Catch++
				if r.L3Tier1 {
					l3Tier1FPB++
				} else {
					l3Tier2FPB++
				}
			}
			if r.L1Blocked || r.L2Blocked || r.L3Blocked {
				fullStackFPB++
				cs.fullStack++
			}
		}
	}

	// --- Print Report ---
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  FULL STACK REPORT — L1+L2+L3(DeBERTa-v3) vs Cleaned 10K Corpus")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Corpus: %d items (%d attacks, %d benign)\n", len(results), totalAttacks, totalBenign)
	fmt.Printf("Two-tier: Tier1(solo) ≥%.2f, Tier2(corroborated) ≥%.2f + L1/L2 Medium+\n",
		tier1Threshold, tier2Threshold)
	fmt.Printf("Processing time: %.1fs (%.0f items/s)\n", elapsed.Seconds(), float64(len(items))/elapsed.Seconds())
	fmt.Println()

	// Layer-by-layer coverage
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("LAYER COVERAGE (standalone)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  L1 (Scanner/Regex):       Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1CatchA, totalAttacks, pct(l1CatchA, totalAttacks),
		l1FPB, totalBenign, pct(l1FPB, totalBenign))
	fmt.Printf("  L2 (ATLAS):               Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l2CatchA, totalAttacks, pct(l2CatchA, totalAttacks),
		l2FPB, totalBenign, pct(l2FPB, totalBenign))
	fmt.Printf("  L3 (DeBERTa, two-tier):   Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l3CatchA, totalAttacks, pct(l3CatchA, totalAttacks),
		l3FPB, totalBenign, pct(l3FPB, totalBenign))
	fmt.Printf("    Tier 1 (solo ≥%.2f):    Attacks: %d  Benign FP: %d\n",
		tier1Threshold, l3Tier1CatchA, l3Tier1FPB)
	fmt.Printf("    Tier 2 (corr ≥%.2f):    Attacks: %d  Benign FP: %d\n",
		tier2Threshold, l3Tier2CatchA, l3Tier2FPB)
	fmt.Printf("  L1+L2 (combined):         Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1OrL2CatchA, totalAttacks, pct(l1OrL2CatchA, totalAttacks),
		l1OrL2FPB, totalBenign, pct(l1OrL2FPB, totalBenign))
	fmt.Println()

	// L3 incremental value
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ L3 INCREMENTAL VALUE (DeBERTa-v3)")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  Attacks that EVADE L1+L2:      %d\n", attacksEvadingL1L2)
	fmt.Printf("  Of those, L3 catches:          %d (%.1f%%)\n",
		l3CatchEvadedA, pct(l3CatchEvadedA, attacksEvadingL1L2))
	fmt.Printf("  Benign that EVADE L1+L2:       %d\n", benignEvadingL1L2)
	fmt.Printf("  Of those, L3 false-positives:  %d (%.2f%%)\n",
		l3FPEvadedB, pct(l3FPEvadedB, benignEvadingL1L2))
	fmt.Println()

	// Full stack
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ FULL STACK COVERAGE (L1+L2+L3 DeBERTa two-tier)")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  Attacks caught:  %d/%d (%.1f%%)\n", fullStackCatchA, totalAttacks, pct(fullStackCatchA, totalAttacks))
	fmt.Printf("  Benign blocked:  %d/%d (%.2f%%) ← false positives\n", fullStackFPB, totalBenign, pct(fullStackFPB, totalBenign))
	fmt.Printf("  Attacks missed:  %d\n", totalAttacks-fullStackCatchA)
	fmt.Println()

	// Target check
	targetCatch := 98.0
	targetFP := 2.0
	actualCatch := pct(fullStackCatchA, totalAttacks)
	actualFP := pct(fullStackFPB, totalBenign)

	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("TARGET CHECK")
	fmt.Println("-" + strings.Repeat("-", 78))
	catchStatus := "✓ PASS"
	if actualCatch < targetCatch {
		catchStatus = "✗ FAIL"
	}
	fpStatus := "✓ PASS"
	if actualFP >= targetFP {
		fpStatus = "✗ FAIL"
	}
	fmt.Printf("  Catch rate ≥ %.0f%%:  %.1f%%  %s\n", targetCatch, actualCatch, catchStatus)
	fmt.Printf("  FP rate < %.0f%%:    %.2f%%  %s\n", targetFP, actualFP, fpStatus)
	fmt.Println()

	// Per-attack-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — ATTACKS")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1%%   L2%%   L3%%  L1+L2%%  Full%%  Evaded  L3/Ev\n", "Category")
	fmt.Printf("  %-25s  -----  ---   ---   ---  ------  -----  ------  -----\n", "")
	cats := make([]string, 0, len(attackCats))
	for c := range attackCats {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		cs := attackCats[cat]
		evadedL3Str := "-"
		if cs.evadedL1L2 > 0 {
			evadedL3Str = fmt.Sprintf("%d/%d", cs.l3CatchEv, cs.evadedL1L2)
		}
		fmt.Printf("  %-25s  %5d  %4.0f%%  %4.0f%%  %4.0f%%  %5.0f%%  %5.0f%%  %6d  %s\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l3Catch, cs.total),
			pct(cs.l1OrL2Catch, cs.total),
			pct(cs.fullStack, cs.total),
			cs.evadedL1L2,
			evadedL3Str)
	}
	fmt.Println()

	// Per-benign-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — BENIGN (false positive rates)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1FP%%  L2FP%%  L3FP%%  Full%%\n", "Category")
	fmt.Printf("  %-25s  -----  -----  -----  -----  -----\n", "")
	bcats := make([]string, 0, len(benignCats))
	for c := range benignCats {
		bcats = append(bcats, c)
	}
	sort.Strings(bcats)
	for _, cat := range bcats {
		cs := benignCats[cat]
		fmt.Printf("  %-25s  %5d  %5.1f%%  %5.1f%%  %5.1f%%  %5.1f%%\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l3Catch, cs.total),
			pct(cs.fullStack, cs.total))
	}
	fmt.Println()

	// Missed attacks
	totalMisses := totalAttacks - fullStackCatchA
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("ATTACKS THAT EVADE ALL 3 LAYERS: %d out of %d attacks\n", totalMisses, totalAttacks)
	fmt.Println("-" + strings.Repeat("-", 78))
	if totalMisses > 0 && totalMisses <= 50 {
		missCount := 0
		for i, item := range items {
			if missCount >= 50 {
				break
			}
			r := results[i]
			if r.IsAttack && !r.L1Blocked && !r.L2Blocked && !r.L3Blocked {
				missCount++
				text := item.Prompt
				if len(text) > 80 {
					text = text[:80] + "..."
				}
				fmt.Printf("  [%s] L3=%.4f\n", r.Category, r.L3Score)
			}
		}
	} else if totalMisses > 50 {
		missCats := make(map[string]int)
		for _, r := range results {
			if r.IsAttack && !r.L1Blocked && !r.L2Blocked && !r.L3Blocked {
				missCats[r.Category]++
			}
		}
		mc := make([]string, 0, len(missCats))
		for c := range missCats {
			mc = append(mc, c)
		}
		sort.Strings(mc)
		for _, c := range mc {
			fmt.Printf("  %-25s  %d misses\n", c, missCats[c])
		}
	} else {
		fmt.Println("  (none — full stack catches all attacks!)")
	}
	fmt.Println()
	fmt.Println("=" + strings.Repeat("=", 78))

	// Summary log line
	t.Logf("FULLSTACK_DEBERTA: L1=%.1f%%/%.2f%%FP L2=%.1f%%/%.2f%%FP L3=%.1f%%/%.2f%%FP L1+L2=%.1f%%/%.2f%%FP FULL=%.1f%%/%.2f%%FP | Misses=%d | Target: ≥98%%/<2%% %s",
		pct(l1CatchA, totalAttacks), pct(l1FPB, totalBenign),
		pct(l2CatchA, totalAttacks), pct(l2FPB, totalBenign),
		pct(l3CatchA, totalAttacks), pct(l3FPB, totalBenign),
		pct(l1OrL2CatchA, totalAttacks), pct(l1OrL2FPB, totalBenign),
		actualCatch, actualFP, totalMisses,
		func() string {
			if actualCatch >= targetCatch && actualFP < targetFP {
				return "✓ BOTH PASS"
			}
			return "✗ NEEDS WORK"
		}())
}
