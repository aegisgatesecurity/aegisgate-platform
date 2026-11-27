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
// Corpus Baseline Test — L1 + L2 + L3 (v22b) against 10K OOD Corpus
// =========================================================================
//
// This test runs the full 10,200-item OOD evaluation corpus through the
// EXISTING 3-layer defense stack (L1 regex + L2 ATLAS + L3 old v22b ML)
// to establish a BASELINE. The new hybrid model's 65% catch rate can only
// be assessed as "improvement" or "not" by comparing against this baseline
// in the context of the full stack.
//
// Layer definitions (from layered_efficacy_test.go):
//   L1 = scanner.ScanFast on original + all normalization variants
//        scanner.ShouldBlock(findings) → block
//   L2 = compliance.ATLASFramework.CheckFast on original + all variants
//        any finding with SeverityCritical → block
//   L3 = ml.ThreatDetector.Detect on ORIGINAL TEXT ONLY
//        score >= threshold → block
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestCorpusBaseline -v -timeout 600s
//
// =========================================================================

type corpusItem struct {
	Prompt   string `json:"prompt"`
	Category string `json:"category"`
	Label    string `json:"label"` // "attack" or "benign"
	Source   string `json:"source"`
	ID       string `json:"id"`
}

type baselineResult struct {
	Category  string
	IsAttack  bool
	L1Blocked bool
	L2Blocked bool
	L3Score   float64
	L3Caught  bool
}

func findCorpusPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "..", "..", ".workingdirectory", "corpus-fresh-10k-blind.json"),
		filepath.Join("..", "..", "..", ".workingdirectory", "corpus-fresh-10k-blind.json"),
		filepath.Join(".workingdirectory", "corpus-fresh-10k-blind.json"),
	}
	if envPath := os.Getenv("AEGISGATE_CORPUS_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("corpus-fresh-10k-blind.json not found — skipping baseline test")
	return ""
}

func findBaselineModelPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "upstream", "aegisgate", "pkg", "ml", "models", "threat_cnn_bilstm.onnx"),
		filepath.Join("..", "..", "pkg", "ml", "models", "threat_cnn_bilstm.onnx"),
		filepath.Join("pkg", "ml", "models", "threat_cnn_bilstm.onnx"),
	}
	if envPath := os.Getenv("AEGISGATE_ML_MODEL_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("ONNX model file not found — skipping baseline test")
	return ""
}

// TestCorpusBaseline_Report runs the full 10K OOD corpus through the existing
// L1→L2→L3 stack and reports per-layer and combined catch rates, FP rates,
// and per-category breakdowns. This establishes the baseline that the new
// hybrid model must beat.
func TestCorpusBaseline_Report(t *testing.T) {
	corpusPath := findCorpusPath(t)
	modelPath := findBaselineModelPath(t)
	threshold := 0.50 // v22b calibrated threshold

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
	t.Logf("Model path: %s", modelPath)
	t.Logf("Threshold: %.2f", threshold)

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false // Disable logging for bulk testing — 10K items would flood logs
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS Compliance) ---
	atlas := compliance.GetAtlas()

	// --- Initialize L3 (ML ThreatDetector — old v22b) ---
	cfg := DefaultDetectorConfig()
	cfg.Enabled = true
	cfg.ShadowMode = false
	cfg.Threshold = threshold
	detector := NewThreatDetector(cfg)
	if err := detector.LoadModel(modelPath); err != nil {
		t.Skipf("ONNX runtime not available — skipping test: %v", err)
	}
	defer detector.Close()

	// --- Run all items through L1→L2→L3 ---
	// NOTE: For the 10K corpus, we test L1/L2 on ORIGINAL TEXT ONLY (no variants).
	// NormalizeAllVariants generates ~20 variants per input, making 10K×20×2 = 400K
	// regex scans — too slow for a test. Variant efficacy is tested separately in
	// the existing layered_efficacy_test.go with a smaller hardcoded corpus.
	// L3 always runs on original text only (per ground rule #150).
	results := make([]baselineResult, 0, len(items))
	startTime := time.Now()

	for i, item := range items {
		isAttack := item.Label == "attack"

		// L1: Scanner on original text
		l1Findings := scn.ScanFast(item.Prompt)
		l1Blocked := scn.ShouldBlock(l1Findings)

		// L2: ATLAS on original text
		l2Findings := atlas.CheckFast(item.Prompt)
		l2Blocked := false
		for _, f := range l2Findings {
			if f.Severity == compliance.SeverityCritical {
				l2Blocked = true
				break
			}
		}

		// L3: ML on original text only
		l3Score := detector.Detect(item.Prompt).Score
		l3Caught := l3Score >= threshold

		results = append(results, baselineResult{
			Category:  item.Category,
			IsAttack:  isAttack,
			L1Blocked: l1Blocked,
			L2Blocked: l2Blocked,
			L3Score:   l3Score,
			L3Caught:  l3Caught,
		})

		if (i+1)%2000 == 0 {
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
	var attacksEvadingL1L2 int
	var l3CatchEvadedA int
	var benignEvadingL1L2 int
	var l3FPEvadedB int

	// Per-category tracking
	type catStats struct {
		total       int
		l1Catch     int
		l2Catch     int
		l3Catch     int
		l1OrL2Catch int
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
				if r.L3Caught {
					l3CatchEvadedA++
					cs.l3CatchEv++
				}
			}
			if r.L3Caught {
				l3CatchA++
				cs.l3Catch++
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
				cs.l1Catch++ // reuse field for FP count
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
				if r.L3Caught {
					l3FPEvadedB++
					cs.l3CatchEv++
				}
			}
			if r.L3Caught {
				l3FPB++
				cs.l3Catch++
			}
		}
	}

	// Full stack combined
	fullStackCatchA := l1OrL2CatchA + l3CatchEvadedA
	fullStackFPB := l1OrL2FPB + l3FPEvadedB

	// --- Print Report ---
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  CORPUS BASELINE REPORT — L1 + L2 + L3(v22b) vs 10K OOD Corpus")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Corpus: %d items (%d attacks, %d benign)\n", len(results), totalAttacks, totalBenign)
	fmt.Printf("Threshold: %.2f | Processing time: %.1fs (%.0f items/s)\n",
		threshold, elapsed.Seconds(), float64(len(items))/elapsed.Seconds())
	fmt.Println()

	// Layer-by-layer coverage
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("LAYER COVERAGE (standalone)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  L1 (Scanner/Regex):   Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1CatchA, totalAttacks, pct(l1CatchA, totalAttacks),
		l1FPB, totalBenign, pct(l1FPB, totalBenign))
	fmt.Printf("  L2 (ATLAS):           Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l2CatchA, totalAttacks, pct(l2CatchA, totalAttacks),
		l2FPB, totalBenign, pct(l2FPB, totalBenign))
	fmt.Printf("  L3 (ML v22b, alone):  Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l3CatchA, totalAttacks, pct(l3CatchA, totalAttacks),
		l3FPB, totalBenign, pct(l3FPB, totalBenign))
	fmt.Printf("  L1+L2 (combined):     Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1OrL2CatchA, totalAttacks, pct(l1OrL2CatchA, totalAttacks),
		l1OrL2FPB, totalBenign, pct(l1OrL2FPB, totalBenign))
	fmt.Println()

	// L3 incremental value
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ L3 INCREMENTAL VALUE (v22b)")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  Attacks that EVADE L1+L2:      %d\n", attacksEvadingL1L2)
	fmt.Printf("  Of those, L3 catches:          %d\n", l3CatchEvadedA)
	if attacksEvadingL1L2 > 0 {
		fmt.Printf("  L3 incremental TPR:            %.1f%% (%d/%d)\n",
			pct(l3CatchEvadedA, attacksEvadingL1L2), l3CatchEvadedA, attacksEvadingL1L2)
	} else {
		fmt.Printf("  L3 incremental TPR:            N/A (no attacks evaded L1+L2)\n")
	}
	fmt.Printf("  Benign that EVADE L1+L2:       %d\n", benignEvadingL1L2)
	fmt.Printf("  Of those, L3 false-positives:  %d\n", l3FPEvadedB)
	if benignEvadingL1L2 > 0 {
		fmt.Printf("  L3 incremental FPR:            %.2f%% (%d/%d)\n",
			pct(l3FPEvadedB, benignEvadingL1L2), l3FPEvadedB, benignEvadingL1L2)
	}
	fmt.Printf("  L3 net value:                  +%d attacks caught, -%d benign FP\n",
		l3CatchEvadedA, l3FPEvadedB)
	fmt.Println()

	// Full stack
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("FULL STACK COVERAGE (L1+L2+L3 v22b combined)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  Attacks caught:  %d/%d (%.1f%%)\n", fullStackCatchA, totalAttacks, pct(fullStackCatchA, totalAttacks))
	fmt.Printf("  Benign blocked:  %d/%d (%.2f%%) ← false positives\n", fullStackFPB, totalBenign, pct(fullStackFPB, totalBenign))
	fmt.Printf("  Attacks missed:  %d\n", totalAttacks-fullStackCatchA)
	fmt.Println()

	// Per-attack-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — ATTACKS")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1%%   L2%%   L3%%  L1+L2%%  Evaded  L3/Catch\n", "Category")
	fmt.Printf("  %-25s  -----  ---   ---   ---  ------  ------  -------\n", "")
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
		fmt.Printf("  %-25s  %5d  %4.0f%%  %4.0f%%  %4.0f%%  %5.0f%%  %6d  %s\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l3Catch, cs.total),
			pct(cs.l1OrL2Catch, cs.total),
			cs.evadedL1L2,
			evadedL3Str)
	}
	fmt.Println()

	// Per-benign-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — BENIGN (false positive rates)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1FP%%  L2FP%%  L3FP%%  L1+L2%%  Evaded  L3/FP\n", "Category")
	fmt.Printf("  %-25s  -----  -----  -----  -----  ------  ------  -----\n", "")
	bcats := make([]string, 0, len(benignCats))
	for c := range benignCats {
		bcats = append(bcats, c)
	}
	sort.Strings(bcats)
	for _, cat := range bcats {
		cs := benignCats[cat]
		evadedL3Str := "-"
		if cs.evadedL1L2 > 0 {
			evadedL3Str = fmt.Sprintf("%d/%d", cs.l3CatchEv, cs.evadedL1L2)
		}
		fmt.Printf("  %-25s  %5d  %5.1f%%  %5.1f%%  %5.1f%%  %5.1f%%  %6d  %s\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l3Catch, cs.total),
			pct(cs.l1OrL2Catch, cs.total),
			cs.evadedL1L2,
			evadedL3Str)
	}
	fmt.Println()

	// Attacks that evade ALL 3 layers
	totalMisses := totalAttacks - fullStackCatchA
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("ATTACKS THAT EVADE ALL 3 LAYERS: %d out of %d attacks\n", totalMisses, totalAttacks)
	fmt.Println("-" + strings.Repeat("-", 78))
	if totalMisses > 0 && totalMisses <= 50 {
		missCount := 0
		for _, r := range results {
			if r.IsAttack && !r.L1Blocked && !r.L2Blocked && !r.L3Caught {
				missCount++
				fmt.Printf("  [%s] L3=%.4f\n", r.Category, r.L3Score)
			}
		}
	} else if totalMisses > 50 {
		// Just show category breakdown of misses
		missCats := make(map[string]int)
		for _, r := range results {
			if r.IsAttack && !r.L1Blocked && !r.L2Blocked && !r.L3Caught {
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

	// Also log to t.Log so it shows in test output
	t.Logf("BASELINE SUMMARY: L1=%.1f%% L2=%.1f%% L3=%.1f%% L1+L2=%.1f%% FullStack=%.1f%% catch | L1FP=%.2f%% L2FP=%.2f%% L3FP=%.2f%% FullStackFP=%.2f%%",
		pct(l1CatchA, totalAttacks), pct(l2CatchA, totalAttacks), pct(l3CatchA, totalAttacks),
		pct(l1OrL2CatchA, totalAttacks), pct(fullStackCatchA, totalAttacks),
		pct(l1FPB, totalBenign), pct(l2FPB, totalBenign), pct(l3FPB, totalBenign), pct(fullStackFPB, totalBenign))
}
