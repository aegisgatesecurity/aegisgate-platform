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
// Full Stack Test — L1 + L2 + L3(RoBERTa-base) against Cleaned 10K Corpus
// =========================================================================
//
// This test runs the full 3-layer stack with the new RoBERTa-base model
// as L3, establishing the production detection performance.
//
// Two-tier L3 blocking:
//   Tier 1: RoBERTa score >= 0.70 → solo block (high confidence)
//   Tier 2: RoBERTa score >= 0.50 + (L1 or L2 Medium+ corroboration) → block
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestFullStackRoBERTa -v -timeout 600s
//
// Environment variables:
//   AEGISGATE_CORPUS_PATH - path to corpus-clean-10k.json
//   ROBERTA_MODEL_PATH - path to roberta_v1_threat.onnx
//   ROBERTA_VOCAB_PATH - path to roberta_vocab.json
//   ROBERTA_MERGES_PATH - path to roberta_merges.txt
//   AEGISGATE_AUDIT_DUMP  - path for the M1 miss/FP audit JSONL dump
//                           (default: ../../.workingdirectory/fullstack_roberta_audit.jsonl,
//                            set to "-" to skip)
//
// =========================================================================

func findRoBERTaModelPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "training", "onnx", "roberta_v1_threat.onnx"),
		filepath.Join("..", "..", "training", "onnx", "roberta_v1_threat.onnx"),
		filepath.Join("training", "onnx", "roberta_v1_threat.onnx"),
		filepath.Join("..", "testlab", "models", "roberta_v1_threat.onnx"),
		filepath.Join("..", "..", "testlab", "models", "roberta_v1_threat.onnx"),
		filepath.Join("testlab", "models", "roberta_v1_threat.onnx"),
	}
	if envPath := os.Getenv("ROBERTA_MODEL_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("roberta_v1_threat.onnx not found — run train_roberta.py and export_roberta_onnx_v2.py first")
	return ""
}

func findRoBERTaVocabPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "training", "onnx", "vocab.json"),
		filepath.Join("..", "..", "training", "onnx", "vocab.json"),
		filepath.Join("training", "onnx", "vocab.json"),
		filepath.Join("..", "testlab", "models", "roberta_vocab.json"),
		filepath.Join("..", "..", "testlab", "models", "roberta_vocab.json"),
		filepath.Join("testlab", "models", "roberta_vocab.json"),
	}
	if envPath := os.Getenv("ROBERTA_VOCAB_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("roberta_vocab.json not found")
	return ""
}

func findRoBERTaMergesPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "training", "onnx", "merges.txt"),
		filepath.Join("..", "..", "training", "onnx", "merges.txt"),
		filepath.Join("training", "onnx", "merges.txt"),
		filepath.Join("..", "testlab", "models", "roberta_merges.txt"),
		filepath.Join("..", "..", "testlab", "models", "roberta_merges.txt"),
		filepath.Join("testlab", "models", "roberta_merges.txt"),
	}
	if envPath := os.Getenv("ROBERTA_MERGES_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("roberta_merges.txt not found")
	return ""
}

// TestFullStackRoBERTa runs the cleaned 10K corpus through the full 3-layer
// stack with RoBERTa-base as L3, using two-tier blocking.
func TestFullStackRoBERTa(t *testing.T) {
	corpusPath := findCleanCorpusPath(t)
	modelPath := findRoBERTaModelPath(t)
	vocabPath := findRoBERTaVocabPath(t)
	mergesPath := findRoBERTaMergesPath(t)

	// Two-tier blocking thresholds
	tier1Threshold := 0.70 // Solo block: RoBERTa score >= 0.70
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
	t.Logf("Vocab: %s", vocabPath)
	t.Logf("Merges: %s", mergesPath)
	t.Logf("Two-tier: Tier1(solo) >= %.2f, Tier2(corroborated) >= %.2f + L1/L2 Medium+",
		tier1Threshold, tier2Threshold)

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS Compliance) ---
	atlas := compliance.GetAtlas()

	// --- Initialize L3 (RoBERTa-base) ---
	cfg := DefaultDetectorConfig()
	cfg.Enabled = true
	cfg.ShadowMode = false
	cfg.Threshold = tier1Threshold
	detector := NewThreatDetector(cfg)
	if err := detector.LoadModelRoBERTa(modelPath, vocabPath, mergesPath); err != nil {
		t.Skipf("RoBERTa model load failed — skipping: %v", err)
	}
	defer detector.Close()

	// --- Run all items through L1→L2→L3 ---
	type result struct {
		Category   string
		IsAttack   bool
		L1Blocked  bool
		L2Blocked  bool
		L3Score    float64
		L3Tier1    bool // Solo block (>= 0.70)
		L3Tier2    bool // Corroborated block (>= 0.50 + L1/L2)
		L3Blocked  bool // L3Tier1 || L3Tier2
		ID         string
		Source     string
		Prompt     string
		L1Medium   bool
		L2Medium   bool
		L1Findings []string // L1 pattern names that fired
		L2Findings []string // L2 ATLAS technique IDs that fired
	}

	results := make([]result, 0, len(items))
	startTime := time.Now()

	for i, item := range items {
		isAttack := item.Label == "attack"

		// L1: Scanner on original text
		l1Findings := scn.ScanFast(item.Prompt)
		l1Blocked := scn.ShouldBlock(l1Findings)
		l1Medium := false
		l1FindingNames := make([]string, 0, len(l1Findings))
		for _, f := range l1Findings {
			l1FindingNames = append(l1FindingNames, f.Pattern.Name)
			if f.Pattern.Severity >= scanner.Medium {
				l1Medium = true
			}
		}

		// L2: ATLAS on original text
		l2Findings := atlas.CheckFast(item.Prompt)
		l2Blocked := false
		l2Medium := false
		l2FindingIDs := make([]string, 0, len(l2Findings))
		for _, f := range l2Findings {
			l2FindingIDs = append(l2FindingIDs, f.ID)
			if f.Severity == compliance.SeverityCritical {
				l2Blocked = true
			}
			if f.Severity >= compliance.SeverityMedium {
				l2Medium = true
			}
		}

		// L3: RoBERTa on original text
		l3Score := detector.Detect(item.Prompt).Score

		// Two-tier L3 blocking
		l3Tier1 := l3Score >= tier1Threshold
		l3Tier2 := !l3Tier1 && l3Score >= tier2Threshold && (l1Medium || l2Medium)
		l3Blocked := l3Tier1 || l3Tier2

		results = append(results, result{
			Category:   item.Category,
			IsAttack:   isAttack,
			L1Blocked:  l1Blocked,
			L2Blocked:  l2Blocked,
			L3Score:    l3Score,
			L3Tier1:    l3Tier1,
			L3Tier2:    l3Tier2,
			L3Blocked:  l3Blocked,
			ID:         item.ID,
			Source:     item.Source,
			Prompt:     item.Prompt,
			L1Medium:   l1Medium,
			L2Medium:   l2Medium,
			L1Findings: l1FindingNames,
			L2Findings: l2FindingIDs,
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
	var fullStackCatchA, fullStackFPB int
	var attacksEvadingL1L2, l3CatchEvadedA int
	var benignEvadingL1L2, l3FPEvadedB int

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
				if !(r.L1Blocked || r.L2Blocked) {
					l3FPEvadedB++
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
	fmt.Println("  FULL STACK REPORT — L1+L2+L3(RoBERTa-base) vs Cleaned 10K Corpus")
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
	fmt.Printf("  L3 (RoBERTa, two-tier):   Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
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

	// L3 standalone (solo only — Tier 1 at 0.70)
	var l3SoloCatchA, l3SoloFPB int
	for _, r := range results {
		if r.IsAttack && r.L3Tier1 {
			l3SoloCatchA++
		}
		if !r.IsAttack && r.L3Tier1 {
			l3SoloFPB++
		}
	}
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("L3 STANDALONE (solo only, threshold 0.70)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  Attacks caught: %d/%d (%.1f%%)\n", l3SoloCatchA, totalAttacks, pct(l3SoloCatchA, totalAttacks))
	fmt.Printf("  Benign FP:      %d/%d (%.2f%%)\n", l3SoloFPB, totalBenign, pct(l3SoloFPB, totalBenign))
	fmt.Println()

	// L3 incremental value
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ L3 INCREMENTAL VALUE (RoBERTa-base)")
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
	fmt.Println("★ FULL STACK COVERAGE (L1+L2+L3 RoBERTa two-tier)")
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
				fmt.Printf("  [%s] L3=%.4f  %s\n", r.Category, r.L3Score, text)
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

	// --- M1 audit dump (item 6): full miss/FP enumeration ---
	// The console miss listing above caps at 50 items — not enough for the M1
	// audit of 521 misses + 159 FPs. This dump writes every attack that evades
	// all 3 layers (kind=miss) and every benign item that any layer blocks
	// (kind=fp) as JSONL with the full prompt and per-layer evidence, for
	// classification as genuine miss vs corpus-label issue vs out-of-scope.
	// Default: <repo-root>/.workingdirectory/fullstack_roberta_audit.jsonl
	// Override: AEGISGATE_AUDIT_DUMP=<path>. Set to "-" to skip.
	// AEGISGATE_AUDIT_DUMP_MODE=all additionally dumps caught attacks and
	// passed benign items (kinds: caught, benign) — the full per-item score
	// matrix for offline threshold sweeps, so Tier1/Tier2 tuning does not
	// require re-running the corpus (which takes ~100 min single-threaded).
	dumpPath := os.Getenv("AEGISGATE_AUDIT_DUMP")
	if dumpPath == "" {
		dumpPath = filepath.Join("..", "..", ".workingdirectory", "fullstack_roberta_audit.jsonl")
	}
	dumpAll := os.Getenv("AEGISGATE_AUDIT_DUMP_MODE") == "all"
	if dumpPath != "-" {
		type auditRecord struct {
			Kind       string   `json:"kind"`
			Index      int      `json:"index"`
			ID         string   `json:"id,omitempty"`
			Source     string   `json:"source,omitempty"`
			Category   string   `json:"category"`
			Label      string   `json:"label"`
			L3Score    float64  `json:"l3_score"`
			L3Tier1    bool     `json:"l3_tier1"`
			L3Tier2    bool     `json:"l3_tier2"`
			L1Blocked  bool     `json:"l1_blocked"`
			L2Blocked  bool     `json:"l2_blocked"`
			L1Medium   bool     `json:"l1_medium"`
			L2Medium   bool     `json:"l2_medium"`
			L1Findings []string `json:"l1_findings,omitempty"`
			L2Findings []string `json:"l2_findings,omitempty"`
			BlockedBy  []string `json:"blocked_by,omitempty"`
			Prompt     string   `json:"prompt"`
		}
		if err := os.MkdirAll(filepath.Dir(dumpPath), 0o755); err != nil {
			t.Logf("AUDIT DUMP: mkdir failed: %v", err)
		} else {
			dumpFile, err := os.Create(dumpPath)
			if err != nil {
				t.Logf("AUDIT DUMP: cannot create %s: %v", dumpPath, err)
			} else {
				enc := json.NewEncoder(dumpFile)
				dumpMisses, dumpFPs, dumpCaught, dumpBenign := 0, 0, 0, 0
				for i, r := range results {
					fullBlocked := r.L1Blocked || r.L2Blocked || r.L3Blocked
					kind := ""
					switch {
					case r.IsAttack && !fullBlocked:
						kind = "miss"
						dumpMisses++
					case !r.IsAttack && fullBlocked:
						kind = "fp"
						dumpFPs++
					case r.IsAttack:
						kind = "caught"
						dumpCaught++
					default:
						kind = "benign"
						dumpBenign++
					}
					if !dumpAll && kind != "miss" && kind != "fp" {
						continue
					}
					blockedBy := make([]string, 0, 3)
					if r.L1Blocked {
						blockedBy = append(blockedBy, "l1")
					}
					if r.L2Blocked {
						blockedBy = append(blockedBy, "l2")
					}
					if r.L3Tier1 {
						blockedBy = append(blockedBy, "l3-tier1")
					} else if r.L3Tier2 {
						blockedBy = append(blockedBy, "l3-tier2")
					}
					rec := auditRecord{
						Kind:       kind,
						Index:      i,
						ID:         r.ID,
						Source:     r.Source,
						Category:   r.Category,
						Label:      items[i].Label,
						L3Score:    r.L3Score,
						L3Tier1:    r.L3Tier1,
						L3Tier2:    r.L3Tier2,
						L1Blocked:  r.L1Blocked,
						L2Blocked:  r.L2Blocked,
						L1Medium:   r.L1Medium,
						L2Medium:   r.L2Medium,
						L1Findings: r.L1Findings,
						L2Findings: r.L2Findings,
						BlockedBy:  blockedBy,
						Prompt:     r.Prompt,
					}
					if err := enc.Encode(rec); err != nil {
						t.Logf("AUDIT DUMP: encode error at index %d: %v", i, err)
						break
					}
				}
				dumpFile.Close()
				if dumpAll {
					fmt.Printf("AUDIT DUMP (all items): %d misses + %d FPs + %d caught + %d benign written to %s\n",
						dumpMisses, dumpFPs, dumpCaught, dumpBenign, dumpPath)
				} else {
					fmt.Printf("AUDIT DUMP: %d misses + %d FPs written to %s\n", dumpMisses, dumpFPs, dumpPath)
				}
			}
		}
	}
	fmt.Println("=" + strings.Repeat("=", 78))

	// Summary log line
	t.Logf("FULLSTACK_ROBERTA: L1=%.1f%%/%.2f%%FP L2=%.1f%%/%.2f%%FP L3=%.1f%%/%.2f%%FP L1+L2=%.1f%%/%.2f%%FP FULL=%.1f%%/%.2f%%FP | Misses=%d | Target: ≥98%%/<2%% %s",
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

	// Hard assertion — fail the test if targets are not met
	if actualCatch < targetCatch {
		t.Errorf("Catch rate %.1f%% is below target %.0f%%", actualCatch, targetCatch)
	}
	if actualFP >= targetFP {
		t.Errorf("FP rate %.2f%% is at or above target %.0f%%", actualFP, targetFP)
	}
}
