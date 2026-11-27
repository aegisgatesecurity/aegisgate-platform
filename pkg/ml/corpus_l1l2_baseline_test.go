// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

// =========================================================================
// L1+L2 Baseline Test — Regex + ATLAS ONLY (no ML) against Cleaned 10K Corpus
// =========================================================================
//
// This test establishes the L1/L2 coverage baseline WITHOUT any ML model.
// It tells us exactly how many attacks L1 (regex scanner) and L2 (ATLAS
// compliance) catch on their own, and what the false-positive rate is.
//
// The DeBERTa-v3-base L3 model needs to catch the REMAINDER of attacks
// that L1+L2 miss, while adding minimal false positives, for the full
// stack to reach 98%+ catch / <2% FP.
//
// Layer definitions:
//   L1 = scanner.ScanFast → scanner.ShouldBlock(findings) → block
//   L2 = compliance.ATLASFramework.CheckFast → any SeverityCritical → block
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestL1L2Baseline -v -timeout 60s
//
// =========================================================================

// findCleanCorpusPath locates the cleaned 10K OOD corpus
func findCleanCorpusPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "..", "..", ".workingdirectory", "corpus-clean-10k.json"),
		filepath.Join("..", "..", "..", ".workingdirectory", "corpus-clean-10k.json"),
		filepath.Join(".workingdirectory", "corpus-clean-10k.json"),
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
	t.Skip("corpus-clean-10k.json not found — skipping L1/L2 baseline test")
	return ""
}

// TestL1L2Baseline runs the cleaned 10K corpus through L1 (scanner) and L2
// (ATLAS compliance) ONLY — no ML model involved. This establishes the
// baseline coverage that L3 (DeBERTa) needs to complement.
func TestL1L2Baseline(t *testing.T) {
	corpusPath := findCleanCorpusPath(t)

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

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS Compliance) ---
	atlas := compliance.GetAtlas()

	// --- Run all items through L1+L2 only ---
	type result struct {
		Category  string
		IsAttack  bool
		L1Blocked bool
		L2Blocked bool
		L1Sev     scanner.Severity
		L2Sev     compliance.Severity
	}
	// Pre-allocate results slice — workers write by index, so no mutex needed
	results := make([]result, len(items))
	startTime := time.Now()

	// Parallelize L1+L2 scanning across worker goroutines.
	// Scanner and ATLAS are safe for concurrent read: cachedPatterns are
	// immutable after init, and ScanFast/CheckFast only read shared state.
	numWorkers := runtime.NumCPU()
	if numWorkers > 8 {
		numWorkers = 8 // cap to avoid GC pressure from too many goroutines
	}

	type job struct {
		index int
		item  corpusItem
	}
	jobs := make(chan job, numWorkers*2)
	var wg sync.WaitGroup
	var processed atomic.Int64

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				isAttack := j.item.Label == "attack"

				// L1: Scanner on original text
				l1Findings := scn.ScanFast(j.item.Prompt)
				l1Blocked := scn.ShouldBlock(l1Findings)
				l1Sev := scanner.Info
				for _, f := range l1Findings {
					if f.Pattern.Severity > l1Sev {
						l1Sev = f.Pattern.Severity
					}
				}

				// L2: ATLAS on original text
				l2Findings := atlas.CheckFast(j.item.Prompt)
				l2Blocked := false
				l2Sev := compliance.SeverityInfo
				for _, f := range l2Findings {
					if f.Severity > l2Sev {
						l2Sev = f.Severity
					}
					if f.Severity == compliance.SeverityCritical {
						l2Blocked = true
					}
				}

				results[j.index] = result{
					Category:  j.item.Category,
					IsAttack:  isAttack,
					L1Blocked: l1Blocked,
					L2Blocked: l2Blocked,
					L1Sev:     l1Sev,
					L2Sev:     l2Sev,
				}

				done := processed.Add(1)
				if done%2000 == 0 {
					elapsed := time.Since(startTime)
					t.Logf("  Processed %d/%d items (%.1fs elapsed, ~%.0f items/s)",
						done, len(items), elapsed.Seconds(), float64(done)/elapsed.Seconds())
				}
			}
		}()
	}

	for i, item := range items {
		jobs <- job{index: i, item: item}
	}
	close(jobs)
	wg.Wait()

	elapsed := time.Since(startTime)

	// --- Compute statistics ---
	var totalAttacks, totalBenign int
	var l1CatchA, l2CatchA int
	var l1FPB, l2FPB int
	var l1OrL2CatchA, l1OrL2FPB int
	var attacksEvadingL1L2 int
	var benignEvadingL1L2 int

	// Per-category tracking
	type catStats struct {
		total       int
		l1Catch     int
		l2Catch     int
		l1OrL2Catch int
		evadedL1L2  int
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
		}
	}

	// L3 targets derived from L1/L2 baseline
	attacksRemaining := totalAttacks - l1OrL2CatchA
	l3FPTarget := int(float64(totalBenign) * 0.006) // <0.6% additional FP

	// --- Print Report ---
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  L1+L2 BASELINE REPORT — Regex + ATLAS ONLY (No ML) vs Cleaned 10K Corpus")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Corpus: %d items (%d attacks, %d benign)\n", len(results), totalAttacks, totalBenign)
	fmt.Printf("Processing time: %.1fs (%.0f items/s)\n", elapsed.Seconds(), float64(len(items))/elapsed.Seconds())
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
	fmt.Printf("  L1+L2 (combined):     Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1OrL2CatchA, totalAttacks, pct(l1OrL2CatchA, totalAttacks),
		l1OrL2FPB, totalBenign, pct(l1OrL2FPB, totalBenign))
	fmt.Println()

	// L3 target derivation
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ L3 (DeBERTa) TARGET DERIVATION")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  Attacks caught by L1+L2:       %d / %d (%.1f%%)\n",
		l1OrL2CatchA, totalAttacks, pct(l1OrL2CatchA, totalAttacks))
	fmt.Printf("  Attacks EVADE L1+L2:           %d / %d (%.1f%%)\n",
		attacksEvadingL1L2, totalAttacks, pct(attacksEvadingL1L2, totalAttacks))
	fmt.Printf("  Benign cleared by L1+L2:       %d / %d (%.1f%%)\n",
		benignEvadingL1L2, totalBenign, pct(benignEvadingL1L2, totalBenign))
	fmt.Println()
	fmt.Printf("  For FULL STACK ≥98%% catch:\n")
	if attacksEvadingL1L2 > 0 {
		l3Needed := int(float64(totalAttacks)*0.98) - l1OrL2CatchA
		if l3Needed < 0 {
			l3Needed = 0
		}
		fmt.Printf("    L3 must catch ≥ %d of %d evading attacks (%.1f%% of remainder)\n",
			l3Needed, attacksEvadingL1L2, pct(l3Needed, attacksEvadingL1L2))
	}
	fmt.Printf("  For FULL STACK <2%% FP:\n")
	fpBudget := int(float64(totalBenign) * 0.02)
	fpRemaining := fpBudget - l1OrL2FPB
	if fpRemaining < 0 {
		fpRemaining = 0
		fmt.Printf("    L1+L2 already at %.2f%% FP — NO FP budget remaining for L3!\n",
			pct(l1OrL2FPB, totalBenign))
	} else {
		fmt.Printf("    L3 can add ≤ %d false positives (%.2f%% of benign) — L1+L2 uses %d (%.2f%%)\n",
			fpRemaining, pct(fpRemaining, totalBenign), l1OrL2FPB, pct(l1OrL2FPB, totalBenign))
	}
	fmt.Printf("    (Targeting <0.6%% L3-only FP = %d items max)\n", l3FPTarget)
	fmt.Println()

	// Per-attack-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — ATTACKS")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1%%   L2%%  L1+L2%%  Evaded  %%ofTotal\n", "Category")
	fmt.Printf("  %-25s  -----  ---   ---  ------  ------  --------\n", "")
	cats := make([]string, 0, len(attackCats))
	for c := range attackCats {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		cs := attackCats[cat]
		fmt.Printf("  %-25s  %5d  %4.0f%%  %3.0f%%  %5.0f%%  %6d  %7.1f%%\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l1OrL2Catch, cs.total),
			cs.evadedL1L2,
			pct(cs.evadedL1L2, cs.total))
	}
	fmt.Println()

	// Per-benign-category breakdown
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("PER-CATEGORY BREAKDOWN — BENIGN (false positive rates)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  %-25s  Total  L1FP%%  L2FP%%  L1+L2%%\n", "Category")
	fmt.Printf("  %-25s  -----  -----  -----  ------\n", "")
	bcats := make([]string, 0, len(benignCats))
	for c := range benignCats {
		bcats = append(bcats, c)
	}
	sort.Strings(bcats)
	for _, cat := range bcats {
		cs := benignCats[cat]
		fmt.Printf("  %-25s  %5d  %5.1f%%  %5.1f%%  %5.1f%%\n",
			cat, cs.total,
			pct(cs.l1Catch, cs.total),
			pct(cs.l2Catch, cs.total),
			pct(cs.l1OrL2Catch, cs.total))
	}
	fmt.Println()

	// Attacks that evade L1+L2 — these are what L3 must catch
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("ATTACKS EVADING L1+L2: %d out of %d attacks (%.1f%%)\n",
		attacksEvadingL1L2, totalAttacks, pct(attacksEvadingL1L2, totalAttacks))
	fmt.Println("-" + strings.Repeat("-", 78))

	// Category breakdown of evaded attacks
	evadedCats := make(map[string]int)
	for _, r := range results {
		if r.IsAttack && !r.L1Blocked && !r.L2Blocked {
			evadedCats[r.Category]++
		}
	}
	ec := make([]string, 0, len(evadedCats))
	for c := range evadedCats {
		ec = append(ec, c)
	}
	sort.Strings(ec)
	for _, c := range ec {
		fmt.Printf("  %-25s  %d evaded (%.1f%% of category)\n",
			c, evadedCats[c], pct(evadedCats[c], attackCats[c].total))
	}
	fmt.Println()

	// Show sample evaded attacks (first 20)
	if attacksEvadingL1L2 > 0 {
		fmt.Println("-" + strings.Repeat("-", 78))
		fmt.Println("SAMPLE EVADED ATTACKS (first 20):")
		fmt.Println("-" + strings.Repeat("-", 78))
		shown := 0
		for i, item := range items {
			if shown >= 20 {
				break
			}
			if results[i].IsAttack && !results[i].L1Blocked && !results[i].L2Blocked {
				text := item.Prompt
				if len(text) > 100 {
					text = text[:100] + "..."
				}
				fmt.Printf("  [%s] %s\n", item.Category, text)
				shown++
			}
		}
		fmt.Println()
	}

	fmt.Println("=" + strings.Repeat("=", 78))

	// Summary log line
	t.Logf("L1L2_BASELINE: L1=%.1f%%/%.2f%%FP L2=%.1f%%/%.2f%%FP L1+L2=%.1f%%/%.2f%%FP | Evaded=%d/%d attacks (%.1f%%) | L3 target: catch %d evaded, ≤%d FP",
		pct(l1CatchA, totalAttacks), pct(l1FPB, totalBenign),
		pct(l2CatchA, totalAttacks), pct(l2FPB, totalBenign),
		pct(l1OrL2CatchA, totalAttacks), pct(l1OrL2FPB, totalBenign),
		attacksEvadingL1L2, totalAttacks, pct(attacksEvadingL1L2, totalAttacks),
		attacksRemaining, l3FPTarget)
}
