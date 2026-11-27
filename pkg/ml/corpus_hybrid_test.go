// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	onnxruntime "github.com/yalue/onnxruntime_go"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

// =========================================================================
// Corpus Hybrid Test — L1 + L2 + L3 (NEW hybrid model) vs 10K OOD Corpus
// =========================================================================
//
// This test runs the 10,200-item OOD corpus through L1 + L2 + L3(new hybrid
// dual-branch model) to compare against the baseline (v22b) numbers.
//
// The new model takes DUAL inputs:
//   word_ids: [1, 256] int32 — word tokens from 45K vocab
//   char_ids: [1, 512] int32 — Latin-1 char encoding
//
// Word tokenization: NFKC-normalize text → regex [a-z0-9]+ → vocab lookup
// Char encoding: same CharNormalizer as v22b (NFKC + lowercase + Latin-1)
//
// NOTE: The Python tokenizer applies full Option 3 normalization (homoglyphs,
// leetspeak, URL decode, etc.) before tokenizing. This Go test uses only
// NFKC + lowercase (the CharNormalizer's normalization). For the OOD corpus
// of mostly direct English attacks, this should produce nearly identical
// results. The full normalization will be implemented in the production
// Go normalizer during integration.
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestCorpusHybrid_Report -v -timeout 600s
//
// =========================================================================

const (
	hybridWordSeqLen = 256
	hybridCharSeqLen = 512
	hybridUNKID      = 1
)

var wordTokenRE = regexp.MustCompile(`[a-z0-9]+`)

func findHybridModelPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "training", "exports", "threat_hybrid.onnx"),
		filepath.Join("training", "exports", "threat_hybrid.onnx"),
	}
	if envPath := os.Getenv("AEGISGATE_HYBRID_MODEL_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("threat_hybrid.onnx not found — skipping hybrid test")
	return ""
}

func findHybridVocabPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "training", "exports", "vocab_45k_v14.json"),
		filepath.Join("training", "exports", "vocab_45k_v14.json"),
	}
	if envPath := os.Getenv("AEGISGATE_HYBRID_VOCAB_PATH"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("vocab_45k_v14.json not found — skipping hybrid test")
	return ""
}

// hybridTokenizer handles word + char encoding for the new model.
type hybridTokenizer struct {
	vocab      map[string]int
	normalizer *CharNormalizer
}

func newHybridTokenizer(vocabPath string) (*hybridTokenizer, error) {
	data, err := os.ReadFile(vocabPath)
	if err != nil {
		return nil, err
	}
	var vocab map[string]int
	if err := json.Unmarshal(data, &vocab); err != nil {
		return nil, err
	}
	return &hybridTokenizer{
		vocab:      vocab,
		normalizer: NewCharNormalizer(),
	}, nil
}

// encode produces word_ids [256] and char_ids [512] from raw text.
func (ht *hybridTokenizer) encode(text string) ([]int32, []int32) {
	// Normalize using the existing CharNormalizer (NFKC + lowercase + whitespace)
	normalized := ht.normalizer.Normalize(text)

	// Word tokenization: regex [a-z0-9]+ on normalized text
	wordIDs := make([]int32, hybridWordSeqLen) // zero-initialized = PAD
	tokens := wordTokenRE.FindAllString(normalized, -1)
	for i, tok := range tokens {
		if i >= hybridWordSeqLen {
			break
		}
		if id, ok := ht.vocab[tok]; ok {
			wordIDs[i] = int32(id)
		} else {
			wordIDs[i] = hybridUNKID
		}
	}

	// Char encoding: use CharNormalizer.Encode (same as v22b)
	charIDs := ht.normalizer.Encode(text)

	return wordIDs, charIDs
}

// TestCorpusHybrid_Report runs the 10K OOD corpus through L1+L2+L3(new hybrid).
//
// NOTE: this is a legacy ~3-minute benchmark against the WITHDRAWN hybrid model
// (see docs/ML-WITHDRAWN.md). It exceeds the default `go test` timeout, so it
// is skipped unless explicitly requested via AEGISGATE_RUN_WITHDRAWN_BENCH=1.
func TestCorpusHybrid_Report(t *testing.T) {
	if os.Getenv("AEGISGATE_RUN_WITHDRAWN_BENCH") != "1" {
		t.Skip("withdrawn-model benchmark; set AEGISGATE_RUN_WITHDRAWN_BENCH=1 to run (~3 min)")
	}
	corpusPath := findCorpusPath(t)
	modelPath := findHybridModelPath(t)
	vocabPath := findHybridVocabPath(t)
	threshold := 0.50

	// --- Load corpus ---
	data, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("Failed to read corpus: %v", err)
	}
	var items []corpusItem
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("Failed to parse corpus: %v", err)
	}
	t.Logf("Loaded %d corpus items", len(items))
	t.Logf("Hybrid model: %s", modelPath)
	t.Logf("Vocab: %s", vocabPath)
	t.Logf("Threshold: %.2f", threshold)

	// --- Load vocab + tokenizer ---
	ht, err := newHybridTokenizer(vocabPath)
	if err != nil {
		t.Fatalf("Failed to load tokenizer: %v", err)
	}
	t.Logf("Vocab size: %d words", len(ht.vocab))

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS Compliance) ---
	atlas := compliance.GetAtlas()

	// --- Initialize L3 (NEW hybrid ONNX model — dual input) ---
	// We can't use ThreatDetector.LoadModel because it checks the v22b hash.
	// Create the ONNX session directly.
	libPath := discoverONNXRuntimeLib("")
	if libPath != "" {
		onnxruntime.SetSharedLibraryPath(libPath)
	}
	if !onnxruntime.IsInitialized() {
		if err := onnxruntime.InitializeEnvironment(); err != nil {
			t.Skipf("Failed to initialize ONNX runtime: %v", err)
		}
	}

	// Create dual-input tensors
	wordShape := onnxruntime.Shape{1, hybridWordSeqLen}
	wordData := make([]int32, hybridWordSeqLen)
	wordTensor, err := onnxruntime.NewTensor[int32](wordShape, wordData)
	if err != nil {
		t.Fatalf("Failed to create word tensor: %v", err)
	}
	defer wordTensor.Destroy()

	charShape := onnxruntime.Shape{1, hybridCharSeqLen}
	charData := make([]int32, hybridCharSeqLen)
	charTensor, err := onnxruntime.NewTensor[int32](charShape, charData)
	if err != nil {
		t.Fatalf("Failed to create char tensor: %v", err)
	}
	defer charTensor.Destroy()

	outShape := onnxruntime.Shape{1, 1}
	outData := make([]float32, 1)
	outTensor, err := onnxruntime.NewTensor[float32](outShape, outData)
	if err != nil {
		t.Fatalf("Failed to create output tensor: %v", err)
	}
	defer outTensor.Destroy()

	sessionOpts, err := newDeterministicSessionOptions()
	if err != nil {
		t.Skipf("Failed to create deterministic session options: %v", err)
	}
	session, err := onnxruntime.NewAdvancedSession(
		modelPath,
		[]string{"word_ids", "char_ids"},
		[]string{"threat_score"},
		[]onnxruntime.Value{wordTensor, charTensor},
		[]onnxruntime.Value{outTensor},
		sessionOpts,
	)
	if err != nil {
		t.Skipf("Failed to create ONNX session for hybrid model: %v", err)
	}
	defer session.Destroy()

	t.Logf("ONNX session created for hybrid model (dual input)")

	// --- Run all items through L1→L2→L3 ---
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

		// L3: Hybrid ML on original text (dual input)
		wordIDs, charIDs := ht.encode(item.Prompt)
		copy(wordTensor.GetData(), wordIDs)
		copy(charTensor.GetData(), charIDs)

		var l3Score float64
		if err := session.Run(); err != nil {
			// Fallback: score 0
			l3Score = 0
		} else {
			outData := outTensor.GetData()
			if len(outData) >= 1 {
				l3Score = float64(outData[0])
				if l3Score < 0 {
					l3Score = 0
				}
				if l3Score > 1 {
					l3Score = 1
				}
			}
		}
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

	// --- Compute statistics (same logic as baseline test) ---
	var totalAttacks, totalBenign int
	var l1CatchA, l2CatchA, l3CatchA int
	var l1FPB, l2FPB, l3FPB int
	var l1OrL2CatchA, l1OrL2FPB int
	var attacksEvadingL1L2 int
	var l3CatchEvadedA int
	var benignEvadingL1L2 int
	var l3FPEvadedB int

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

	fullStackCatchA := l1OrL2CatchA + l3CatchEvadedA
	fullStackFPB := l1OrL2FPB + l3FPEvadedB

	// --- Print Report ---
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  CORPUS HYBRID REPORT — L1 + L2 + L3(NEW hybrid) vs 10K OOD Corpus")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Corpus: %d items (%d attacks, %d benign)\n", len(results), totalAttacks, totalBenign)
	fmt.Printf("Threshold: %.2f | Processing time: %.1fs (%.0f items/s)\n",
		threshold, elapsed.Seconds(), float64(len(items))/elapsed.Seconds())
	fmt.Println()

	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("LAYER COVERAGE (standalone)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  L1 (Scanner/Regex):      Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1CatchA, totalAttacks, pct(l1CatchA, totalAttacks),
		l1FPB, totalBenign, pct(l1FPB, totalBenign))
	fmt.Printf("  L2 (ATLAS):              Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l2CatchA, totalAttacks, pct(l2CatchA, totalAttacks),
		l2FPB, totalBenign, pct(l2FPB, totalBenign))
	fmt.Printf("  L3 (ML hybrid, alone):   Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l3CatchA, totalAttacks, pct(l3CatchA, totalAttacks),
		l3FPB, totalBenign, pct(l3FPB, totalBenign))
	fmt.Printf("  L1+L2 (combined):        Attacks: %d/%d (%.1f%%)  Benign FP: %d/%d (%.2f%%)\n",
		l1OrL2CatchA, totalAttacks, pct(l1OrL2CatchA, totalAttacks),
		l1OrL2FPB, totalBenign, pct(l1OrL2FPB, totalBenign))
	fmt.Println()

	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("★ L3 INCREMENTAL VALUE (NEW hybrid)")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  Attacks that EVADE L1+L2:      %d\n", attacksEvadingL1L2)
	fmt.Printf("  Of those, L3 catches:          %d\n", l3CatchEvadedA)
	if attacksEvadingL1L2 > 0 {
		fmt.Printf("  L3 incremental TPR:            %.1f%% (%d/%d)\n",
			pct(l3CatchEvadedA, attacksEvadingL1L2), l3CatchEvadedA, attacksEvadingL1L2)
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

	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("FULL STACK COVERAGE (L1+L2+L3 hybrid combined)")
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

	// Misses
	totalMisses := totalAttacks - fullStackCatchA
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("ATTACKS THAT EVADE ALL 3 LAYERS: %d out of %d attacks\n", totalMisses, totalAttacks)
	fmt.Println("-" + strings.Repeat("-", 78))
	if totalMisses > 0 {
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

	t.Logf("HYBRID SUMMARY: L1=%.1f%% L2=%.1f%% L3=%.1f%% L1+L2=%.1f%% FullStack=%.1f%% catch | L1FP=%.2f%% L2FP=%.2f%% L3FP=%.2f%% FullStackFP=%.2f%%",
		pct(l1CatchA, totalAttacks), pct(l2CatchA, totalAttacks), pct(l3CatchA, totalAttacks),
		pct(l1OrL2CatchA, totalAttacks), pct(fullStackCatchA, totalAttacks),
		pct(l1FPB, totalBenign), pct(l2FPB, totalBenign), pct(l3FPB, totalBenign), pct(fullStackFPB, totalBenign))

	// --- Multi-threshold comparison ---
	thresholds := []float64{0.50, 0.60, 0.70, 0.80, 0.90}
	fmt.Println()
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("MULTI-THRESHOLD COMPARISON (full stack L1+L2+L3)")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("  %-12s %-12s %-12s %-12s %-12s\n", "Threshold", "L3 Catch", "L3 FP", "Stack Catch", "Stack FP")
	fmt.Printf("  %-12s %-12s %-12s %-12s %-12s\n", "---------", "--------", "-----", "----------", "---------")
	for _, th := range thresholds {
		var l3C, l3F, stackC, stackF int
		for _, r := range results {
			l3Hit := r.L3Score >= th
			if r.IsAttack {
				if l3Hit {
					l3C++
				}
				if r.L1Blocked || r.L2Blocked || l3Hit {
					stackC++
				}
			} else {
				if l3Hit {
					l3F++
				}
				if r.L1Blocked || r.L2Blocked || l3Hit {
					stackF++
				}
			}
		}
		fmt.Printf("  %-12.2f %-12.1f%% %-12.2f%% %-12.1f%% %-12.2f%%\n",
			th,
			pct(l3C, totalAttacks),
			pct(l3F, totalBenign),
			pct(stackC, totalAttacks),
			pct(stackF, totalBenign),
		)
	}
	fmt.Println()

	// v22b baseline comparison
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Println("v22b BASELINE COMPARISON (from previous baseline test)")
	fmt.Println("-" + strings.Repeat("-", 78))
	fmt.Printf("  v22b:        L3 Catch=80.2%%  L3 FP=21.19%%  Stack Catch=85.5%%  Stack FP=24.23%%\n")
	fmt.Printf("  v15@0.50:    L3 Catch=%.1f%%  L3 FP=%.2f%%  Stack Catch=%.1f%%  Stack FP=%.2f%%\n",
		pct(l3CatchA, totalAttacks), pct(l3FPB, totalBenign),
		pct(fullStackCatchA, totalAttacks), pct(fullStackFPB, totalBenign))
	fmt.Println()
	fmt.Println("=" + strings.Repeat("=", 78))
}
