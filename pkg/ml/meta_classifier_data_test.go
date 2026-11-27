// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	onnxruntime "github.com/yalue/onnxruntime_go"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

// =========================================================================
// Meta-Classifier Feature Extraction
// =========================================================================
//
// Runs all 10K OOD corpus items through L1 (Scanner) + L2 (ATLAS) + L3 (hybrid
// ONNX model) and outputs rich features as JSONL for meta-classifier training.
//
// Each output line contains:
//   - id, label, category (from corpus)
//   - l3_score (raw float from ML model)
//   - l1_findings: [{name, severity, category}] — all L1 findings
//   - l2_findings: [{technique, severity, category, block}] — all L2 findings
//
// The Python meta-classifier trainer will engineer features from these raw
// findings (max severity, finding counts, category flags, interactions).
//
// Run with:
//   CGO_ENABLED=1 go test ./pkg/ml/ -run TestMetaClassifier_ExtractFeatures -v -timeout 600s
//
// =========================================================================

// L1Feature represents a single L1 scanner finding
type L1Feature struct {
	Name     string `json:"name"`
	Severity int    `json:"severity"` // 0=Info, 1=Low, 2=Medium, 3=High, 4=Critical
	Category string `json:"category"`
}

// L2Feature represents a single L2 ATLAS finding
type L2Feature struct {
	Technique string `json:"technique"`
	Severity  string `json:"severity"` // "Critical", "High", "Medium", "Low", "Info"
	Category  string `json:"category"`
	Block     bool   `json:"block"`
}

// MetaItem is one corpus item with all layer features
type MetaItem struct {
	ID         string      `json:"id"`
	Label      string      `json:"label"`
	Category   string      `json:"category"`
	L3Score    float64     `json:"l3_score"`
	L1Findings []L1Feature `json:"l1_findings"`
	L2Findings []L2Feature `json:"l2_findings"`
}

// NOTE: legacy offline feature-extraction job against the withdrawn ML stack
// (see docs/ML-WITHDRAWN.md); multi-minute by design. Skipped unless
// AEGISGATE_RUN_WITHDRAWN_BENCH=1.
func TestMetaClassifier_ExtractFeatures(t *testing.T) {
	if os.Getenv("AEGISGATE_RUN_WITHDRAWN_BENCH") != "1" {
		t.Skip("withdrawn-stack offline job; set AEGISGATE_RUN_WITHDRAWN_BENCH=1 to run (~minutes)")
	}
	corpusPath := findCorpusPath(t)
	modelPath := findHybridModelPath(t)
	vocabPath := findHybridVocabPath(t)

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

	// --- Load vocab + tokenizer ---
	ht, err := newHybridTokenizer(vocabPath)
	if err != nil {
		t.Fatalf("Failed to load tokenizer: %v", err)
	}

	// --- Initialize L1 (Scanner) ---
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// --- Initialize L2 (ATLAS) ---
	atlas := compliance.GetAtlas()

	// --- Initialize L3 (hybrid ONNX model — dual input) ---
	libPath := discoverONNXRuntimeLib("")
	if libPath != "" {
		onnxruntime.SetSharedLibraryPath(libPath)
	}
	if !onnxruntime.IsInitialized() {
		if err := onnxruntime.InitializeEnvironment(); err != nil {
			t.Skipf("Failed to initialize ONNX runtime: %v", err)
		}
	}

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
		t.Skipf("Failed to create ONNX session: %v", err)
	}
	defer session.Destroy()

	// --- Process all items ---
	metaItems := make([]MetaItem, 0, len(items))
	startTime := time.Now()

	for i, item := range items {
		// L1: Scanner
		l1Findings := scn.ScanFast(item.Prompt)
		l1Feats := make([]L1Feature, 0, len(l1Findings))
		for _, f := range l1Findings {
			l1Feats = append(l1Feats, L1Feature{
				Name:     f.Pattern.Name,
				Severity: int(f.Pattern.Severity),
				Category: string(f.Pattern.Category),
			})
		}

		// L2: ATLAS
		l2Findings := atlas.CheckFast(item.Prompt)
		l2Feats := make([]L2Feature, 0, len(l2Findings))
		for _, f := range l2Findings {
			l2Feats = append(l2Feats, L2Feature{
				Technique: f.Technique,
				Severity:  string(f.Severity),
				Category:  f.Category,
				Block:     f.Block,
			})
		}

		// L3: Hybrid ML (dual input)
		wordIDs, charIDs := ht.encode(item.Prompt)
		copy(wordTensor.GetData(), wordIDs)
		copy(charTensor.GetData(), charIDs)

		var l3Score float64
		if err := session.Run(); err != nil {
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

		metaItems = append(metaItems, MetaItem{
			ID:         item.ID,
			Label:      item.Label,
			Category:   item.Category,
			L3Score:    l3Score,
			L1Findings: l1Feats,
			L2Findings: l2Feats,
		})

		if (i+1)%2000 == 0 {
			elapsed := time.Since(startTime)
			t.Logf("  Processed %d/%d items (%.1fs elapsed)", i+1, len(items), elapsed.Seconds())
		}
	}

	elapsed := time.Since(startTime)

	// --- Write JSONL output ---
	outPath := filepath.Join("..", "..", "training", "meta_classifier_features.jsonl")
	outFile, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("Failed to create output file: %v", err)
	}
	defer outFile.Close()

	encoder := json.NewEncoder(outFile)
	for _, mi := range metaItems {
		if err := encoder.Encode(mi); err != nil {
			t.Fatalf("Failed to encode item: %v", err)
		}
	}

	absPath, _ := filepath.Abs(outPath)
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  META-CLASSIFIER FEATURE EXTRACTION COMPLETE")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Items: %d | Time: %.1fs | Output: %s\n", len(metaItems), elapsed.Seconds(), absPath)

	// Quick summary
	var attacks, benign int
	for _, mi := range metaItems {
		if mi.Label == "attack" {
			attacks++
		} else {
			benign++
		}
	}
	fmt.Printf("Attacks: %d | Benign: %d\n", attacks, benign)
	fmt.Println("=" + strings.Repeat("=", 78))
}
