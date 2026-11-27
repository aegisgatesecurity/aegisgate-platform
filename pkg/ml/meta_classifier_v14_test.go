// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"bufio"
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

// v14Item is the JSONL format of the v14 training data
type v14Item struct {
	Text     string `json:"text"`
	Label    string `json:"label"` // "adversarial" or "benign"
	Source   string `json:"source"`
	Category string `json:"category"`
}

// TestMetaClassifier_ExtractV14Features runs the v14 training set (110K items)
// through L1+L2+L3 and outputs features as JSONL for meta-classifier training.
//
// NOTE: legacy offline feature-extraction job against the withdrawn ML stack
// (see docs/ML-WITHDRAWN.md); runs for tens of minutes by design. Skipped
// unless AEGISGATE_RUN_WITHDRAWN_BENCH=1.
//
// Run with:
//
//	CGO_ENABLED=1 AEGISGATE_RUN_WITHDRAWN_BENCH=1 go test ./pkg/ml/ -run TestMetaClassifier_ExtractV14Features -v -timeout 3600s
func TestMetaClassifier_ExtractV14Features(t *testing.T) {
	if os.Getenv("AEGISGATE_RUN_WITHDRAWN_BENCH") != "1" {
		t.Skip("withdrawn-stack offline job; set AEGISGATE_RUN_WITHDRAWN_BENCH=1 to run (~tens of minutes)")
	}
	// Find v14 training data
	v14Candidates := []string{
		filepath.Join("..", "..", "training", "raw_data", "combined_training_v14.jsonl"),
		filepath.Join("training", "raw_data", "combined_training_v14.jsonl"),
	}
	var v14Path string
	for _, p := range v14Candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			v14Path = abs
			break
		}
	}
	if v14Path == "" {
		t.Skip("v14 training data not found")
	}

	modelPath := findHybridModelPath(t)
	vocabPath := findHybridVocabPath(t)

	// --- Load v14 data ---
	f, err := os.Open(v14Path)
	if err != nil {
		t.Fatalf("Failed to open v14 data: %v", err)
	}
	defer f.Close()

	var items []v14Item
	fileScanner := bufio.NewScanner(f)
	fileScanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	for fileScanner.Scan() {
		var item v14Item
		if err := json.Unmarshal(fileScanner.Bytes(), &item); err != nil {
			continue
		}
		items = append(items, item)
	}
	t.Logf("Loaded %d v14 items from %s", len(items), v14Path)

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

	// --- Initialize L3 (hybrid ONNX model) ---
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
	outPath := filepath.Join("..", "..", "training", "meta_classifier_v14_features.jsonl")
	outFile, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("Failed to create output file: %v", err)
	}
	defer outFile.Close()

	writer := bufio.NewWriter(outFile)
	defer writer.Flush()

	encoder := json.NewEncoder(writer)

	startTime := time.Now()
	var attacks, benign int

	for i, item := range items {
		// Normalize label: "adversarial" → "attack"
		label := item.Label
		if label == "adversarial" {
			label = "attack"
		}

		// L1: Scanner
		l1Findings := scn.ScanFast(item.Text)
		l1Feats := make([]L1Feature, 0, len(l1Findings))
		for _, f := range l1Findings {
			l1Feats = append(l1Feats, L1Feature{
				Name:     f.Pattern.Name,
				Severity: int(f.Pattern.Severity),
				Category: string(f.Pattern.Category),
			})
		}

		// L2: ATLAS
		l2Findings := atlas.CheckFast(item.Text)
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
		wordIDs, charIDs := ht.encode(item.Text)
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

		// Generate a unique ID
		id := fmt.Sprintf("v14-%06d", i)

		if err := encoder.Encode(MetaItem{
			ID:         id,
			Label:      label,
			Category:   item.Category,
			L3Score:    l3Score,
			L1Findings: l1Feats,
			L2Findings: l2Feats,
		}); err != nil {
			t.Fatalf("Failed to encode item: %v", err)
		}

		if label == "attack" {
			attacks++
		} else {
			benign++
		}

		if (i+1)%10000 == 0 {
			elapsed := time.Since(startTime)
			rate := float64(i+1) / elapsed.Seconds()
			remaining := float64(len(items)-i-1) / rate
			t.Logf("  Processed %d/%d (%.1fs elapsed, %.0f items/s, ~%.0fs remaining)",
				i+1, len(items), elapsed.Seconds(), rate, remaining)
		}
	}

	writer.Flush()
	elapsed := time.Since(startTime)

	absPath, _ := filepath.Abs(outPath)
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  V14 FEATURE EXTRACTION COMPLETE")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Items: %d (%d attacks, %d benign) | Time: %.1fs | Output: %s\n",
		len(items), attacks, benign, elapsed.Seconds(), absPath)
	fmt.Printf("Rate: %.0f items/s\n", float64(len(items))/elapsed.Seconds())
	fmt.Println("=" + strings.Repeat("=", 78))
}
