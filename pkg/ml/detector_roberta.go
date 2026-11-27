// SPDX-License-Identifier: Apache-2.0

// =========================================================================
// AegisGate Platform - RoBERTa-base ONNX Threat Detector
// =========================================================================
//
// This file adds RoBERTa-base inference support to ThreatDetector.
// RoBERTa uses:
//   - Two inputs: input_ids (int64) + attention_mask (int64)
//   - Output: logits (float32[1, 2]) — softmax to get P(adversarial)
//   - Byte-level BPE tokenization (50,265 vocab)
//
// The RoBERTa model is used when LoadModelRoBERTa() is called.
// The Detect() method automatically routes to the correct inference path
// based on which model was loaded.
//
// Training metrics (v1):
//   - F1: 0.9806 (test), 0.9795 (val)
//   - AUC: 0.9976 (test)
//   - At threshold 0.70: 98.06% catch rate, 1.94% FPR
//   - ONNX parity: max abs diff 1.55e-05, 0/5000 classification mismatches
//
// =========================================================================

//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"fmt"
	"log/slog"
	"math"

	onnxruntime "github.com/yalue/onnxruntime_go"
)

// onnxFieldsRoBERTa holds ONNX Runtime session and tensors for RoBERTa.
type onnxFieldsRoBERTa struct {
	session         *onnxruntime.AdvancedSession
	inputIDsTensor  *onnxruntime.Tensor[int64]
	attentionTensor *onnxruntime.Tensor[int64]
	logitsTensor    *onnxruntime.Tensor[float32]
}

// newOnnxFieldsRoBERTa creates an empty onnxFieldsRoBERTa struct.
func newOnnxFieldsRoBERTa() *onnxFieldsRoBERTa {
	return &onnxFieldsRoBERTa{}
}

// robertaMaxLength is the sequence length for RoBERTa-base (256 tokens).
const robertaMaxLength = 256

// LoadModelRoBERTa loads a RoBERTa-base ONNX model and BPE tokenizer.
// This replaces the legacy v22b model with the transformer-based L3-A detector.
//
// Parameters:
//   - modelPath: Path to the RoBERTa ONNX model file
//   - vocabPath: Path to vocab.json (byte-level BPE vocabulary)
//   - mergesPath: Path to merges.txt (BPE merge rules)
func (td *ThreatDetector) LoadModelRoBERTa(modelPath, vocabPath, mergesPath string) error {
	td.mu.Lock()
	defer td.mu.Unlock()

	// WITHDRAWN 2026-11-23: see docs/ML-WITHDRAWN.md — refuse to load.
	return fmt.Errorf("RoBERTa model loading is withdrawn pending retraining (see docs/ML-WITHDRAWN.md)")

	// 1. Load BPE tokenizer
	tok, err := LoadBPETokenizer(vocabPath, mergesPath)
	if err != nil {
		return fmt.Errorf("load roberta tokenizer: %w", err)
	}

	// 2. Auto-discover onnxruntime shared library
	libPath := discoverONNXRuntimeLib(td.config.ONNXRuntimeLibPath)
	if libPath != "" {
		onnxruntime.SetSharedLibraryPath(libPath)
	}

	if !onnxruntime.IsInitialized() {
		if err := onnxruntime.InitializeEnvironment(); err != nil {
			return fmt.Errorf("initialize onnxruntime: %w", err)
		}
	}

	// 3. Compute model hash for integrity verification
	hash, err := computeFileHash(modelPath)
	if err != nil {
		return fmt.Errorf("compute model hash: %w", err)
	}

	// 4. Create input tensors (batch=1, seq_len=256)
	inputShape := onnxruntime.Shape{1, int64(robertaMaxLength)}
	inputIDsData := make([]int64, robertaMaxLength)
	attentionData := make([]int64, robertaMaxLength)

	inputIDsTensor, err := onnxruntime.NewTensor[int64](inputShape, inputIDsData)
	if err != nil {
		return fmt.Errorf("create input_ids tensor: %w", err)
	}

	attentionTensor, err := onnxruntime.NewTensor[int64](inputShape, attentionData)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		return fmt.Errorf("create attention_mask tensor: %w", err)
	}

	// 5. Create output tensor (batch=1, num_labels=2)
	outputShape := onnxruntime.Shape{1, 2}
	logitsData := make([]float32, 2)
	logitsTensor, err := onnxruntime.NewTensor[float32](outputShape, logitsData)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attentionTensor.Destroy()
		return fmt.Errorf("create logits tensor: %w", err)
	}

	// 6. Create deterministic session
	sessionOpts, err := newDeterministicSessionOptions()
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attentionTensor.Destroy()
		_ = logitsTensor.Destroy()
		return fmt.Errorf("create deterministic session options: %w", err)
	}

	session, err := onnxruntime.NewAdvancedSession(
		modelPath,
		[]string{"input_ids", "attention_mask"},
		[]string{"logits"},
		[]onnxruntime.Value{inputIDsTensor, attentionTensor},
		[]onnxruntime.Value{logitsTensor},
		sessionOpts,
	)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attentionTensor.Destroy()
		_ = logitsTensor.Destroy()
		_ = sessionOpts.Destroy()
		return fmt.Errorf("create roberta ONNX session: %w", err)
	}

	// 7. Clean up previous sessions
	_ = td.closeONNX()
	if td.onnxDeBERTa != nil {
		_ = td.closeDeBERTa()
	}
	if td.onnxRoBERTa != nil {
		_ = td.closeRoBERTa()
	}

	// 8. Store new session
	if td.onnxRoBERTa == nil {
		td.onnxRoBERTa = newOnnxFieldsRoBERTa()
	}
	td.onnxRoBERTa.session = session
	td.onnxRoBERTa.inputIDsTensor = inputIDsTensor
	td.onnxRoBERTa.attentionTensor = attentionTensor
	td.onnxRoBERTa.logitsTensor = logitsTensor

	td.bpeTokenizer = tok
	td.useRoBERTa = true
	td.useDeBERTa = false
	td.modelHash = hash
	td.loaded = true

	slog.Info("RoBERTa-base model loaded",
		"path", modelPath,
		"hash", hash[:12],
		"vocab_size", tok.VocabSize(),
		"max_length", robertaMaxLength,
	)

	return nil
}

// inferenceRoBERTa runs the RoBERTa ONNX model on tokenized input.
// Returns the threat score (P(adversarial)) computed via softmax.
func (td *ThreatDetector) inferenceRoBERTa(text string) (float64, bool) {
	if td.onnxRoBERTa == nil || td.onnxRoBERTa.session == nil || td.bpeTokenizer == nil {
		return 0, false
	}

	// 1. Tokenize input
	inputIDs, attentionMask := td.bpeTokenizer.Encode(text)

	// 2. Copy data into tensors
	copy(td.onnxRoBERTa.inputIDsTensor.GetData(), inputIDs)
	copy(td.onnxRoBERTa.attentionTensor.GetData(), attentionMask)

	// 3. Run inference
	if err := td.onnxRoBERTa.session.Run(); err != nil {
		slog.Error("RoBERTa ONNX inference failed", "error", err)
		return 0, false
	}

	// 4. Extract logits and apply softmax
	logits := td.onnxRoBERTa.logitsTensor.GetData()
	if len(logits) < 2 {
		return 0, false
	}

	// Softmax: P(adversarial) = exp(logits[1]) / (exp(logits[0]) + exp(logits[1]))
	logit0 := float64(logits[0])
	logit1 := float64(logits[1])

	// Numerically stable softmax
	maxLogit := math.Max(logit0, logit1)
	exp0 := math.Exp(logit0 - maxLogit)
	exp1 := math.Exp(logit1 - maxLogit)
	sum := exp0 + exp1

	score := exp1 / sum

	// Clamp to [0, 1]
	if score < 0 {
		score = 0
	}
	if score > 1 {
		score = 1
	}

	return score, true
}

// closeRoBERTa cleans up the RoBERTa ONNX session and tensors.
func (td *ThreatDetector) closeRoBERTa() error {
	var firstErr error

	if td.onnxRoBERTa == nil {
		return nil
	}

	if td.onnxRoBERTa.session != nil {
		if err := td.onnxRoBERTa.session.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxRoBERTa.session = nil
	}

	if td.onnxRoBERTa.inputIDsTensor != nil {
		if err := td.onnxRoBERTa.inputIDsTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxRoBERTa.inputIDsTensor = nil
	}

	if td.onnxRoBERTa.attentionTensor != nil {
		if err := td.onnxRoBERTa.attentionTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxRoBERTa.attentionTensor = nil
	}

	if td.onnxRoBERTa.logitsTensor != nil {
		if err := td.onnxRoBERTa.logitsTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxRoBERTa.logitsTensor = nil
	}

	return firstErr
}
