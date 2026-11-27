// SPDX-License-Identifier: Apache-2.0

// =========================================================================
// AegisGate Platform - DeBERTa-v3-base ONNX Threat Detector
// =========================================================================
//
// This file adds DeBERTa-v3-base inference support to ThreatDetector.
// Unlike the legacy v22b model (single input → single score), DeBERTa uses:
//   - Two inputs: input_ids (int64) + attention_mask (int64)
//   - Output: logits (float32[1, 2]) — softmax to get P(adversarial)
//   - SentencePiece tokenization instead of character-level encoding
//
// The DeBERTa model is used when LoadModelDeBERTa() is called instead of
// LoadModel(). The Detect() method automatically routes to the correct
// inference path based on which model was loaded.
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

// onnxFieldsDeBERTa holds ONNX Runtime session and tensors for DeBERTa-v3.
type onnxFieldsDeBERTa struct {
	session         *onnxruntime.AdvancedSession
	inputIDsTensor  *onnxruntime.Tensor[int64]
	attentionTensor *onnxruntime.Tensor[int64]
	logitsTensor    *onnxruntime.Tensor[float32]
}

// newOnnxFieldsDeBERTa creates an empty onnxFieldsDeBERTa struct.
func newOnnxFieldsDeBERTa() *onnxFieldsDeBERTa {
	return &onnxFieldsDeBERTa{}
}

// debertaMaxLength is the sequence length for DeBERTa-v3-base (256 tokens).
const debertaMaxLength = 256

// LoadModelDeBERTa loads a DeBERTa-v3-base ONNX model and SentencePiece tokenizer.
// This replaces the legacy v22b model with the transformer-based L3-A detector.
//
// Parameters:
//   - modelPath: Path to the DeBERTa ONNX model file
//   - tokenizerPath: Path to the exported tokenizer JSON file
func (td *ThreatDetector) LoadModelDeBERTa(modelPath, tokenizerPath string) error {
	td.mu.Lock()
	defer td.mu.Unlock()

	// WITHDRAWN 2026-11-23: see docs/ML-WITHDRAWN.md — refuse to load.
	return fmt.Errorf("DeBERTa model loading is withdrawn pending retraining (see docs/ML-WITHDRAWN.md)")

	// 1. Load SentencePiece tokenizer
	tok, err := LoadSentencePieceTokenizer(tokenizerPath)
	if err != nil {
		return fmt.Errorf("load deberta tokenizer: %w", err)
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
	inputShape := onnxruntime.Shape{1, int64(debertaMaxLength)}
	inputIDsData := make([]int64, debertaMaxLength)
	attentionData := make([]int64, debertaMaxLength)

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
		return fmt.Errorf("create deberta ONNX session: %w", err)
	}

	// 7. Clean up previous sessions
	_ = td.closeONNX()
	if td.onnxDeBERTa != nil {
		_ = td.closeDeBERTa()
	}

	// 8. Store new session
	if td.onnxDeBERTa == nil {
		td.onnxDeBERTa = newOnnxFieldsDeBERTa()
	}
	td.onnxDeBERTa.session = session
	td.onnxDeBERTa.inputIDsTensor = inputIDsTensor
	td.onnxDeBERTa.attentionTensor = attentionTensor
	td.onnxDeBERTa.logitsTensor = logitsTensor

	td.spTokenizer = tok
	td.useDeBERTa = true
	td.modelHash = hash
	td.loaded = true

	slog.Info("DeBERTa-v3-base model loaded",
		"path", modelPath,
		"hash", hash[:12],
		"vocab_size", tok.VocabSize(),
		"max_length", debertaMaxLength,
	)

	return nil
}

// inferenceDeBERTa runs the DeBERTa ONNX model on tokenized input.
// Returns the threat score (P(adversarial)) computed via softmax.
func (td *ThreatDetector) inferenceDeBERTa(text string) (float64, bool) {
	if td.onnxDeBERTa == nil || td.onnxDeBERTa.session == nil || td.spTokenizer == nil {
		return 0, false
	}

	// 1. Tokenize input
	inputIDs, attentionMask := td.spTokenizer.Encode(text)

	// 2. Copy data into tensors
	copy(td.onnxDeBERTa.inputIDsTensor.GetData(), inputIDs)
	copy(td.onnxDeBERTa.attentionTensor.GetData(), attentionMask)

	// 3. Run inference
	if err := td.onnxDeBERTa.session.Run(); err != nil {
		slog.Error("DeBERTa ONNX inference failed", "error", err)
		return 0, false
	}

	// 4. Extract logits and apply softmax
	logits := td.onnxDeBERTa.logitsTensor.GetData()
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

// closeDeBERTa cleans up the DeBERTa ONNX session and tensors.
func (td *ThreatDetector) closeDeBERTa() error {
	var firstErr error

	if td.onnxDeBERTa == nil {
		return nil
	}

	if td.onnxDeBERTa.session != nil {
		if err := td.onnxDeBERTa.session.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxDeBERTa.session = nil
	}

	if td.onnxDeBERTa.inputIDsTensor != nil {
		if err := td.onnxDeBERTa.inputIDsTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxDeBERTa.inputIDsTensor = nil
	}

	if td.onnxDeBERTa.attentionTensor != nil {
		if err := td.onnxDeBERTa.attentionTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxDeBERTa.attentionTensor = nil
	}

	if td.onnxDeBERTa.logitsTensor != nil {
		if err := td.onnxDeBERTa.logitsTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnxDeBERTa.logitsTensor = nil
	}

	return firstErr
}
