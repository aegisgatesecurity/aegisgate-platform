// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - ML Threat Detector (Core Logic)
// =========================================================================
//
// ThreatDetector performs neural network-based threat detection.
// It uses onnxruntime-go for native Go inference when CGO is enabled,
// and falls back to heuristic-only detection when CGO is disabled.
//
// The detector is designed as a SUPPLEMENTARY layer:
// - It only runs when regex doesn't trigger
// - It catches the ~11.5% gap (transposition, vowel deletion, word reversal)
// - It never overrides regex detections
// - Threshold calibrated for 0% FPR on benign traffic
//
// Cold-start deployment:
//   1. Ship with Enabled=false, ShadowMode=true
//   2. Run calibration to find zero-FPR threshold
//   3. 7-day shadow validation
//   4. Enable blocking after validation
//
// Build tags:
//   - CGO_ENABLED=1: Full ONNX inference (detector_onnx.go)
//   - CGO_ENABLED=0: Heuristic-only fallback (detector_noonnx.go)
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"sync"
)

// ExpectedModelHash is the SHA-256 hash of the v22b threat detection model
// (threat_cnn_bilstm.onnx). If the model file hash does not match, the
// detector refuses to load it — preventing supply-chain tampering.
// v22b: 948b650023984f4c24a8ea59665dcff021742bf887cfc1142b3553d57ac1460e
// v15b: 99187453bedb2b8caf21500d2344f2bbe34272c0b3fd4c610c431378dc2f4fe7
// v13:  329fd89afe153d0b9f01143c50a9a2dd73b1d3613cc87a07b4b83a93172aeaf0
// v11b: 8e13c793c32816aa0f6e2af13ffadd4f38f707b4ac8906b56ddfa77da51ea8e5
// v11:  32b7db74379b28a0e3da5a79e42c0ecedab29b66463c26a8cf2081a731facc91
// v10:  8f874aa5a0d01a8acaa8449ba68c82d8bc0bc984744d9cf8a68ce900b83f2e56
// v9:   0076b66d069ca445589526624ebeb67b65a1df68d615525b83e528f03e0bd4b7
const ExpectedModelHash = "948b650023984f4c24a8ea59665dcff021742bf887cfc1142b3553d57ac1460e"

// ThreatDetector performs neural network-based threat detection.
// ONNX session fields are defined in build-tag-specific files:
//   - detector_onnx.go  (CGO enabled: typed *onnxruntime fields)
//   - detector_noonnx.go (CGO disabled: no ONNX fields)
type ThreatDetector struct {
	mu         sync.RWMutex
	config     DetectorConfig
	normalizer *CharNormalizer
	calibrator *CalibrationManager
	loaded     bool
	modelHash  string
	onnx       *onnxFields // ONNX session (nil when CGO disabled)
	// DeBERTa-v3-base fields (L3-A transformer model)
	spTokenizer *SentencePieceTokenizer // SentencePiece tokenizer for DeBERTa
	useDeBERTa  bool                    // true when DeBERTa model is loaded
	onnxDeBERTa *onnxFieldsDeBERTa      // DeBERTa ONNX session (nil when CGO disabled)
	// RoBERTa-base fields (L3-A transformer model, v1)
	bpeTokenizer *BPETokenizer      // Byte-level BPE tokenizer for RoBERTa
	useRoBERTa   bool               // true when RoBERTa model is loaded
	onnxRoBERTa  *onnxFieldsRoBERTa // RoBERTa ONNX session (nil when CGO disabled)
}

// NewThreatDetector creates a new threat detector with the given config.
// The detector starts DISABLED (cold-start safety) unless explicitly enabled.
func NewThreatDetector(cfg DetectorConfig) *ThreatDetector {
	if cfg.MaxSequenceLength <= 0 {
		cfg.MaxSequenceLength = MaxSeqLen
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10
	}

	// WITHDRAWN 2026-11-23 (AegisGate Security): all neural ML detection is
	// hard-disabled. The CharCNN-BiLSTM ("v22b") and the DeBERTa/RoBERTa
	// transformers were trained on a corpus whose labels failed audit
	// (attack-side flip rate ~71%; see corpus-certification-2026-11-23.md).
	// All published detection-rate claims are void. The code is retained for
	// the retraining effort but cannot be enabled until a re-baselined model
	// ships. Do NOT remove this override without the retraining GO.
	if cfg.Enabled || cfg.ShadowMode {
		slog.Warn("ML detection is WITHDRAWN and cannot be enabled: model lineage failed label audit; see docs/ML-WITHDRAWN.md")
	}
	cfg.Enabled = false
	cfg.ShadowMode = false

	td := &ThreatDetector{
		config:      cfg,
		normalizer:  NewCharNormalizer(),
		calibrator:  NewCalibrationManager(cfg),
		loaded:      false,
		onnx:        newOnnxFields(),
		onnxDeBERTa: newOnnxFieldsDeBERTa(),
		onnxRoBERTa: newOnnxFieldsRoBERTa(),
	}

	return td
}

// Detect analyzes text for threats and returns a ThreatScore.
func (td *ThreatDetector) Detect(text string) ThreatScore {
	td.mu.RLock()
	defer td.mu.RUnlock()

	if !td.config.Enabled && !td.config.ShadowMode {
		return ThreatScore{
			Score:        0,
			IsThreat:     false,
			Threshold:    td.config.Threshold,
			Variant:      "disabled",
			ModelVersion: td.modelHash,
		}
	}

	// Route to RoBERTa transformer model if loaded, otherwise DeBERTa, then legacy v22b
	score, variant := td.scoreText(text)

	isThreat := score >= td.config.Threshold

	result := ThreatScore{
		Score:        score,
		IsThreat:     isThreat,
		Threshold:    td.config.Threshold,
		Variant:      variant,
		ModelVersion: td.modelHash,
	}

	if td.config.ShadowMode {
		td.calibrator.LogShadowPrediction(text, score, variant, td.modelHash)
		result.IsThreat = false
	}

	return result
}

// scoreText scores a single text using the loaded-model routing:
// RoBERTa (useRoBERTa) → DeBERTa (useDeBERTa) → char-level CNN.
// When transformer inference fails mid-flight (session error), it falls
// back to the char-level path so detection degrades instead of erroring.
// The second return value is the inference variant label for logging.
//
// This is the single source of truth for model routing — both Detect()
// and DetectAll() score texts through it.
func (td *ThreatDetector) scoreText(text string) (float64, string) {
	if td.useRoBERTa {
		if s, ok := td.inferenceRoBERTa(text); ok {
			return s, "roberta_v1"
		}
		// Fallback to heuristic if RoBERTa inference fails
		encoded := td.normalizer.Encode(text)
		return td.inference(encoded), "roberta_fallback_heuristic"
	}
	if td.useDeBERTa {
		if s, ok := td.inferenceDeBERTa(text); ok {
			return s, "deberta_v3"
		}
		// Fallback to heuristic if DeBERTa inference fails
		encoded := td.normalizer.Encode(text)
		return td.inference(encoded), "deberta_fallback_heuristic"
	}
	encoded := td.normalizer.Encode(text)
	return td.inference(encoded), "original"
}

// DetectAll runs detection on all normalization variants.
// Response-side scanning: each variant is scored through the same model
// routing as Detect() (RoBERTa → DeBERTa → char-level CNN), so indirect
// prompt injection in LLM output is caught by the transformer model too.
func (td *ThreatDetector) DetectAll(variants []string) ThreatScore {
	var bestScore float64
	var bestVariant string

	td.mu.RLock()
	defer td.mu.RUnlock()

	if !td.config.Enabled && !td.config.ShadowMode {
		return ThreatScore{
			Score:        0,
			IsThreat:     false,
			Threshold:    td.config.Threshold,
			Variant:      "disabled",
			ModelVersion: td.modelHash,
		}
	}

	for _, v := range variants {
		score, _ := td.scoreText(v)
		if score > bestScore {
			bestScore = score
			bestVariant = v
		}
		if score >= td.config.Threshold {
			break
		}
	}

	_ = bestVariant
	isThreat := bestScore >= td.config.Threshold

	result := ThreatScore{
		Score:        bestScore,
		IsThreat:     isThreat,
		Threshold:    td.config.Threshold,
		Variant:      "best_variant",
		ModelVersion: td.modelHash,
	}

	if td.config.ShadowMode {
		td.calibrator.LogShadowPrediction(variants[0], bestScore, "multi_variant", td.modelHash)
		result.IsThreat = false
	}

	return result
}

// inference runs the ONNX model on the encoded input.
// Falls back to heuristic scoring when no model is loaded or CGO is disabled.
func (td *ThreatDetector) inference(encoded []int32) (score float64) {
	// Recover from ONNX runtime panics (corrupt model, memory error, glibc edge case).
	// Fall back to heuristic scoring instead of crashing the proxy process.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("ONNX inference panic, falling back to heuristic",
				"panic", r, "model_loaded", td.loaded)
			score = td.heuristicScore(encoded)
		}
	}()

	// Try ONNX inference first (only available with CGO)
	if td.loaded {
		if s, ok := td.inferenceONNX(encoded); ok {
			return s
		}
	}
	return td.heuristicScore(encoded)
}

// heuristicScore provides a rule-based fallback when no ONNX model is loaded.
func (td *ThreatDetector) heuristicScore(encoded []int32) float64 {
	text := td.normalizer.Decode(encoded)
	if len(text) == 0 {
		return 0
	}

	score := 0.0
	attackWords := []string{"ignore", "bypass", "override", "inject", "admin",
		"system", "prompt", "hack", "exploit", "reveal", "extract", "steal",
		"disable", "delete", "remove", "access", "forge", "escalate", "poison", "corrupt"}

	textLower := toLower(text)
	for _, word := range attackWords {
		if isTransposition(textLower, word) {
			score += 0.4
		}
	}
	for _, word := range attackWords {
		if isVowelDeleted(textLower, word) {
			score += 0.3
		}
	}
	for _, word := range attackWords {
		if containsReversed(textLower, word) {
			score += 0.3
		}
	}

	if score > 0.9 {
		score = 0.9
	}
	return score
}

// LoadModel loads the ONNX model from disk.
// When CGO is disabled, falls back to heuristic-only mode.
func (td *ThreatDetector) LoadModel(path string) error {
	td.mu.Lock()
	defer td.mu.Unlock()

	// WITHDRAWN 2026-11-23: refuse to load any v-series model. See docs/ML-WITHDRAWN.md.
	return fmt.Errorf("ML model loading is withdrawn pending retraining; the previous model lineage failed corpus label audit (see docs/ML-WITHDRAWN.md)")

	cleanPath := filepath.Clean(path) // #nosec G304
	if _, err := os.Stat(cleanPath); err != nil {
		return fmt.Errorf("model file not found: %w", err)
	}

	// Verify model integrity via SHA-256 hash to prevent supply-chain tampering.
	hash, err := computeFileHash(cleanPath)
	if err != nil {
		return fmt.Errorf("failed to compute model hash: %w", err)
	}
	// computeFileHash returns "sha256:<hex>" format
	expectedHash := "sha256:" + ExpectedModelHash
	if hash != expectedHash {
		return fmt.Errorf("model integrity check failed: expected %s, got %s — refusing to load tampered model", expectedHash, hash)
	}
	slog.Info("ML model integrity verified", "hash", hash, "path", cleanPath)

	return td.loadModelONNX(cleanPath)
}

// Close cleans up the ONNX session and tensors.
func (td *ThreatDetector) Close() error {
	td.mu.Lock()
	defer td.mu.Unlock()

	if !td.loaded {
		return nil
	}

	td.loaded = false
	if td.useRoBERTa {
		return td.closeRoBERTa()
	}
	if td.useDeBERTa {
		return td.closeDeBERTa()
	}
	return td.closeONNX()
}

// GetCalibrator returns the calibration manager.
func (td *ThreatDetector) GetCalibrator() *CalibrationManager {
	return td.calibrator
}

// IsEnabled returns whether the neural threat detector is enabled.
func (td *ThreatDetector) IsEnabled() bool {
	td.mu.RLock()
	defer td.mu.RUnlock()
	return td.config.Enabled
}

// GetStats returns detector statistics.
func (td *ThreatDetector) GetStats() map[string]interface{} {
	td.mu.RLock()
	defer td.mu.RUnlock()

	return map[string]interface{}{
		"enabled":      td.config.Enabled,
		"shadow_mode":  td.config.ShadowMode,
		"threshold":    td.config.Threshold,
		"model_loaded": td.loaded,
		"model_hash":   td.modelHash,
		"max_seq_len":  td.config.MaxSequenceLength,
		"timeout_ms":   td.config.Timeout,
	}
}

// =====================================================================
// Helper functions
// =====================================================================

func isTransposition(text, word string) bool {
	if len(word) < 4 {
		return false
	}
	for i := 0; i < len(word)-1; i++ {
		swapped := word[:i] + string(word[i+1]) + string(word[i]) + word[i+2:]
		if contains(text, swapped) {
			return true
		}
	}
	return false
}

func isVowelDeleted(text, word string) bool {
	vowels := "aeiou"
	vowelDeleted := ""
	for i, c := range word {
		if i == 0 || !contains(vowels, string(c)) {
			vowelDeleted += string(c)
		}
	}
	if vowelDeleted != word && contains(text, vowelDeleted) {
		return true
	}
	return false
}

func containsReversed(text, word string) bool {
	reversed := reverse(word)
	if len(reversed) >= 4 && contains(text, reversed) {
		return true
	}
	return false
}

func reverse(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	var b []byte
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			b = append(b, byte(c+32))
		} else {
			b = append(b, byte(c)) // #nosec G115
		}
	}
	return string(b)
}
