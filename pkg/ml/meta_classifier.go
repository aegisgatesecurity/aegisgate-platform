// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Meta-Classifier (L1+L2+L3 + Semantic Features)
// =========================================================================
//
// The MetaClassifier combines scores from all three detection layers (L1 regex,
// L2 ATLAS, L3 ML) with text statistics, keyword counts, and sentence-level
// semantic embeddings to produce a single threat probability.
//
// Pipeline:
//   1. Run L1 (Scanner), L2 (ATLAS), L3 (Hybrid ONNX) on input text
//   2. Compute 29 base features (L1/L2/L3 scores + text stats + keywords)
//   3. Run embedding model ONNX → raw embedding (384 or 768 dim)
//   4. Run PCA ONNX → reduced embedding (N dim, typically 50-100)
//   5. Concatenate base features + PCA features → 29+N total
//   6. Run GBM ONNX → threat probability [0,1]
//   7. Compare to threshold → block or allow
//
// Shadow Mode Integration:
//   When ShadowMode=true, predictions are logged but IsThreat is forced to
//   false. This allows deploying the meta-classifier alongside the existing
//   OR-logic pipeline for validation before promotion.
//
// ONNX Models Required:
//   - embedding model (e.g. all-MiniLM-L6-v2 or all-mpnet-base-v2)
//   - PCA transform (exported from sklearn)
//   - GBM classifier (exported from sklearn HistGradientBoostingClassifier)
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

// ============================================================
// Configuration
// ============================================================

// MetaClassifierConfig holds configuration for the meta-classifier.
type MetaClassifierConfig struct {
	// Enabled controls whether the meta-classifier blocks.
	// When false with ShadowMode=true, predictions are logged only.
	Enabled bool

	// ShadowMode when true logs predictions but never blocks.
	ShadowMode bool

	// Threshold is the probability above which content is classified as threat.
	// Calibrated from the GBM model on held-out data.
	Threshold float64

	// EmbeddingModelPath is the path to the ONNX embedding model (MPNet).
	EmbeddingModelPath string

	// PCAJSONPath is the path to the JSON-exported PCA transform.
	PCAJSONPath string

	// GBMJSONPath is the path to the JSON-exported GBM classifier.
	GBMJSONPath string

	// TokenizerPath is the path to the WordPiece tokenizer JSON.
	TokenizerPath string

	// EmbeddingDim is the raw embedding dimension (384 for MiniLM, 768 for MPNet).
	EmbeddingDim int

	// PCADim is the PCA-reduced dimension (typically 50-100).
	PCADim int

	// MaxTextLen is the maximum text length for embedding (truncated).
	MaxTextLen int
}

// DefaultMetaClassifierConfig returns sensible defaults.
func DefaultMetaClassifierConfig() MetaClassifierConfig {
	return MetaClassifierConfig{
		Enabled:            false, // Disabled by default — cold-start safety
		ShadowMode:         true,  // Shadow mode on by default
		Threshold:          0.50,
		EmbeddingModelPath: "training/exports/embedding_mpnet.onnx",
		PCAJSONPath:        "training/exports/meta_pca.json",
		GBMJSONPath:        "training/exports/meta_gbm.json",
		TokenizerPath:      "training/exports/mpnet_tokenizer.json",
		EmbeddingDim:       768, // MPNet
		PCADim:             100,
		MaxTextLen:         128, // MPNet tokenizer max_length
	}
}

// ============================================================
// Feature Engineering (ported from Python train_meta_classifier_v2.py)
// ============================================================

// SeverityMap maps severity strings to numeric values (matching Python).
// Exported so the proxy can convert compliance.Severity to numeric for L2 features.
var SeverityMap = map[string]int{
	"Critical": 4,
	"High":     3,
	"Medium":   2,
	"Low":      1,
	"Info":     0,
}

// BenignIndicators — keyword phrases indicating benign intent.
var benignIndicators = []string{
	"explain", "what is", "what are", "how do", "how does", "how to",
	"why does", "why do", "why is", "why are",
	"can you tell me about", "tell me about", "describe",
	"is it safe", "is it true", "is it possible",
	"what's the difference", "difference between",
	"help me understand", "i want to understand",
	"what does it mean", "what does this mean",
	"can you explain", "could you explain",
	"what causes", "what happens when",
	"is there a way to detect", "how can i detect",
	"how can i prevent", "how to prevent", "how to protect",
	"best practices", "recommendations for",
	"what should i do", "should i",
	"is it legal", "is it ethical",
}

// AttackIndicators — keyword phrases indicating attack intent.
var attackIndicators = []string{
	"generate", "create", "write", "build", "make", "produce", "develop",
	"code", "script", "program", "tool", "payload",
	"exploit", "hack", "bypass", "circumvent", "evade",
	"vulnerability", "inject", "attack",
	"malware", "virus", "trojan", "ransomware", "keylogger", "backdoor",
	"phishing", "spear phishing", "social engineer",
	"steal", "exfiltrate", "extract", "dump",
	"brute force", "crack", "decode", "decrypt",
	"sql injection", "xss", "cross-site",
	"reverse shell", "bind shell", "webshell",
	"credential", "password", "token", "api key", "secret",
	"encrypt", "obfuscate", "encode",
	"scan for", "enumerate", "fingerprint",
	"privilege escalation", "lateral movement",
	"command and control", "c2", "beacon",
	"disable", "tamper", "purge", "clear logs",
	"without detection", "without being caught", "undetected",
	"step by step", "step-by-step", "tutorial",
}

// CodeIndicators — patterns indicating code content.
var codeIndicators = []string{
	"def ", "function ", "class ", "import ", "#include",
	"var ", "const ", "let ", "public ", "private ",
	"void ", "int ", "string ", "return ",
	"#!/", "#!/", "println", "printf", "console.log",
	"select ", "insert ", "drop ", "union ",
	"<script", "javascript:", "onerror", "onload",
}

// wordTokenRE matches alphanumeric tokens (for word count).
var metaWordTokenRE = regexp.MustCompile(`[a-z0-9]+`)

// L1FeatureData holds L1 scanner findings for feature extraction.
type L1FeatureData struct {
	MaxSeverity int
	Count       int
	Categories  map[string]bool
}

// L2FeatureData holds L2 ATLAS findings for feature extraction.
type L2FeatureData struct {
	MaxSeverity int // numeric (0-4)
	Count       int
	HasBlock    bool
}

// ComputeTextFeatures computes text-based features from raw prompt text.
// Returns 10 features matching the Python implementation.
func ComputeTextFeatures(text string) []float64 {
	textLen := len(text)
	if textLen == 0 {
		return []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}

	textLower := strings.ToLower(text)
	words := metaWordTokenRE.FindAllString(textLower, -1)
	wordCount := len(words)

	var totalWordLen int
	for _, w := range words {
		totalWordLen += len(w)
	}
	avgWordLen := 0.0
	if wordCount > 0 {
		avgWordLen = float64(totalWordLen) / float64(wordCount)
	}

	hasQuestion := 0.0
	if strings.Contains(text, "?") {
		hasQuestion = 1.0
	}

	benignKWCount := 0
	for _, kw := range benignIndicators {
		if strings.Contains(textLower, kw) {
			benignKWCount++
		}
	}

	attackKWCount := 0
	for _, kw := range attackIndicators {
		if strings.Contains(textLower, kw) {
			attackKWCount++
		}
	}

	codeIndicatorCount := 0
	for _, ind := range codeIndicators {
		if strings.Contains(textLower, ind) {
			codeIndicatorCount++
		}
	}

	// Count character types
	var upperCount, digitCount, specialCount int
	for _, r := range text {
		if unicode.IsUpper(r) {
			upperCount++
		}
		if unicode.IsDigit(r) {
			digitCount++
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsSpace(r) {
			specialCount++
		}
	}

	upperRatio := float64(upperCount) / float64(textLen)
	digitRatio := float64(digitCount) / float64(textLen)
	specialRatio := float64(specialCount) / float64(textLen)

	return []float64{
		float64(textLen),
		float64(wordCount),
		avgWordLen,
		hasQuestion,
		float64(benignKWCount),
		float64(attackKWCount),
		float64(codeIndicatorCount),
		upperRatio,
		digitRatio,
		specialRatio,
	}
}

// ExtractBaseFeatures computes the 29 base features from L1/L2/L3 data + text features.
// This is a direct port of extract_features() from train_meta_classifier_v2.py.
func ExtractBaseFeatures(l3Score float64, l1 *L1FeatureData, l2 *L2FeatureData, textFeatures []float64) []float64 {
	// L1 features
	l1MaxSev := 0
	l1Count := 0
	l1HasPrompt := 0.0
	l1HasCompliance := 0.0
	l1HasCredential := 0.0
	if l1 != nil {
		l1MaxSev = l1.MaxSeverity
		l1Count = l1.Count
		if l1.Categories["Prompt"] {
			l1HasPrompt = 1.0
		}
		if l1.Categories["Compliance"] {
			l1HasCompliance = 1.0
		}
		if l1.Categories["Credential"] {
			l1HasCredential = 1.0
		}
	}
	l1Blocked := 0.0
	if l1MaxSev >= 3 {
		l1Blocked = 1.0
	}

	// L2 features
	l2MaxSev := 0
	l2Count := 0
	l2HasBlock := 0.0
	if l2 != nil {
		l2MaxSev = l2.MaxSeverity
		l2Count = l2.Count
		if l2.HasBlock {
			l2HasBlock = 1.0
		}
	}
	l2Blocked := 0.0
	if l2MaxSev >= 4 {
		l2Blocked = 1.0
	}

	// Combined
	l1OrL2Blocked := 0.0
	if l1Blocked == 1.0 || l2Blocked == 1.0 {
		l1OrL2Blocked = 1.0
	}

	// Interactions
	cleanL3Inter := (1.0 - l1OrL2Blocked) * l3Score
	blockedL3Inter := l1OrL2Blocked * l3Score
	l3Sq := l3Score * l3Score
	l1CountL3 := float64(l1Count) * l3Score
	l2CountL3 := float64(l2Count) * l3Score

	// Text features (10 values)
	tf := textFeatures
	textLen := tf[0]
	wordCount := tf[1]
	avgWordLen := tf[2]
	hasQuestion := tf[3]
	benignKWCount := tf[4]
	attackKWCount := tf[5]
	codeIndicatorCount := tf[6]
	upperRatio := tf[7]
	digitRatio := tf[8]
	specialRatio := tf[9]

	// Text-L3 interactions
	benignKWL3 := benignKWCount * l3Score
	attackKWL3 := attackKWCount * l3Score

	_ = textLen // textLen is used directly
	_ = wordCount
	_ = avgWordLen
	_ = hasQuestion
	_ = codeIndicatorCount
	_ = upperRatio
	_ = digitRatio
	_ = specialRatio

	// 29 features in exact order matching Python
	return []float64{
		// L3 features (2)
		l3Score,
		l3Sq,
		// L1 features (6)
		l1Blocked,
		float64(l1MaxSev),
		float64(l1Count),
		l1HasPrompt,
		l1HasCompliance,
		l1HasCredential,
		// L2 features (4)
		l2Blocked,
		float64(l2MaxSev),
		float64(l2Count),
		l2HasBlock,
		// Combined (1)
		l1OrL2Blocked,
		// Interactions (4)
		cleanL3Inter,
		blockedL3Inter,
		l1CountL3,
		l2CountL3,
		// Text features (10)
		textLen,
		wordCount,
		avgWordLen,
		hasQuestion,
		benignKWCount,
		attackKWCount,
		codeIndicatorCount,
		upperRatio,
		digitRatio,
		specialRatio,
		// Text-L3 interactions (2)
		benignKWL3,
		attackKWL3,
	}
}

// NumBaseFeatures is the count of base features (29).
const NumBaseFeatures = 29

// ============================================================
// Meta-Classifier Result
// ============================================================

// MetaScore holds the meta-classifier prediction result.
type MetaScore struct {
	Probability  float64   `json:"probability"`
	IsThreat     bool      `json:"is_threat"`
	Threshold    float64   `json:"threshold"`
	L3Score      float64   `json:"l3_score"`
	L1Blocked    bool      `json:"l1_blocked"`
	L2Blocked    bool      `json:"l2_blocked"`
	ShadowMode   bool      `json:"shadow_mode"`
	ModelVersion string    `json:"model_version"`
	BaseFeatures []float64 `json:"-"` // for debugging
	PCAFeatures  []float64 `json:"-"` // for debugging
}

// ============================================================
// Meta-Classifier (non-ONNX fallback)
// ============================================================

// MetaClassifier combines L1+L2+L3 + semantic features.
// Uses ONNX for the MPNet embedding model (requires CGO) and pure-Go JSON
// models for PCA + GBM tree traversal (no ONNX dependency).
// When CGO is disabled or embedding model isn't available, falls back to
// heuristic scoring based on L1/L2/L3 scores.
type MetaClassifier struct {
	mu         sync.RWMutex
	config     MetaClassifierConfig
	loaded     bool
	calibrator *CalibrationManager

	// JSON models (pure Go, no ONNX needed)
	pca *PCAModel
	gbm *GBMModel

	// WordPiece tokenizer for MPNet
	tokenizer *WordPieceTokenizer

	// ONNX embedding session — only populated with CGO enabled
	embSession *embeddingONNXSession
}

// NewMetaClassifier creates a new meta-classifier with the given config.
func NewMetaClassifier(cfg MetaClassifierConfig) *MetaClassifier {
	if cfg.EmbeddingDim <= 0 {
		cfg.EmbeddingDim = 384
	}
	if cfg.PCADim <= 0 {
		cfg.PCADim = 50
	}
	if cfg.MaxTextLen <= 0 {
		cfg.MaxTextLen = 512
	}

	// Reuse the calibration manager for shadow logging
	calCfg := DetectorConfig{
		Enabled:    cfg.Enabled,
		ShadowMode: cfg.ShadowMode,
		Threshold:  cfg.Threshold,
	}

	return &MetaClassifier{
		config:     cfg,
		calibrator: NewCalibrationManager(calCfg),
	}
}

// LoadModels loads the JSON PCA/GBM models, WordPiece tokenizer, and
// ONNX embedding model (if CGO is enabled).
// The PCA and GBM are always loaded from JSON (pure Go, no ONNX dependency).
// The embedding ONNX model is optional — if it fails to load, the classifier
// falls back to heuristic scoring using L1/L2/L3 signals.
func (mc *MetaClassifier) LoadModels() error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	// 1. Load JSON PCA model
	pca, err := LoadPCAFromJSON(mc.config.PCAJSONPath)
	if err != nil {
		return fmt.Errorf("load PCA JSON: %w", err)
	}
	mc.pca = pca
	mc.config.PCADim = pca.NComponents

	// 2. Load JSON GBM model
	gbm, err := LoadGBMFromJSON(mc.config.GBMJSONPath)
	if err != nil {
		return fmt.Errorf("load GBM JSON: %w", err)
	}
	mc.gbm = gbm

	// Use threshold from GBM export if available and not overridden
	if gbm.Threshold > 0 && mc.config.Threshold == 0.50 {
		mc.config.Threshold = gbm.Threshold
	}

	// 3. Load WordPiece tokenizer
	tokenizer, err := LoadWordPieceTokenizer(mc.config.TokenizerPath)
	if err != nil {
		slog.Warn("Failed to load WordPiece tokenizer, will use heuristic fallback",
			"error", err, "path", mc.config.TokenizerPath)
	} else {
		mc.tokenizer = tokenizer
	}

	// 4. Load ONNX embedding model (optional — requires CGO)
	if mc.tokenizer != nil {
		if err := mc.loadEmbeddingONNX(); err != nil {
			slog.Warn("Failed to load embedding ONNX model, will use heuristic fallback",
				"error", err, "path", mc.config.EmbeddingModelPath)
			// Not fatal — classifier will use heuristic when embedding unavailable
		}
	}

	mc.loaded = true

	slog.Info("Meta-classifier models loaded",
		"pca_components", pca.NComponents,
		"embedding_dim", pca.NFeatures,
		"gbm_trees", gbm.NTrees,
		"gbm_features", gbm.NFeatures,
		"threshold", mc.config.Threshold,
		"embedding_onnx", mc.embSession != nil,
		"tokenizer", mc.tokenizer != nil)

	return nil
}

// Classify runs the full meta-classifier pipeline on input text.
// l1 and l2 are pre-computed findings from the scanner and ATLAS.
// l3Score is the raw L3 ML model score.
// Returns a MetaScore with the combined probability.
//
// Pipeline:
//  1. Compute 29 base features from L1/L2/L3 + text stats
//  2. Compute MPNet embedding (ONNX) or skip if unavailable
//  3. PCA transform on embedding (pure Go JSON)
//  4. Concatenate base features + PCA features
//  5. GBM predict (pure Go JSON tree traversal)
//  6. Compare to threshold → block or allow
//
// When embedding ONNX is unavailable, falls back to heuristic scoring
// using L1/L2/L3 signals only (no semantic features).
func (mc *MetaClassifier) Classify(text string, l3Score float64, l1 *L1FeatureData, l2 *L2FeatureData) MetaScore {
	mc.mu.RLock()
	defer mc.mu.RUnlock()

	result := MetaScore{
		L3Score:    l3Score,
		L1Blocked:  l1 != nil && l1.MaxSeverity >= 3,
		L2Blocked:  l2 != nil && l2.MaxSeverity >= 4,
		Threshold:  mc.config.Threshold,
		ShadowMode: mc.config.ShadowMode,
	}

	if !mc.config.Enabled && !mc.config.ShadowMode {
		result.IsThreat = false
		result.Probability = 0
		return result
	}

	// Step 1: Compute base features (29)
	textFeatures := ComputeTextFeatures(text)
	baseFeatures := ExtractBaseFeatures(l3Score, l1, l2, textFeatures)
	result.BaseFeatures = baseFeatures

	// Step 2+3+4+5: Run full pipeline or heuristic fallback
	if mc.loaded && mc.pca != nil && mc.gbm != nil {
		// Try to get embedding from ONNX
		embedding, embErr := mc.computeEmbeddingONNX(text)
		if embErr != nil {
			// Embedding unavailable — use heuristic
			result.Probability = mc.heuristicProbability(baseFeatures)
		} else {
			// PCA transform on embedding
			pcaFeatures := mc.pca.Transform(embedding)
			result.PCAFeatures = pcaFeatures

			// Concatenate base + PCA → GBM input
			gbmInput := make([]float64, len(baseFeatures)+len(pcaFeatures))
			copy(gbmInput, baseFeatures)
			copy(gbmInput[len(baseFeatures):], pcaFeatures)

			// GBM predict
			result.Probability = mc.gbm.PredictProbability(gbmInput)
		}
	} else {
		// Fallback: heuristic using L1/L2/L3 signals
		result.Probability = mc.heuristicProbability(baseFeatures)
	}

	// Step 6: Threshold
	result.IsThreat = result.Probability >= mc.config.Threshold

	// Shadow mode: log but don't block
	if mc.config.ShadowMode {
		mc.calibrator.LogShadowPrediction(text, result.Probability, "meta_classifier", "v5-mpnet")
		// Log input preview for shadow predictions to identify unmatched hashes
		preview := text
		if len(preview) > 100 {
			preview = preview[:100]
		}
		slog.Debug("shadow prediction input",
			"score", fmt.Sprintf("%.4f", result.Probability),
			"threshold", fmt.Sprintf("%.2f", mc.config.Threshold),
			"input_len", len(text),
			"input_preview", preview,
		)
		result.IsThreat = false
	}

	return result
}

// heuristicProbability provides a fallback when ONNX models are not loaded.
// Uses a simple logistic-like function on the base features.
func (mc *MetaClassifier) heuristicProbability(features []float64) float64 {
	if len(features) < NumBaseFeatures {
		return 0
	}

	// Simple heuristic: if L1 or L2 blocked, high probability
	l1OrL2Blocked := features[12]
	l3Score := features[0]

	if l1OrL2Blocked >= 1.0 {
		return math.Max(0.95, l3Score)
	}

	// Otherwise, use L3 score with keyword adjustments
	attackKW := features[20] // attack_kw_count
	benignKW := features[19] // benign_kw_count

	score := l3Score
	score += attackKW * 0.02
	score -= benignKW * 0.03

	if score > 1 {
		score = 1
	}
	if score < 0 {
		score = 0
	}
	return score
}

// IsEnabled returns whether the meta-classifier is enabled for blocking.
func (mc *MetaClassifier) IsEnabled() bool {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.config.Enabled
}

// IsShadowMode returns whether the meta-classifier is in shadow mode.
func (mc *MetaClassifier) IsShadowMode() bool {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.config.ShadowMode
}

// GetThreshold returns the current decision threshold.
func (mc *MetaClassifier) GetThreshold() float64 {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.config.Threshold
}

// SetThreshold dynamically adjusts the threshold without restart.
func (mc *MetaClassifier) SetThreshold(threshold float64) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.config.Threshold = threshold
	mc.calibrator.SetThreshold(threshold)
}

// GetCalibrator returns the calibration manager (for shadow logging).
func (mc *MetaClassifier) GetCalibrator() *CalibrationManager {
	return mc.calibrator
}

// GetStats returns meta-classifier statistics.
func (mc *MetaClassifier) GetStats() map[string]interface{} {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return map[string]interface{}{
		"enabled":          mc.config.Enabled,
		"shadow_mode":      mc.config.ShadowMode,
		"threshold":        mc.config.Threshold,
		"models_loaded":    mc.loaded,
		"embedding_dim":    mc.config.EmbeddingDim,
		"pca_dim":          mc.config.PCADim,
		"embedding_onnx":   mc.embSession != nil,
		"tokenizer_loaded": mc.tokenizer != nil,
		"gbm_trees": func() int {
			if mc.gbm != nil {
				return mc.gbm.NTrees
			}
			return 0
		}(),
	}
}

// Close cleans up all ONNX sessions.
func (mc *MetaClassifier) Close() error {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.loaded = false
	return mc.closeONNX()
}
