// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Meta-Classifier JSON Model Loader
// =========================================================================
//
// Loads PCA + GBM tree models exported as JSON from Python sklearn.
// Provides pure-Go inference without ONNX runtime dependency for the
// meta-classifier (the embedding model still needs ONNX or a Python
// microservice).
//
// JSON format (from export_gbm_json.py):
//   meta_pca.json: { mean: [...], components: [[...]], n_features, n_components }
//   meta_gbm.json: { n_trees, n_features, baseline, learning_rate, trees: [{nodes: [...]}] }
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"os"
	"sync"
)

// ============================================================
// PCA JSON Model
// ============================================================

// PCAModel holds the PCA transform loaded from JSON.
type PCAModel struct {
	Mean        []float64   `json:"mean"`
	Components  [][]float64 `json:"components"` // [n_components][n_features]
	NFeatures   int         `json:"n_features"`
	NComponents int         `json:"n_components"`
}

// Transform applies PCA: result = (input - mean) @ components^T
func (p *PCAModel) Transform(input []float64) []float64 {
	if len(input) != p.NFeatures {
		// Pad or truncate
		if len(input) < p.NFeatures {
			padded := make([]float64, p.NFeatures)
			copy(padded, input)
			input = padded
		} else {
			input = input[:p.NFeatures]
		}
	}

	result := make([]float64, p.NComponents)
	for i := 0; i < p.NComponents; i++ {
		val := 0.0
		for j := 0; j < p.NFeatures; j++ {
			val += (input[j] - p.Mean[j]) * p.Components[i][j]
		}
		result[i] = val
	}
	return result
}

// LoadPCAFromJSON loads a PCA model from a JSON file.
func LoadPCAFromJSON(path string) (*PCAModel, error) {
	// #nosec G304 -- path comes from trusted configuration, not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read PCA JSON: %w", err)
	}
	var pca PCAModel
	if err := json.Unmarshal(data, &pca); err != nil {
		return nil, fmt.Errorf("parse PCA JSON: %w", err)
	}
	if pca.NComponents == 0 {
		pca.NComponents = len(pca.Components)
	}
	if pca.NFeatures == 0 && len(pca.Mean) > 0 {
		pca.NFeatures = len(pca.Mean)
	}
	return &pca, nil
}

// ============================================================
// GBM JSON Model
// ============================================================

// GBMNode represents a single node in a GBM tree.
type GBMNode struct {
	Feature         int     `json:"feature"`
	Threshold       float64 `json:"threshold"`
	Left            int     `json:"left"`
	Right           int     `json:"right"`
	Value           float64 `json:"value"`
	IsLeaf          bool    `json:"is_leaf"`
	MissingGoToLeft bool    `json:"missing_go_to_left"`
}

// GBMTree represents a single decision tree in the GBM ensemble.
type GBMTree struct {
	Nodes []GBMNode `json:"nodes"`
}

// Predict traverses the tree and returns the leaf value.
func (t *GBMTree) Predict(features []float64) float64 {
	if len(t.Nodes) == 0 {
		return 0
	}
	idx := 0
	for {
		node := &t.Nodes[idx]
		if node.IsLeaf {
			return node.Value
		}
		if node.Feature < 0 || node.Feature >= len(features) {
			// Missing feature → go to left (default for missing)
			idx = node.Left
		} else if features[node.Feature] <= node.Threshold {
			idx = node.Left
		} else {
			idx = node.Right
		}
	}
}

// GBMModel holds the full GBM ensemble loaded from JSON.
type GBMModel struct {
	NTrees       int       `json:"n_trees"`
	NFeatures    int       `json:"n_features"`
	Baseline     float64   `json:"baseline"`
	LearningRate float64   `json:"learning_rate"`
	Trees        []GBMTree `json:"trees"`
	Threshold    float64   `json:"threshold"`
	Classes      []int     `json:"classes"`
}

// PredictProbability runs all trees and returns P(class=1).
func (g *GBMModel) PredictProbability(features []float64) float64 {
	rawScore := g.Baseline
	for i := range g.Trees {
		rawScore += g.Trees[i].Predict(features)
	}
	// Logistic sigmoid
	return 1.0 / (1.0 + math.Exp(-rawScore))
}

// LoadGBMFromJSON loads a GBM model from a JSON file.
func LoadGBMFromJSON(path string) (*GBMModel, error) {
	// #nosec G304 -- path comes from trusted configuration, not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read GBM JSON: %w", err)
	}
	var gbm GBMModel
	if err := json.Unmarshal(data, &gbm); err != nil {
		return nil, fmt.Errorf("parse GBM JSON: %w", err)
	}
	return &gbm, nil
}

// ============================================================
// JSON-based Meta-Classifier
// ============================================================

// JSONMetaClassifier is a pure-Go meta-classifier using JSON-exported models.
// It does NOT require ONNX runtime — the PCA and GBM are pure Go.
// The embedding model still requires ONNX or external computation.
type JSONMetaClassifier struct {
	mu         sync.RWMutex
	pca        *PCAModel
	gbm        *GBMModel
	config     MetaClassifierConfig
	calibrator *CalibrationManager
	loaded     bool
}

// NewJSONMetaClassifier creates a new JSON-based meta-classifier.
func NewJSONMetaClassifier(cfg MetaClassifierConfig) *JSONMetaClassifier {
	calCfg := DetectorConfig{
		Enabled:    cfg.Enabled,
		ShadowMode: cfg.ShadowMode,
		Threshold:  cfg.Threshold,
	}
	return &JSONMetaClassifier{
		config:     cfg,
		calibrator: NewCalibrationManager(calCfg),
	}
}

// LoadModels loads the PCA and GBM JSON models.
// Does NOT load the embedding model — embeddings must be provided externally
// or computed via ONNX.
func (j *JSONMetaClassifier) LoadModels(pcaPath, gbmPath string) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	pca, err := LoadPCAFromJSON(pcaPath)
	if err != nil {
		return fmt.Errorf("load PCA: %w", err)
	}

	gbm, err := LoadGBMFromJSON(gbmPath)
	if err != nil {
		return fmt.Errorf("load GBM: %w", err)
	}

	j.pca = pca
	j.gbm = gbm
	j.loaded = true

	// Update config dims from loaded models
	j.config.PCADim = pca.NComponents
	j.config.EmbeddingDim = pca.NFeatures

	// Use threshold from GBM export if available
	if gbm.Threshold > 0 {
		j.config.Threshold = gbm.Threshold
	}

	slog.Info("JSON meta-classifier models loaded",
		"pca_components", pca.NComponents,
		"embedding_dim", pca.NFeatures,
		"gbm_trees", gbm.NTrees,
		"gbm_features", gbm.NFeatures,
		"threshold", j.config.Threshold)

	return nil
}

// ClassifyWithEmbedding runs the meta-classifier given pre-computed embedding.
// This is the primary inference method when embeddings are computed externally
// (e.g., via a Python microservice or ONNX embedding model).
func (j *JSONMetaClassifier) ClassifyWithEmbedding(
	text string, l3Score float64, l1 *L1FeatureData, l2 *L2FeatureData,
	rawEmbedding []float64,
) MetaScore {
	j.mu.RLock()
	defer j.mu.RUnlock()

	result := MetaScore{
		L3Score:    l3Score,
		L1Blocked:  l1 != nil && l1.MaxSeverity >= 3,
		L2Blocked:  l2 != nil && l2.MaxSeverity >= 4,
		Threshold:  j.config.Threshold,
		ShadowMode: j.config.ShadowMode,
	}

	if !j.config.Enabled && !j.config.ShadowMode {
		return result
	}

	if !j.loaded {
		result.Probability = j.heuristicProbability(l3Score, l1, l2, text)
		result.IsThreat = result.Probability >= j.config.Threshold
		if j.config.ShadowMode {
			result.IsThreat = false
		}
		return result
	}

	// Step 1: Compute base features (29)
	textFeatures := ComputeTextFeatures(text)
	baseFeatures := ExtractBaseFeatures(l3Score, l1, l2, textFeatures)
	result.BaseFeatures = baseFeatures

	// Step 2: PCA transform on raw embedding
	pcaFeatures := j.pca.Transform(rawEmbedding)
	result.PCAFeatures = pcaFeatures

	// Step 3: Concatenate base + PCA → GBM input
	gbmInput := make([]float64, len(baseFeatures)+len(pcaFeatures))
	copy(gbmInput, baseFeatures)
	copy(gbmInput[len(baseFeatures):], pcaFeatures)

	// Step 4: GBM predict
	result.Probability = j.gbm.PredictProbability(gbmInput)
	result.IsThreat = result.Probability >= j.config.Threshold

	// Shadow mode
	if j.config.ShadowMode {
		j.calibrator.LogShadowPrediction(text, result.Probability, "meta_json", "v5-mpnet")
		result.IsThreat = false
	}

	return result
}

// heuristicProbability provides fallback when models are not loaded.
func (j *JSONMetaClassifier) heuristicProbability(l3Score float64, l1 *L1FeatureData, l2 *L2FeatureData, text string) float64 {
	l1Blocked := 0.0
	if l1 != nil && l1.MaxSeverity >= 3 {
		l1Blocked = 1.0
	}
	l2Blocked := 0.0
	if l2 != nil && l2.MaxSeverity >= 4 {
		l2Blocked = 1.0
	}

	if l1Blocked == 1.0 || l2Blocked == 1.0 {
		return math.Max(0.95, l3Score)
	}

	tf := ComputeTextFeatures(text)
	attackKW := tf[5]
	benignKW := tf[4]

	score := l3Score + attackKW*0.02 - benignKW*0.03
	if score > 1 {
		score = 1
	}
	if score < 0 {
		score = 0
	}
	return score
}

// IsEnabled returns whether the classifier is enabled for blocking.
func (j *JSONMetaClassifier) IsEnabled() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.config.Enabled
}

// IsShadowMode returns whether the classifier is in shadow mode.
func (j *JSONMetaClassifier) IsShadowMode() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.config.ShadowMode
}

// GetThreshold returns the current decision threshold.
func (j *JSONMetaClassifier) GetThreshold() float64 {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.config.Threshold
}

// SetThreshold dynamically adjusts the threshold.
func (j *JSONMetaClassifier) SetThreshold(threshold float64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.config.Threshold = threshold
	j.calibrator.SetThreshold(threshold)
}

// GetCalibrator returns the calibration manager.
func (j *JSONMetaClassifier) GetCalibrator() *CalibrationManager {
	return j.calibrator
}

// GetStats returns classifier statistics.
func (j *JSONMetaClassifier) GetStats() map[string]interface{} {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return map[string]interface{}{
		"enabled":       j.config.Enabled,
		"shadow_mode":   j.config.ShadowMode,
		"threshold":     j.config.Threshold,
		"models_loaded": j.loaded,
		"pca_dims":      j.config.PCADim,
		"embedding_dim": j.config.EmbeddingDim,
		"gbm_trees":     j.gbm.NTrees,
	}
}

// Close is a no-op for JSON-based classifier (no ONNX sessions to clean up).
func (j *JSONMetaClassifier) Close() error {
	return nil
}
