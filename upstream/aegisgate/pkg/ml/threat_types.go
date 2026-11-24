// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - ML Threat Detection Types
// =========================================================================
//
// Core types for the Char CNN-BiLSTM threat detector. These types define
// the interface between the ONNX model and the proxy pipeline.
//
// =========================================================================

package ml

// ThreatScore represents the output of the neural network threat detector.
type ThreatScore struct {
	// Score is the raw sigmoid output from the model [0, 1].
	// Higher = more likely adversarial.
	Score float64

	// IsThreat is true if Score >= calibrated threshold.
	IsThreat bool

	// Threshold is the calibrated zero-FPR threshold.
	Threshold float64

	// Variant is the normalization variant that triggered detection,
	// or "original" if unmodified text was detected.
	Variant string

	// ModelVersion is the version/sha256 of the ONNX model used.
	ModelVersion string
}

// DetectorConfig holds configuration for the neural network detector.
type DetectorConfig struct {
	// Enabled controls whether the ML detector is active.
	// When false, Detect() always returns ThreatScore{Score: 0, IsThreat: false}.
	Enabled bool

	// ShadowMode when true logs predictions but never blocks.
	// Use for 7-day calibration period before enabling.
	ShadowMode bool

	// Threshold is the score above which content is classified as adversarial.
	// Calibrated from benign corpus to achieve 0% FPR.
	// Default: 0.7 (override after calibration)
	Threshold float64

	// ModelPath is the path to the ONNX model file.
	// Default: "/opt/aegisgate-platform/models/threat_hybrid.onnx"
	ModelPath string

	// VocabPath is the path to the word vocabulary JSON file for the
	// hybrid model's word branch. If empty, word tokens all map to UNK
	// (char branch still works). Required for full hybrid inference.
	VocabPath string

	// MaxSequenceLength is the maximum number of characters to feed the model.
	// Longer sequences are truncated. Default: 128.
	MaxSequenceLength int

	// Timeout is the maximum time for a single inference in milliseconds.
	// Default: 10ms.
	Timeout int

	// ForceHeuristic when true bypasses ONNX inference and uses heuristic fallback only.
	// Use when model is not yet validated or produces unacceptable FPR.
	// Default: false (use ONNX if loaded)
	ForceHeuristic bool

	// NearThresholdMargin defines how close to the threshold a non-blocking
	// score must be to warrant logging for offline analysis. When set to a
	// positive value, scores that fall below the threshold but are within
	// this margin are logged regardless of ShadowMode.
	//
	// This captures "near-miss" payloads in block mode — inputs that nearly
	// triggered a block but were allowed through. Without this, the boundary
	// population between benign and adversarial is invisible in production.
	//
	// Example: threshold=0.50, margin=0.10 → any score in [0.40, 0.50) is logged.
	// Default: 0.10
	NearThresholdMargin float64
}

// DefaultDetectorConfig returns sensible defaults.
func DefaultDetectorConfig() DetectorConfig {
	return DetectorConfig{
		Enabled:             false, // Disabled by default — cold-start safety
		ShadowMode:          true,  // Shadow mode on by default
		Threshold:           0.7,   // Will be calibrated
		ModelPath:           "/opt/aegisgate-platform/models/threat_hybrid.onnx",
		VocabPath:           "/opt/aegisgate-platform/models/vocab_45k_v14.json",
		MaxSequenceLength:   512,
		Timeout:             10,
		ForceHeuristic:      false, // Model validated 2026-09-06: 0% FPR, ONNX inference enabled
		NearThresholdMargin: 0.10,  // Log scores within 0.10 below threshold
	}
}

// ShadowLogEntry records a prediction for offline analysis.
// Entries can originate from shadow mode (LogReason="shadow") or from
// near-threshold logging in block mode (LogReason="near_threshold").
type ShadowLogEntry struct {
	Timestamp    string  `json:"timestamp"`
	InputHash    string  `json:"input_hash"` // SHA256 of input (for dedup)
	Score        float64 `json:"score"`
	Threshold    float64 `json:"threshold"`
	IsThreat     bool    `json:"is_threat"`
	Variant      string  `json:"variant"`
	ModelVersion string  `json:"model_version"`
	InputLength  int     `json:"input_length"`
	LogReason    string  `json:"log_reason"` // "shadow" or "near_threshold"
}

// CalibrationResult holds the result of a calibration run.
type CalibrationResult struct {
	// Threshold is the calibrated zero-FPR threshold.
	Threshold float64 `json:"threshold"`

	// MaxBenignScore is the highest score on the benign corpus.
	MaxBenignScore float64 `json:"max_benign_score"`

	// Margin is the buffer above max benign score.
	Margin float64 `json:"margin"`

	// BenignSamples is the number of benign samples tested.
	BenignSamples int `json:"benign_samples"`

	// FalsePositives is the number of benign samples above threshold.
	FalsePositives int `json:"false_positives"`

	// FPR is the false positive rate on the benign corpus.
	FPR float64 `json:"fpr"`

	// Timestamp of the calibration run.
	Timestamp string `json:"timestamp"`

	// ModelVersion used for calibration.
	ModelVersion string `json:"model_version"`
}
