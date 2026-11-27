// SPDX-License-Identifier: Apache-2.0
//go:build !cgo && aegisgate_ml
// +build !cgo,aegisgate_ml

package ml

import "fmt"

// onnxFieldsRoBERTa is empty when CGO is disabled.
type onnxFieldsRoBERTa struct{}

// newOnnxFieldsRoBERTa returns an empty struct when CGO is disabled.
func newOnnxFieldsRoBERTa() *onnxFieldsRoBERTa {
	return &onnxFieldsRoBERTa{}
}

// LoadModelRoBERTa stub for non-cgo builds.
func (td *ThreatDetector) LoadModelRoBERTa(modelPath, vocabPath, mergesPath string) error {
	return fmt.Errorf("RoBERTa model loading requires CGO (ONNX runtime not available)")
}

// closeRoBERTa stub for non-cgo builds.
func (td *ThreatDetector) closeRoBERTa() error {
	return nil
}

// inferenceRoBERTa stub for non-cgo builds.
func (td *ThreatDetector) inferenceRoBERTa(text string) (float64, bool) {
	return 0, false
}
