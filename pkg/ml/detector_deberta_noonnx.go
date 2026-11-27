// SPDX-License-Identifier: Apache-2.0
//go:build !cgo && aegisgate_ml
// +build !cgo,aegisgate_ml

package ml

import "fmt"

// onnxFieldsDeBERTa is empty when CGO is disabled.
type onnxFieldsDeBERTa struct{}

// newOnnxFieldsDeBERTa returns an empty struct when CGO is disabled.
func newOnnxFieldsDeBERTa() *onnxFieldsDeBERTa {
	return &onnxFieldsDeBERTa{}
}

// LoadModelDeBERTa stub for non-cgo builds.
func (td *ThreatDetector) LoadModelDeBERTa(modelPath, tokenizerPath string) error {
	return fmt.Errorf("DeBERTa model loading requires CGO (ONNX runtime not available)")
}

// closeDeBERTa stub for non-cgo builds.
func (td *ThreatDetector) closeDeBERTa() error {
	return nil
}

// inferenceDeBERTa stub for non-cgo builds.
func (td *ThreatDetector) inferenceDeBERTa(text string) (float64, bool) {
	return 0, false
}
