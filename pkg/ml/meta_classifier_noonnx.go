// SPDX-License-Identifier: Apache-2.0
//go:build !cgo && aegisgate_ml
// +build !cgo,aegisgate_ml

package ml

import "fmt"

// embeddingONNXSession is an empty struct when CGO is disabled.
type embeddingONNXSession struct{}

// loadEmbeddingONNX returns an error when CGO is disabled.
// The meta-classifier will fall back to heuristic scoring.
func (mc *MetaClassifier) loadEmbeddingONNX() error {
	return fmt.Errorf("ONNX embedding requires CGO_ENABLED=1 — meta-classifier will use heuristic fallback")
}

// computeEmbeddingONNX returns nil when CGO is disabled.
// The caller falls back to heuristic probability.
func (mc *MetaClassifier) computeEmbeddingONNX(text string) ([]float64, error) {
	return nil, fmt.Errorf("ONNX embedding not available (CGO disabled)")
}

// closeONNX is a no-op when CGO is disabled.
func (mc *MetaClassifier) closeONNX() error {
	return nil
}
