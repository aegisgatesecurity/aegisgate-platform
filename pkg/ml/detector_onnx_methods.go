// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	onnxruntime "github.com/yalue/onnxruntime_go"
)

// onnxFields holds the ONNX Runtime session and tensors.
// Only populated when CGO is enabled.
type onnxFields struct {
	session      *onnxruntime.AdvancedSession
	inputTensor  *onnxruntime.Tensor[int32]
	outputTensor *onnxruntime.Tensor[float32]
}

// newOnnxFields creates an empty onnxFields struct.
func newOnnxFields() *onnxFields {
	return &onnxFields{}
}

// onnxRuntimeSearchPaths lists common locations for the onnxruntime shared library.
// Searched in order; first match wins. Overridden by ONNXRuntimeLibPath config
// or ONNXRUNTIME_SHARED_LIBRARY_PATH env var.
var onnxRuntimeSearchPaths = []string{
	"/usr/local/lib/libonnxruntime.so",            // Docker container (v4.0.0+)
	"/usr/lib/libonnxruntime.so",                  // Alpine package
	"/usr/lib/x86_64-linux-gnu/libonnxruntime.so", // Debian/Ubuntu
}

// discoverONNXRuntimeLib finds the onnxruntime shared library by searching:
//  1. Config-specified path (ONNXRuntimeLibPath)
//  2. Environment variable (ONNXRUNTIME_SHARED_LIBRARY_PATH)
//  3. Well-known venv paths (relative to GOPATH/HomeDir)
//  4. Repo-local test/dev paths (testlab/)
//  5. System library paths
//
// Returns empty string if not found (onnxruntime will use its default search).
func discoverONNXRuntimeLib(configPath string) string {
	// 1. Explicit config path takes priority
	if configPath != "" {
		cleanPath := filepath.Clean(configPath)
		// #nosec G703 -- path from trusted config, cleaned via filepath.Clean
		if _, err := os.Stat(cleanPath); err == nil {
			return cleanPath
		}
	}

	// 2. Environment variable
	if envPath := os.Getenv("ONNXRUNTIME_SHARED_LIBRARY_PATH"); envPath != "" {
		cleanEnvPath := filepath.Clean(envPath)
		// #nosec G703 -- path from env var, cleaned via filepath.Clean — operator-controlled
		if _, err := os.Stat(cleanEnvPath); err == nil {
			return cleanEnvPath
		}
	}

	// 3. User-local install
	homeDir, _ := os.UserHomeDir()
	if homeDir != "" {
		userLocalPath := filepath.Join(homeDir, ".local", "lib", "libonnxruntime.so")
		if _, err := os.Stat(userLocalPath); err == nil {
			return userLocalPath
		}
	}

	// 4. Repo-local dev/test paths — walk up from CWD to find testlab/
	cwd, _ := os.Getwd()
	for dir := cwd; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, "testlab", "onnxruntime.so")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		candidateLib := filepath.Join(dir, "testlab", "libonnxruntime.so")
		if _, err := os.Stat(candidateLib); err == nil {
			return candidateLib
		}
	}

	// 5. System library paths
	for _, p := range onnxRuntimeSearchPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	return "" // Let onnxruntime use its default search
}

// loadModelONNX loads the ONNX model and creates an inference session.
func (td *ThreatDetector) loadModelONNX(path string) error {
	// Auto-discover onnxruntime shared library if not explicitly configured
	libPath := discoverONNXRuntimeLib(td.config.ONNXRuntimeLibPath)
	if libPath != "" {
		onnxruntime.SetSharedLibraryPath(libPath)
	}

	if !onnxruntime.IsInitialized() {
		if err := onnxruntime.InitializeEnvironment(); err != nil {
			return fmt.Errorf("initialize onnxruntime: %w", err)
		}
	}

	hash, err := computeFileHash(path)
	if err != nil {
		return fmt.Errorf("compute model hash: %w", err)
	}

	inputShape := onnxruntime.Shape{1, int64(MaxSeqLen)}
	inputData := make([]int32, MaxSeqLen)
	inputTensor, err := onnxruntime.NewTensor[int32](inputShape, inputData)
	if err != nil {
		return fmt.Errorf("create input tensor: %w", err)
	}

	outputShape := onnxruntime.Shape{1, 1}
	outputData := make([]float32, 1)
	outputTensor, err := onnxruntime.NewTensor[float32](outputShape, outputData)
	if err != nil {
		_ = inputTensor.Destroy()
		return fmt.Errorf("create output tensor: %w", err)
	}

	// Deterministic session options: single-threaded, sequential execution
	// to eliminate non-deterministic floating-point summation in parallel ops
	sessionOpts, err := newDeterministicSessionOptions()
	if err != nil {
		_ = inputTensor.Destroy()
		_ = outputTensor.Destroy()
		return fmt.Errorf("create deterministic session options: %w", err)
	}

	session, err := onnxruntime.NewAdvancedSession(
		path,
		[]string{"input"},
		[]string{"threat_score"},
		[]onnxruntime.Value{inputTensor},
		[]onnxruntime.Value{outputTensor},
		sessionOpts,
	)
	if err != nil {
		_ = inputTensor.Destroy()
		_ = outputTensor.Destroy()
		_ = sessionOpts.Destroy()
		return fmt.Errorf("create ONNX session: %w", err)
	}

	// Clean up previous session
	_ = td.closeONNX()

	td.onnx.session = session
	td.onnx.inputTensor = inputTensor
	td.onnx.outputTensor = outputTensor
	td.modelHash = hash
	td.loaded = true

	return nil
}

// inferenceONNX runs the ONNX model on the encoded input.
func (td *ThreatDetector) inferenceONNX(encoded []int32) (float64, bool) {
	if td.onnx.session == nil {
		return 0, false
	}

	copy(td.onnx.inputTensor.GetData(), encoded)

	if err := td.onnx.session.Run(); err != nil {
		return 0, false
	}

	outputData := td.onnx.outputTensor.GetData()
	if len(outputData) >= 1 {
		score := float64(outputData[0])
		if score < 0 {
			score = 0
		}
		if score > 1 {
			score = 1
		}
		return score, true
	}

	return 0, false
}

// closeONNX cleans up the ONNX session and tensors.
func (td *ThreatDetector) closeONNX() error {
	var firstErr error

	if td.onnx.session != nil {
		if err := td.onnx.session.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnx.session = nil
	}
	if td.onnx.inputTensor != nil {
		if err := td.onnx.inputTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnx.inputTensor = nil
	}
	if td.onnx.outputTensor != nil {
		if err := td.onnx.outputTensor.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		td.onnx.outputTensor = nil
	}

	return firstErr
}

// computeFileHash computes SHA256 of a file for model versioning.
func computeFileHash(path string) (string, error) {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath) // #nosec G703 -- path cleaned via filepath.Clean, model path from config
	if err != nil {
		return "", fmt.Errorf("read file: %w", err)
	}
	hash := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(hash[:]), nil
}
