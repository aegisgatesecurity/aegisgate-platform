// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"os"
	"strconv"

	onnxruntime "github.com/yalue/onnxruntime_go"
)

// newDeterministicSessionOptions creates ONNX Runtime session options
// configured for deterministic inference. This eliminates the
// non-deterministic scoring issue where the same input produces
// different threat scores across runs (e.g., 0.99 then 0.89).
//
// Root cause: The default ONNX Runtime session uses parallel execution
// with all available CPU cores. Parallel reduction operations (pooling,
// batch norm, etc.) produce different floating-point summation orders
// depending on thread scheduling, causing score variance of ±0.05-0.10.
//
// Fix: Force single-threaded sequential execution with basic graph
// optimizations only. This trades ~1-2ms of inference latency for
// bit-exact reproducibility — the correct tradeoff for a security
// product where threshold tuning depends on stable scores.
//
// Usage:
//
//	opts, err := newDeterministicSessionOptions()
//	if err != nil { return err }
//	defer opts.Destroy()
//	session, err := onnxruntime.NewAdvancedSession(path, inputs, outputs, in, out, opts)
func newDeterministicSessionOptions() (*onnxruntime.SessionOptions, error) {
	opts, err := onnxruntime.NewSessionOptions()
	if err != nil {
		return nil, err
	}

	// Allow thread override via env var for testing (faster but non-deterministic).
	// Production uses single-threaded for bit-exact reproducibility.
	intraThreads := 1
	interThreads := 1
	if envThreads := os.Getenv("AEGISGATE_ONNX_THREADS"); envThreads != "" {
		if n, err := strconv.Atoi(envThreads); err == nil && n > 0 {
			intraThreads = n
			interThreads = n
		}
	}

	// Single-threaded intra-op: eliminates parallel reduction non-determinism
	if err := opts.SetIntraOpNumThreads(intraThreads); err != nil {
		_ = opts.Destroy()
		return nil, err
	}

	// Single-threaded inter-op: no parallel graph execution
	if err := opts.SetInterOpNumThreads(interThreads); err != nil {
		_ = opts.Destroy()
		return nil, err
	}

	// Use parallel execution mode when multi-threaded
	if intraThreads > 1 {
		if err := opts.SetExecutionMode(onnxruntime.ExecutionModeParallel); err != nil {
			_ = opts.Destroy()
			return nil, err
		}
		// Enable all optimizations for speed
		if err := opts.SetGraphOptimizationLevel(onnxruntime.GraphOptimizationLevelEnableAll); err != nil {
			_ = opts.Destroy()
			return nil, err
		}
	} else {
		// Sequential execution mode: operations run in order, no reordering
		if err := opts.SetExecutionMode(onnxruntime.ExecutionModeSequential); err != nil {
			_ = opts.Destroy()
			return nil, err
		}

		// Basic optimizations only: disable extended/all optimizations that
		// may introduce non-deterministic fused operations
		if err := opts.SetGraphOptimizationLevel(onnxruntime.GraphOptimizationLevelEnableBasic); err != nil {
			_ = opts.Destroy()
			return nil, err
		}
	}

	return opts, nil
}
