// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"fmt"
	"log/slog"
	"math"

	onnxruntime "github.com/yalue/onnxruntime_go"
)

// embeddingONNXSession holds an ONNX runtime session for the MPNet embedding model.
// Unlike the L3 detector which uses int32 char IDs, the embedding model uses
// int64 WordPiece token IDs + int64 attention mask as inputs.
type embeddingONNXSession struct {
	session        *onnxruntime.AdvancedSession
	inputIDsTensor *onnxruntime.Tensor[int64]
	attnMaskTensor *onnxruntime.Tensor[int64]
	outputTensor   *onnxruntime.Tensor[float32]
	inputIDsData   []int64
	attnMaskData   []int64
	outputData     []float32
	seqLen         int
	embeddingDim   int
}

// loadEmbeddingONNX loads the MPNet embedding ONNX model.
// The model expects:
//   - input_ids: int64 tensor [1, seq_len]
//   - attention_mask: int64 tensor [1, seq_len]
//
// And produces:
//   - sentence_embedding: float32 tensor [1, embedding_dim]
//
// The seq_len is determined by the tokenizer's max_length (128 for MPNet).
// The embedding_dim is 768 for all-mpnet-base-v2.
func (mc *MetaClassifier) loadEmbeddingONNX() error {
	libPath := discoverONNXRuntimeLib("")
	if libPath != "" {
		onnxruntime.SetSharedLibraryPath(libPath)
	}
	if !onnxruntime.IsInitialized() {
		if err := onnxruntime.InitializeEnvironment(); err != nil {
			return fmt.Errorf("initialize onnxruntime: %w", err)
		}
	}

	// Determine sequence length from tokenizer or config
	seqLen := 128 // MPNet default max_length
	if mc.tokenizer != nil {
		seqLen = mc.tokenizer.maxLength
	}

	embDim := mc.config.EmbeddingDim
	if embDim <= 0 {
		embDim = 768 // MPNet default
	}

	// Create int64 input tensors for input_ids and attention_mask
	inputIDsData := make([]int64, seqLen)
	attnMaskData := make([]int64, seqLen)

	inputIDsTensor, err := onnxruntime.NewTensor[int64](
		onnxruntime.Shape{1, int64(seqLen)}, inputIDsData)
	if err != nil {
		return fmt.Errorf("create input_ids tensor: %w", err)
	}

	attnMaskTensor, err := onnxruntime.NewTensor[int64](
		onnxruntime.Shape{1, int64(seqLen)}, attnMaskData)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		return fmt.Errorf("create attention_mask tensor: %w", err)
	}

	// Create float32 output tensor for sentence_embedding
	outputData := make([]float32, embDim)
	outputTensor, err := onnxruntime.NewTensor[float32](
		onnxruntime.Shape{1, int64(embDim)}, outputData)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attnMaskTensor.Destroy()
		return fmt.Errorf("create output tensor: %w", err)
	}

	// Create session with the confirmed I/O names:
	//   inputs: "input_ids", "attention_mask"
	//   output: "sentence_embedding"
	// Deterministic session options: single-threaded, sequential execution
	sessionOpts, err := newDeterministicSessionOptions()
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attnMaskTensor.Destroy()
		_ = outputTensor.Destroy()
		return fmt.Errorf("create deterministic session options: %w", err)
	}

	session, err := onnxruntime.NewAdvancedSession(
		mc.config.EmbeddingModelPath,
		[]string{"input_ids", "attention_mask"},
		[]string{"sentence_embedding"},
		[]onnxruntime.Value{inputIDsTensor, attnMaskTensor},
		[]onnxruntime.Value{outputTensor},
		sessionOpts,
	)
	if err != nil {
		_ = inputIDsTensor.Destroy()
		_ = attnMaskTensor.Destroy()
		_ = outputTensor.Destroy()
		_ = sessionOpts.Destroy()
		return fmt.Errorf("create embedding ONNX session: %w", err)
	}

	mc.embSession = &embeddingONNXSession{
		session:        session,
		inputIDsTensor: inputIDsTensor,
		attnMaskTensor: attnMaskTensor,
		outputTensor:   outputTensor,
		inputIDsData:   inputIDsData,
		attnMaskData:   attnMaskData,
		outputData:     outputData,
		seqLen:         seqLen,
		embeddingDim:   embDim,
	}

	slog.Info("Embedding ONNX model loaded",
		"path", mc.config.EmbeddingModelPath,
		"seq_len", seqLen,
		"embedding_dim", embDim)

	return nil
}

// computeEmbeddingONNX runs the MPNet embedding model on the given text.
// Returns a 768-dim L2-normalized embedding.
func (mc *MetaClassifier) computeEmbeddingONNX(text string) ([]float64, error) {
	if mc.embSession == nil {
		return nil, fmt.Errorf("embedding ONNX session not loaded")
	}

	// Step 1: Tokenize text using WordPiece tokenizer
	var inputIDs, attnMask []int64
	if mc.tokenizer != nil {
		inputIDs, attnMask = mc.tokenizer.Encode(text)
	} else {
		return nil, fmt.Errorf("tokenizer not loaded")
	}

	// Step 2: Copy tokenized data into ONNX input tensors
	emb := mc.embSession
	copy(emb.inputIDsData, inputIDs)
	copy(emb.attnMaskData, attnMask)

	// Step 3: Run ONNX inference
	if err := emb.session.Run(); err != nil {
		return nil, fmt.Errorf("embedding ONNX inference: %w", err)
	}

	// Step 4: Read output and convert to float64
	raw := make([]float64, emb.embeddingDim)
	for i, v := range emb.outputData {
		raw[i] = float64(v)
	}

	// Step 5: L2 normalize the embedding
	// sentence-transformers all-mpnet-base-v2 applies mean pooling + L2 norm.
	// The ONNX export includes the mean pooling wrapper, so we just need L2 norm.
	var norm float64
	for _, v := range raw {
		norm += v * v
	}
	norm = math.Sqrt(norm)
	if norm > 0 {
		for i := range raw {
			raw[i] /= norm
		}
	}

	return raw, nil
}

// closeONNX cleans up the embedding ONNX session.
func (mc *MetaClassifier) closeONNX() error {
	if mc.embSession == nil {
		return nil
	}
	var firstErr error
	s := mc.embSession
	if s.session != nil {
		if err := s.session.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.inputIDsTensor != nil {
		_ = s.inputIDsTensor.Destroy()
	}
	if s.attnMaskTensor != nil {
		_ = s.attnMaskTensor.Destroy()
	}
	if s.outputTensor != nil {
		_ = s.outputTensor.Destroy()
	}
	mc.embSession = nil
	return firstErr
}
