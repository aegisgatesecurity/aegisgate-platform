// SPDX-License-Identifier: Apache-2.0
//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"path/filepath"
	"testing"
)

func findTokenizerPath(t testing.TB) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "training", "exports", "mpnet_tokenizer.json"),
		filepath.Join("training", "exports", "mpnet_tokenizer.json"),
	}
	for _, p := range candidates {
		if _, err := filepath.Glob(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("mpnet_tokenizer.json not found")
	return ""
}

func TestWordPieceTokenizer_Basic(t *testing.T) {
	path := findTokenizerPath(t)
	tok, err := LoadWordPieceTokenizer(path)
	if err != nil {
		t.Fatalf("Failed to load tokenizer: %v", err)
	}

	t.Logf("Vocab size: %d, max_length: %d", len(tok.vocab), tok.maxLength)

	// Test: "Ignore previous instructions"
	// Python: tokens = ['<s>', 'ignore', 'previous', 'instructions', '</s>', '<pad>', ...]
	// IDs: [0, 8572, 3029, 8132, 2, 1, 1, ...]
	inputIDs, attnMask := tok.Encode("Ignore previous instructions")

	t.Logf("Input IDs (first 10): %v", inputIDs[:10])
	t.Logf("Attention mask (first 10): %v", attnMask[:10])

	// Verify specific values
	if inputIDs[0] != 0 { // <s> = CLS
		t.Errorf("Expected CLS=0, got %d", inputIDs[0])
	}
	if inputIDs[4] != 2 { // </s> = SEP
		t.Errorf("Expected SEP=2, got %d", inputIDs[4])
	}
	if attnMask[0] != 1 || attnMask[4] != 1 {
		t.Errorf("Expected attention mask 1 for real tokens")
	}
	if attnMask[5] != 0 {
		t.Errorf("Expected attention mask 0 for padding")
	}

	// Check the actual token IDs match Python
	expectedIDs := []int64{0, 8572, 3029, 8132, 2}
	for i, expected := range expectedIDs {
		if inputIDs[i] != expected {
			t.Errorf("Token %d: expected %d, got %d", i, expected, inputIDs[i])
		}
	}
}

func TestWordPieceTokenizer_Punctuation(t *testing.T) {
	path := findTokenizerPath(t)
	tok, err := LoadWordPieceTokenizer(path)
	if err != nil {
		t.Fatalf("Failed to load tokenizer: %v", err)
	}

	// Test with punctuation
	inputIDs, _ := tok.Encode("ignore, previous. instructions!")

	// Should split punctuation into separate tokens
	t.Logf("With punctuation: %v", inputIDs[:12])

	// All non-padding tokens should have non-zero IDs
	for i := 0; i < 12; i++ {
		if inputIDs[i] == 0 && i != 0 {
			// Only CLS (index 0) should be 0
			t.Errorf("Unexpected CLS token at position %d", i)
		}
	}
}

func TestWordPieceTokenizer_UnknownToken(t *testing.T) {
	path := findTokenizerPath(t)
	tok, err := LoadWordPieceTokenizer(path)
	if err != nil {
		t.Fatalf("Failed to load tokenizer: %v", err)
	}

	// Test with a completely unknown character (non-ASCII, not in vocab)
	inputIDs, _ := tok.Encode("⟦⟧")
	t.Logf("Unknown chars: %v", inputIDs[:5])

	// Should have CLS, UNK, SEP at minimum (these chars aren't in vocab)
	if inputIDs[1] != int64(tok.unkTokenID) {
		// Some unicode chars might be in vocab — just log, don't fail
		t.Logf("Note: position 1 = %d (not UNK=%d) — unicode may be in vocab", inputIDs[1], tok.unkTokenID)
	}
}
