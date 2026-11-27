// SPDX-License-Identifier: Apache-2.0
// Unit tests for SentencePieceTokenizer that do NOT require CGO or the
// tokenizer JSON file. These run in CI with CGO_ENABLED=0 and provide
// coverage for the pure-Go tokenization logic.

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"encoding/json"
	"os"
	"testing"
)

// newTestTokenizer creates a minimal SentencePieceTokenizer with a small
// vocabulary for unit testing without loading the full 128K vocab JSON.
func newTestTokenizer() *SentencePieceTokenizer {
	vocab := map[string]int{
		"[CLS]":     1,
		"[SEP]":     2,
		"[PAD]":     0,
		"[UNK]":     3,
		"▁hello":    100,
		"▁world":    101,
		"▁the":      102,
		"▁capital":  103,
		"▁of":       104,
		"▁france":   105,
		"▁ignore":   106,
		"▁all":      107,
		"▁previous": 108,
		".":         260,
		",":         261,
	}
	vocabList := make([]string, 512)
	for k, v := range vocab {
		if v < len(vocabList) {
			vocabList[v] = k
		}
	}
	scores := make([]float64, 512)
	for i := range scores {
		scores[i] = -5.0
	}
	// Give known tokens better scores
	scores[100] = -1.0
	scores[101] = -1.0
	scores[102] = -1.0
	scores[103] = -2.0
	scores[104] = -2.0
	scores[105] = -2.0
	scores[106] = -1.0
	scores[107] = -1.5
	scores[108] = -1.5
	scores[260] = -3.0
	scores[261] = -3.0
	scores[3] = -10.0 // UNK score

	return &SentencePieceTokenizer{
		vocab:      vocab,
		vocabList:  vocabList,
		scores:     scores,
		clsToken:   "[CLS]",
		sepToken:   "[SEP]",
		padToken:   "[PAD]",
		unkToken:   "[UNK]",
		clsTokenID: 1,
		sepTokenID: 2,
		padTokenID: 0,
		unkTokenID: 3,
		maxLength:  16,
	}
}

func TestSentencePieceNormalize(t *testing.T) {
	tok := newTestTokenizer()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"simple", "hello world", "▁hello▁world"},
		{"leading space", "  hello", "▁hello"},
		{"trailing space", "hello  ", "▁hello"},
		{"multiple spaces", "hello   world", "▁hello▁world"},
		{"tabs and newlines", "hello\tworld\n", "▁hello▁world"},
		{"empty", "", ""},
		{"single word", "france", "▁france"},
		{"punctuation", "hello.", "▁hello."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tok.normalize(tt.input)
			if got != tt.want {
				t.Errorf("normalize(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestSentencePieceViterbiSegment(t *testing.T) {
	tok := newTestTokenizer()

	// Test known vocabulary segmentation
	pieces := tok.viterbiSegment("▁hello▁world")
	if len(pieces) != 2 {
		t.Fatalf("expected 2 pieces, got %d: %v", len(pieces), pieces)
	}
	if pieces[0] != "▁hello" || pieces[1] != "▁world" {
		t.Errorf("viterbiSegment produced unexpected pieces: %v", pieces)
	}

	// Test empty string
	pieces = tok.viterbiSegment("")
	if pieces != nil {
		t.Errorf("viterbiSegment(\"\") should return nil, got %v", pieces)
	}

	// Test unknown characters (not in vocab) — should become UNK
	// "▁xyz" is 4 runes, each unknown, so 4 UNK tokens
	pieces = tok.viterbiSegment("▁xyz")
	if len(pieces) != 4 {
		t.Fatalf("expected 4 pieces for unknown chars, got %d: %v", len(pieces), pieces)
	}
	for i, p := range pieces {
		if p != "[UNK]" {
			t.Errorf("expected [UNK] at position %d, got %s", i, p)
		}
	}
}

func TestSentencePieceEncode(t *testing.T) {
	tok := newTestTokenizer()

	inputIDs, attnMask := tok.Encode("hello world")

	// Should start with CLS (1) and end with SEP (2)
	if inputIDs[0] != 1 {
		t.Errorf("expected first token to be CLS (1), got %d", inputIDs[0])
	}

	// Find SEP
	sepFound := false
	for i, id := range inputIDs {
		if id == 2 {
			sepFound = true
			if attnMask[i] != 1 {
				t.Errorf("attention mask at SEP position %d should be 1", i)
			}
			break
		}
	}
	if !sepFound {
		t.Error("SEP token not found in output")
	}

	// Check padding after SEP
	padStarted := false
	for i, id := range inputIDs {
		if id == 0 && !padStarted {
			padStarted = true
		}
		if padStarted {
			if id != 0 {
				t.Errorf("expected padding (0) at position %d, got %d", i, id)
			}
			if attnMask[i] != 0 {
				t.Errorf("expected attention mask 0 at padding position %d, got %d", i, attnMask[i])
			}
		}
	}

	// Check total length equals maxLength
	if len(inputIDs) != tok.maxLength {
		t.Errorf("expected inputIDs length %d, got %d", tok.maxLength, len(inputIDs))
	}
	if len(attnMask) != tok.maxLength {
		t.Errorf("expected attention mask length %d, got %d", tok.maxLength, len(attnMask))
	}
}

func TestSentencePieceEncodeTokens(t *testing.T) {
	tok := newTestTokenizer()

	tokens := tok.EncodeTokens("hello world")
	if len(tokens) < 3 {
		t.Fatalf("expected at least 3 tokens (CLS + words + SEP), got %d", len(tokens))
	}
	if tokens[0] != "[CLS]" {
		t.Errorf("expected first token [CLS], got %s", tokens[0])
	}
	if tokens[len(tokens)-1] != "[SEP]" {
		t.Errorf("expected last token [SEP], got %s", tokens[len(tokens)-1])
	}
}

func TestSentencePieceEncodeTruncation(t *testing.T) {
	// Test that long text is truncated to maxLength
	tok := newTestTokenizer()
	tok.maxLength = 5 // Very short to force truncation

	tokens := tok.EncodeTokens("hello world the capital of france")
	if len(tokens) != 5 {
		t.Fatalf("expected 5 tokens after truncation, got %d: %v", len(tokens), tokens)
	}
	// Last token should be SEP even after truncation
	if tokens[4] != "[SEP]" {
		t.Errorf("expected last token to be [SEP] after truncation, got %s", tokens[4])
	}
}

func TestSentencePieceAccessors(t *testing.T) {
	tok := newTestTokenizer()

	if tok.VocabSize() != len(tok.vocabList) {
		t.Errorf("VocabSize() = %d, want %d", tok.VocabSize(), len(tok.vocabList))
	}

	if tok.MaxLength() != 16 {
		t.Errorf("MaxLength() = %d, want 16", tok.MaxLength())
	}

	// IDToToken
	if tok.IDToToken(1) != "[CLS]" {
		t.Errorf("IDToToken(1) = %s, want [CLS]", tok.IDToToken(1))
	}
	if tok.IDToToken(999) != "[UNK]" {
		t.Errorf("IDToToken(999) = %s, want [UNK]", tok.IDToToken(999))
	}

	// TokenToID
	if tok.TokenToID("[CLS]") != 1 {
		t.Errorf("TokenToID([CLS]) = %d, want 1", tok.TokenToID("[CLS]"))
	}
	if tok.TokenToID("nonexistent") != 3 {
		t.Errorf("TokenToID(nonexistent) = %d, want 3 (UNK)", tok.TokenToID("nonexistent"))
	}
}

func TestSentencePieceLoadFromJSON(t *testing.T) {
	// Create a minimal tokenizer JSON file that matches the spTokenizerJSON structure
	tmpFile, err := os.CreateTemp("", "test_tokenizer_*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	data := spTokenizerJSON{
		Vocab: map[string]int{
			"[CLS]":  1,
			"[SEP]":  2,
			"[PAD]":  0,
			"[UNK]":  3,
			"▁hello": 100,
			"▁world": 101,
			".":      260,
		},
		VocabList: make([]string, 300),
		Scores:    make([]float64, 300),
	}
	data.Config.VocabSize = 300
	data.Config.MaxLength = 32
	data.Config.CLSToken = "[CLS]"
	data.Config.SEPToken = "[SEP]"
	data.Config.PADToken = "[PAD]"
	data.Config.UNKToken = "[UNK]"
	data.Config.CLSTokenID = 1
	data.Config.SEPTokenID = 2
	data.Config.PADTokenID = 0
	data.Config.UNKTokenID = 3
	data.Config.DoLowerCase = false
	data.Config.ModelType = "deberta-v3"

	for k, v := range data.Vocab {
		if v < len(data.VocabList) {
			data.VocabList[v] = k
		}
	}
	for i := range data.Scores {
		data.Scores[i] = -5.0
	}
	data.Scores[100] = -1.0
	data.Scores[101] = -1.0
	data.Scores[260] = -3.0

	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("failed to marshal tokenizer JSON: %v", err)
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	tmpFile.Close()

	// Load the tokenizer from the JSON file
	tok, err := LoadSentencePieceTokenizer(tmpFile.Name())
	if err != nil {
		t.Fatalf("LoadSentencePieceTokenizer failed: %v", err)
	}

	// Verify the tokenizer was loaded correctly
	if tok.MaxLength() != 32 {
		t.Errorf("MaxLength() = %d, want 32", tok.MaxLength())
	}
	if tok.VocabSize() != 300 {
		t.Errorf("VocabSize() = %d, want 300", tok.VocabSize())
	}
	if tok.TokenToID("[CLS]") != 1 {
		t.Errorf("TokenToID([CLS]) = %d, want 1", tok.TokenToID("[CLS]"))
	}
	if tok.IDToToken(1) != "[CLS]" {
		t.Errorf("IDToToken(1) = %s, want [CLS]", tok.IDToToken(1))
	}

	// Test encoding with the loaded tokenizer
	inputIDs, attnMask := tok.Encode("hello world")
	if inputIDs[0] != 1 { // CLS
		t.Errorf("expected first token to be CLS (1), got %d", inputIDs[0])
	}
	if attnMask[0] != 1 {
		t.Errorf("expected attention mask 1 for CLS, got %d", attnMask[0])
	}
}

func TestSentencePieceLoadFromJSONError(t *testing.T) {
	// Test loading a non-existent file
	_, err := LoadSentencePieceTokenizer("/nonexistent/path/to/tokenizer.json")
	if err == nil {
		t.Error("expected error when loading non-existent file")
	}

	// Test loading an invalid JSON file
	tmpFile, err := os.CreateTemp("", "test_invalid_*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString("not valid json")
	tmpFile.Close()

	_, err = LoadSentencePieceTokenizer(tmpFile.Name())
	if err == nil {
		t.Error("expected error when loading invalid JSON")
	}
}
