// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - SentencePiece Tokenizer for DeBERTa-v3-base
// =========================================================================
//
// Pure-Go implementation of SentencePiece unigram tokenization for the
// DeBERTa-v3-base prompt injection detection model.
//
// Pipeline:
//   1. Normalize text (replace spaces with ▁ U+2581)
//   2. SentencePiece viterbi segmentation (maximize log-probability)
//   3. Add [CLS] and [SEP] tokens
//   4. Convert to IDs
//   5. Pad/truncate to max_length
//   6. Create attention_mask
//
// The tokenizer JSON is exported from Python:
//   training/data/deberta_v3_tokenizer.json
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
)

// SentencePieceTokenizer implements unigram SentencePiece tokenization for DeBERTa-v3.
type SentencePieceTokenizer struct {
	vocab      map[string]int // token → id
	vocabList  []string       // id → token
	scores     []float64      // id → log probability score
	clsToken   string
	sepToken   string
	padToken   string
	unkToken   string
	clsTokenID int
	sepTokenID int
	padTokenID int
	unkTokenID int
	maxLength  int
}

// spTokenizerJSON is the JSON structure from the Python export.
type spTokenizerJSON struct {
	Config struct {
		VocabSize   int    `json:"vocab_size"`
		MaxLength   int    `json:"max_length"`
		CLSToken    string `json:"cls_token"`
		SEPToken    string `json:"sep_token"`
		PADToken    string `json:"pad_token"`
		UNKToken    string `json:"unk_token"`
		CLSTokenID  int    `json:"cls_token_id"`
		SEPTokenID  int    `json:"sep_token_id"`
		PADTokenID  int    `json:"pad_token_id"`
		UNKTokenID  int    `json:"unk_token_id"`
		DoLowerCase bool   `json:"do_lower_case"`
		ModelType   string `json:"model_type"`
	} `json:"config"`
	Vocab     map[string]int `json:"vocab"`
	VocabList []string       `json:"vocab_list"`
	Scores    []float64      `json:"scores"`
}

// LoadSentencePieceTokenizer loads a SentencePiece tokenizer from a JSON file.
func LoadSentencePieceTokenizer(path string) (*SentencePieceTokenizer, error) {
	// #nosec G304 -- path comes from trusted configuration, not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tokenizer JSON: %w", err)
	}

	var tj spTokenizerJSON
	if err := json.Unmarshal(data, &tj); err != nil {
		return nil, fmt.Errorf("parse tokenizer JSON: %w", err)
	}

	maxLen := tj.Config.MaxLength
	if maxLen <= 0 {
		maxLen = 256
	}

	return &SentencePieceTokenizer{
		vocab:      tj.Vocab,
		vocabList:  tj.VocabList,
		scores:     tj.Scores,
		clsToken:   tj.Config.CLSToken,
		sepToken:   tj.Config.SEPToken,
		padToken:   tj.Config.PADToken,
		unkToken:   tj.Config.UNKToken,
		clsTokenID: tj.Config.CLSTokenID,
		sepTokenID: tj.Config.SEPTokenID,
		padTokenID: tj.Config.PADTokenID,
		unkTokenID: tj.Config.UNKTokenID,
		maxLength:  maxLen,
	}, nil
}

// Encode tokenizes text and returns (input_ids, attention_mask) padded to maxLength.
func (t *SentencePieceTokenizer) Encode(text string) ([]int64, []int64) {
	// 1. Normalize: replace spaces with ▁ (U+2581), preserve case
	normalized := t.normalize(text)

	// 2. SentencePiece viterbi segmentation
	pieces := t.viterbiSegment(normalized)

	// 3. Add [CLS] and [SEP]
	pieces = append([]string{t.clsToken}, pieces...)
	pieces = append(pieces, t.sepToken)

	// 4. Truncate if needed (keep [CLS] at start and [SEP] at end)
	if len(pieces) > t.maxLength {
		pieces = append(pieces[:t.maxLength-1], t.sepToken)
	}

	// 5. Convert to IDs
	inputIDs := make([]int64, t.maxLength)
	attentionMask := make([]int64, t.maxLength)

	for i, piece := range pieces {
		if i >= t.maxLength {
			break
		}
		id, ok := t.vocab[piece]
		if !ok {
			id = t.unkTokenID
		}
		inputIDs[i] = int64(id)
		attentionMask[i] = 1
	}

	// 6. Pad remaining with padTokenID
	for i := len(pieces); i < t.maxLength; i++ {
		inputIDs[i] = int64(t.padTokenID)
		attentionMask[i] = 0
	}

	return inputIDs, attentionMask
}

// EncodeTokens tokenizes text and returns the token pieces (for debugging).
func (t *SentencePieceTokenizer) EncodeTokens(text string) []string {
	normalized := t.normalize(text)
	pieces := t.viterbiSegment(normalized)
	pieces = append([]string{t.clsToken}, pieces...)
	pieces = append(pieces, t.sepToken)
	if len(pieces) > t.maxLength {
		pieces = append(pieces[:t.maxLength-1], t.sepToken)
	}
	return pieces
}

// normalize applies SentencePiece normalization:
// - Replace spaces with ▁ (U+2581)
// - Strip leading/trailing whitespace
// - NFKC normalization is approximated (full NFKC requires ICU)
func (t *SentencePieceTokenizer) normalize(text string) string {
	// Strip leading/trailing whitespace
	text = strings.TrimSpace(text)

	// Replace spaces with ▁ (U+2581)
	// SentencePiece uses ▁ to represent word boundaries
	var builder strings.Builder
	builder.Grow(len(text) + 10)

	prevWasSpace := true // Start with "space" so first word gets ▁ prefix

	for _, r := range text {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			prevWasSpace = true
		} else {
			if prevWasSpace {
				builder.WriteRune('\u2581') // ▁
			}
			builder.WriteRune(r)
			prevWasSpace = false
		}
	}

	return builder.String()
}

// viterbiSegment performs viterbi-style best segmentation using the unigram model.
// It finds the segmentation that maximizes the sum of token scores (log probabilities).
//
// This is the core SentencePiece algorithm:
// - For each position, compute the best score achievable ending at that position
// - Track back-pointers to reconstruct the best segmentation
// - Unknown characters get a penalty score
func (t *SentencePieceTokenizer) viterbiSegment(text string) []string {
	if len(text) == 0 {
		return nil
	}

	runes := []rune(text)
	n := len(runes)

	// DP arrays
	// bestScore[i] = best score for segmenting text[0:i]
	// bestEnd[i] = end position of the last token in the best segmentation of text[0:i]
	// bestStart[i] = start position of the last token
	bestScore := make([]float64, n+1)
	bestStart := make([]int, n+1)
	bestEnd := make([]int, n+1)

	// Initialize
	for i := range bestScore {
		bestScore[i] = math.Inf(-1)
	}
	bestScore[0] = 0.0

	// Unknown token penalty — SentencePiece uses a large negative score for unknowns
	unkScore := -10.0
	if t.unkTokenID < len(t.scores) {
		unkScore = t.scores[t.unkTokenID] - 1.0 // Slightly worse than UNK token score
	}

	// Maximum token length in characters (SentencePiece typically limits to ~16-32 chars)
	maxPieceLen := 32

	for i := 0; i < n; i++ {
		if math.IsInf(bestScore[i], -1) {
			continue
		}

		// Try all possible tokens starting at position i
		for j := i + 1; j <= n && j-i <= maxPieceLen; j++ {
			piece := string(runes[i:j])
			score, ok := t.vocab[piece]
			if !ok {
				// Check if this is a single character — treat as unknown
				if j-i == 1 {
					// Single unknown character — use unkScore
					newScore := bestScore[i] + unkScore
					if newScore > bestScore[j] {
						bestScore[j] = newScore
						bestStart[j] = i
						bestEnd[j] = j
					}
				}
				continue
			}

			// Token exists in vocab
			tokenScore := t.scores[score]
			newScore := bestScore[i] + tokenScore

			if newScore > bestScore[j] {
				bestScore[j] = newScore
				bestStart[j] = i
				bestEnd[j] = j
			}
		}

		// If no token was found starting at i, try single character as unknown
		if math.IsInf(bestScore[i+1], -1) && i < n {
			newScore := bestScore[i] + unkScore
			if newScore > bestScore[i+1] {
				bestScore[i+1] = newScore
				bestStart[i+1] = i
				bestEnd[i+1] = i + 1
			}
		}
	}

	// Backtrack to find the best segmentation
	var pieces []string
	pos := n
	for pos > 0 {
		start := bestStart[pos]
		piece := string(runes[start:pos])
		// Check if piece is in vocab, otherwise use UNK
		if _, ok := t.vocab[piece]; !ok {
			piece = t.unkToken
		}
		pieces = append(pieces, piece)
		pos = start
	}

	// Reverse the pieces
	for i, j := 0, len(pieces)-1; i < j; i, j = i+1, j-1 {
		pieces[i], pieces[j] = pieces[j], pieces[i]
	}

	return pieces
}

// VocabSize returns the tokenizer vocabulary size.
func (t *SentencePieceTokenizer) VocabSize() int {
	return len(t.vocabList)
}

// MaxLength returns the maximum sequence length.
func (t *SentencePieceTokenizer) MaxLength() int {
	return t.maxLength
}

// IDToToken converts a token ID to its string representation.
func (t *SentencePieceTokenizer) IDToToken(id int) string {
	if id >= 0 && id < len(t.vocabList) {
		return t.vocabList[id]
	}
	return t.unkToken
}

// TokenToID converts a token string to its ID.
func (t *SentencePieceTokenizer) TokenToID(token string) int {
	if id, ok := t.vocab[token]; ok {
		return id
	}
	return t.unkTokenID
}
