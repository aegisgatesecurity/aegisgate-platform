// SPDX-License-Identifier: Apache-2.0

// =========================================================================
// AegisGate Platform - Byte-Level BPE Tokenizer for RoBERTa
// =========================================================================
//
// Pure-Go implementation of byte-level BPE tokenization for the
// RoBERTa-base prompt injection detection model.
//
// Pipeline (matching HuggingFace RobertaTokenizer):
//   1. Pre-tokenize with GPT2 regex pattern
//   2. Byte-level encode each pre-token (bytes → unicode chars)
//   3. Apply BPE merge rules greedily (lowest rank first)
//   4. Convert BPE tokens to IDs via vocab.json
//   5. Add special tokens: <s> (BOS, id=0) at start, </s> (EOS, id=2) at end
//   6. Pad/truncate to max_length (256) with <pad> (id=1)
//   7. Create attention_mask (1 for real tokens, 0 for padding)
//
// Files required:
//   - vocab.json:  JSON object {token: id} (50,265 entries)
//   - merges.txt:  BPE merge rules, one per line ("token1 token2")
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
)

// RoBERTa special token IDs (from tokenizer_config.json)
const (
	robertaBosID = 0 // <s>
	robertaPadID = 1 // <pad>
	robertaEosID = 2 // </s>
	robertaUnkID = 3 // <unk>
)

// gpt2PretokRegex is the GPT2/RoBERTa pre-tokenization pattern.
// Go's regexp doesn't support lookahead (?!\S), so we use \s+ which
// handles all whitespace. The difference is negligible for tokenization.
var gpt2PretokRegex = regexp.MustCompile(
	`'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+`,
)

// BPETokenizer implements byte-level BPE tokenization for RoBERTa.
type BPETokenizer struct {
	vocab       map[string]int // token → id
	merges      map[string]int // "token1 token2" → merge rank (lower = higher priority)
	byteEncoder map[byte]rune  // byte → unicode char (GPT2 byte-to-unicode)
	byteDecoder map[rune]byte  // unicode char → byte (reverse mapping)
	maxLength   int            // max sequence length (256)
	cache       map[string][]string
	mu          sync.RWMutex
}

// NewBPETokenizer creates a new empty BPE tokenizer.
func NewBPETokenizer() *BPETokenizer {
	bt := &BPETokenizer{
		vocab:       make(map[string]int),
		merges:      make(map[string]int),
		byteEncoder: initByteEncoder(),
		byteDecoder: make(map[rune]byte),
		maxLength:   256,
		cache:       make(map[string][]string),
	}
	// Build reverse mapping
	for b, r := range bt.byteEncoder {
		bt.byteDecoder[r] = b
	}
	return bt
}

// initByteEncoder creates the GPT2 byte-to-unicode mapping.
// Bytes 33-126 (printable ASCII), 161-172, 174-255 (Latin-1) map to themselves.
// Other bytes (control chars, whitespace) map to 256+n.
func initByteEncoder() map[byte]rune {
	// Collect bytes that map to themselves
	visible := make(map[int]bool)
	for b := 33; b <= 126; b++ {
		visible[b] = true
	}
	for b := 161; b <= 172; b++ {
		visible[b] = true
	}
	for b := 174; b <= 255; b++ {
		visible[b] = true
	}

	encoder := make(map[byte]rune, 256)
	n := 0
	for b := 0; b < 256; b++ {
		if visible[b] {
			encoder[byte(b)] = rune(b)
		} else {
			encoder[byte(b)] = rune(256 + n)
			n++
		}
	}
	return encoder
}

// LoadBPETokenizer loads a BPE tokenizer from vocab.json and merges.txt files.
func LoadBPETokenizer(vocabPath, mergesPath string) (*BPETokenizer, error) {
	bt := NewBPETokenizer()

	// 1. Load vocab.json
	vocabData, err := os.ReadFile(vocabPath) // #nosec G304 -- trusted config path
	if err != nil {
		return nil, fmt.Errorf("read vocab.json: %w", err)
	}
	if err := json.Unmarshal(vocabData, &bt.vocab); err != nil {
		return nil, fmt.Errorf("parse vocab.json: %w", err)
	}
	if len(bt.vocab) == 0 {
		return nil, fmt.Errorf("vocab.json is empty")
	}

	// 2. Load merges.txt
	mergesData, err := os.ReadFile(mergesPath) // #nosec G304 -- trusted config path
	if err != nil {
		return nil, fmt.Errorf("read merges.txt: %w", err)
	}
	lines := strings.Split(string(mergesData), "\n")
	rank := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip version comment and empty lines
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Each merge is "token1 token2"
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		key := parts[0] + " " + parts[1]
		bt.merges[key] = rank
		rank++
	}

	if len(bt.merges) == 0 {
		return nil, fmt.Errorf("merges.txt has no valid merge rules")
	}

	return bt, nil
}

// VocabSize returns the vocabulary size.
func (bt *BPETokenizer) VocabSize() int {
	return len(bt.vocab)
}

// byteEncode converts a string to its byte-level unicode representation.
// Each byte of the UTF-8 encoding is mapped to a unicode character.
func (bt *BPETokenizer) byteEncode(s string) string {
	bytes := []byte(s)
	runes := make([]rune, len(bytes))
	for i, b := range bytes {
		runes[i] = bt.byteEncoder[b]
	}
	return string(runes)
}

// getPairs returns all adjacent pairs from a list of tokens.
func getPairs(tokens []string) [][2]string {
	pairs := make([][2]string, 0, len(tokens)-1)
	for i := 0; i < len(tokens)-1; i++ {
		pairs = append(pairs, [2]string{tokens[i], tokens[i+1]})
	}
	return pairs
}

// bpe applies the BPE merge algorithm to a byte-encoded word.
// Returns the list of BPE tokens.
func (bt *BPETokenizer) bpe(word string) []string {
	// Check cache first
	bt.mu.RLock()
	if cached, ok := bt.cache[word]; ok {
		bt.mu.RUnlock()
		return cached
	}
	bt.mu.RUnlock()

	// Start with individual characters
	tokens := make([]string, 0, len(word))
	for _, r := range word {
		tokens = append(tokens, string(r))
	}

	if len(tokens) < 2 {
		bt.mu.Lock()
		bt.cache[word] = tokens
		bt.mu.Unlock()
		return tokens
	}

	// Repeatedly merge the pair with the lowest rank
	for {
		pairs := getPairs(tokens)
		if len(pairs) == 0 {
			break
		}

		// Find the pair with the lowest merge rank
		minRank := -1
		minPairIdx := -1
		for i, pair := range pairs {
			key := pair[0] + " " + pair[1]
			if rank, ok := bt.merges[key]; ok {
				if minRank == -1 || rank < minRank {
					minRank = rank
					minPairIdx = i
				}
			}
		}

		if minRank == -1 {
			break // No more merges available
		}

		// Merge the pair at minPairIdx
		merged := tokens[minPairIdx] + tokens[minPairIdx+1]
		newTokens := make([]string, 0, len(tokens)-1)
		newTokens = append(newTokens, tokens[:minPairIdx]...)
		newTokens = append(newTokens, merged)
		newTokens = append(newTokens, tokens[minPairIdx+2:]...)
		tokens = newTokens
	}

	// Cache the result
	bt.mu.Lock()
	bt.cache[word] = tokens
	bt.mu.Unlock()

	return tokens
}

// Encode tokenizes text for RoBERTa inference.
// Returns (inputIDs, attentionMask) padded to maxLength.
func (bt *BPETokenizer) Encode(text string) ([]int64, []int64) {
	// 1. Pre-tokenize with GPT2 regex
	preTokens := gpt2PretokRegex.FindAllString(text, -1)

	// 2. Byte-encode and apply BPE to each pre-token
	var allTokenIDs []int
	for _, preTok := range preTokens {
		if preTok == "" {
			continue
		}
		byteEncoded := bt.byteEncode(preTok)
		bpeTokens := bt.bpe(byteEncoded)
		for _, tok := range bpeTokens {
			id, ok := bt.vocab[tok]
			if !ok {
				id = robertaUnkID
			}
			allTokenIDs = append(allTokenIDs, id)
		}
	}

	// 3. Add special tokens: <s> at start, </s> at end
	//    Truncate to maxLength - 2 to make room for special tokens
	maxContent := bt.maxLength - 2
	if len(allTokenIDs) > maxContent {
		allTokenIDs = allTokenIDs[:maxContent]
	}
	allTokenIDs = append([]int{robertaBosID}, allTokenIDs...)
	allTokenIDs = append(allTokenIDs, robertaEosID)

	// 4. Create attention mask and pad to maxLength
	inputIDs := make([]int64, bt.maxLength)
	attentionMask := make([]int64, bt.maxLength)

	for i := 0; i < bt.maxLength; i++ {
		if i < len(allTokenIDs) {
			inputIDs[i] = int64(allTokenIDs[i])
			attentionMask[i] = 1
		} else {
			inputIDs[i] = int64(robertaPadID)
			attentionMask[i] = 0
		}
	}

	return inputIDs, attentionMask
}

// Decode converts token IDs back to text (for debugging).
func (bt *BPETokenizer) Decode(ids []int) string {
	idToToken := make(map[int]string, len(bt.vocab))
	for tok, id := range bt.vocab {
		idToToken[id] = tok
	}

	var result []byte
	for _, id := range ids {
		if id == robertaBosID || id == robertaEosID || id == robertaPadID {
			continue
		}
		tok, ok := idToToken[id]
		if !ok {
			continue
		}
		// Decode byte-level encoding
		for _, r := range tok {
			if b, ok := bt.byteDecoder[r]; ok {
				result = append(result, b)
			}
		}
	}
	return string(result)
}
