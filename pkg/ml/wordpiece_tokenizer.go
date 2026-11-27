// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - WordPiece Tokenizer for MPNet
// =========================================================================
//
// Pure-Go implementation of BERT-style WordPiece tokenization for the
// all-mpnet-base-v2 sentence embedding model.
//
// Pipeline:
//   1. Lowercase text
//   2. Whitespace tokenization
//   3. Punctuation splitting
//   4. WordPiece (greedy longest-match-first with ## prefix)
//   5. Add [CLS] and [SEP] tokens
//   6. Pad to max_length
//   7. Create attention_mask
//
// The tokenizer JSON is exported from Python:
//   exports/mpnet_tokenizer.json
//
// =========================================================================

//go:build aegisgate_ml
// +build aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// WordPieceTokenizer implements BERT-style WordPiece tokenization.
type WordPieceTokenizer struct {
	vocab      map[string]int // token → id
	vocabList  []string       // id → token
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

// tokenizerJSON is the JSON structure from the Python export.
type tokenizerJSON struct {
	Config struct {
		DoLowerCase bool   `json:"do_lower_case"`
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
	} `json:"config"`
	Vocab     map[string]int `json:"vocab"`
	VocabList []string       `json:"vocab_list"`
}

// LoadWordPieceTokenizer loads a WordPiece tokenizer from a JSON file.
func LoadWordPieceTokenizer(path string) (*WordPieceTokenizer, error) {
	// #nosec G304 -- path comes from trusted configuration, not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tokenizer JSON: %w", err)
	}

	var tj tokenizerJSON
	if err := json.Unmarshal(data, &tj); err != nil {
		return nil, fmt.Errorf("parse tokenizer JSON: %w", err)
	}

	maxLen := tj.Config.MaxLength
	if maxLen <= 0 {
		maxLen = 128
	}

	return &WordPieceTokenizer{
		vocab:      tj.Vocab,
		vocabList:  tj.VocabList,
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
func (t *WordPieceTokenizer) Encode(text string) ([]int64, []int64) {
	// 1. Lowercase
	text = strings.ToLower(text)

	// 2. Basic tokenization: split on whitespace + punctuation
	tokens := t.basicTokenize(text)

	// 3. WordPiece tokenize each token
	var wpTokens []string
	for _, token := range tokens {
		wpTokens = append(wpTokens, t.wordPieceTokenize(token)...)
	}

	// 4. Add [CLS] and [SEP]
	wpTokens = append([]string{t.clsToken}, wpTokens...)
	wpTokens = append(wpTokens, t.sepToken)

	// 5. Truncate if needed
	if len(wpTokens) > t.maxLength {
		wpTokens = wpTokens[:t.maxLength-1]
		wpTokens = append(wpTokens, t.sepToken)
	}

	// 6. Convert to IDs
	inputIDs := make([]int64, t.maxLength)
	attentionMask := make([]int64, t.maxLength)

	for i, tok := range wpTokens {
		if i >= t.maxLength {
			break
		}
		id, ok := t.vocab[tok]
		if !ok {
			id = t.unkTokenID
		}
		inputIDs[i] = int64(id)
		attentionMask[i] = 1
	}

	// 7. Pad remaining with padTokenID
	for i := len(wpTokens); i < t.maxLength; i++ {
		inputIDs[i] = int64(t.padTokenID)
		attentionMask[i] = 0
	}

	return inputIDs, attentionMask
}

// basicTokenize splits text into tokens by whitespace and punctuation.
func (t *WordPieceTokenizer) basicTokenize(text string) []string {
	// Split on whitespace
	words := strings.Fields(text)

	var tokens []string
	for _, word := range words {
		// Split on punctuation
		tokens = append(tokens, t.splitOnPunct(word)...)
	}
	return tokens
}

// splitOnPunct splits a word on punctuation characters.
func (t *WordPieceTokenizer) splitOnPunct(word string) []string {
	var tokens []string
	var current strings.Builder

	for _, r := range word {
		if isPunct(r) {
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
			tokens = append(tokens, string(r))
		} else {
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

// wordPieceTokenize applies WordPiece (greedy longest-match-first) to a single token.
func (t *WordPieceTokenizer) wordPieceTokenize(token string) []string {
	// WordPiece uses ## prefix for non-initial subwords
	// Greedy longest-match-first: try the longest possible match, then progressively shorter

	chars := []rune(token)

	// If the token is too long, return UNK
	if len(chars) > 100 {
		return []string{t.unkToken}
	}

	isBad := false
	start := 0
	subTokens := []string{}

	for start < len(chars) {
		end := len(chars)
		curSubstr := ""
		for start < end {
			substr := string(chars[start:end])
			if start > 0 {
				substr = "##" + substr
			}
			if _, ok := t.vocab[substr]; ok {
				curSubstr = substr
				break
			}
			end--
		}

		if curSubstr == "" {
			isBad = true
			break
		}

		subTokens = append(subTokens, curSubstr)
		start = end
	}

	if isBad {
		return []string{t.unkToken}
	}

	return subTokens
}

// isPunct checks if a rune is punctuation (BERT-style).
func isPunct(r rune) bool {
	if r < 128 {
		// ASCII punctuation
		return (r >= 33 && r <= 47) ||
			(r >= 58 && r <= 64) ||
			(r >= 91 && r <= 96) ||
			(r >= 123 && r <= 126)
	}
	// Unicode punctuation categories
	return unicode.IsPunct(r)
}
