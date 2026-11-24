// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - ML Normalizer (Character + Hybrid Dual-Input)
// =========================================================================
//
// CharNormalizer: character-level preprocessing for the char branch.
// HybridNormalizer: dual-input preprocessing (word + char) for the
// HybridThreatDetector ONNX model.
//
// Hybrid input pipeline (Option 3 — idempotent normalization):
//   raw text → Option 3 normalize → word tokenize + char encode
//   → word_ids [256] int32 + char_ids [512] int32
//
// =========================================================================

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

const (
	// MaxSeqLen is the maximum character sequence length for the model input.
	MaxSeqLen = 512

	// WordSeqLen is the maximum word token sequence length for the hybrid model.
	WordSeqLen = 256

	// PadID is the padding token ID.
	PadID = 0

	// UnkID is the unknown character/word token ID.
	UnkID = 1

	// VocabSize is the size of the character vocabulary.
	VocabSize = 256
)

// CharNormalizer preprocesses text into character-level input for the model.
type CharNormalizer struct {
	maxLen int
}

// NewCharNormalizer creates a new character normalizer with default settings.
func NewCharNormalizer() *CharNormalizer {
	return &CharNormalizer{
		maxLen: MaxSeqLen,
	}
}

// mapRegionalIndicators converts Unicode regional indicator symbols
// (U+1F1E6–U+1F1FF, used in flag emoji spelling attacks) to their
// ASCII letter equivalents (A–Z). This prevents attackers from
// encoding injection payloads like "IHAVE BEEN PWNED" using flag
// emoji that would otherwise collapse to UNK tokens.
func MapRegionalIndicators(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r >= 0x1F1E6 && r <= 0x1F1FF {
			b.WriteRune('A' + (r - 0x1F1E6))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Normalize preprocesses text for model input.
// Steps:
// 1. NFKC compatibility normalization (fullwidth→ASCII, circled→ASCII, etc.)
// 2. Map regional indicator symbols (flag emoji letters) to ASCII A-Z
// 3. Convert to lowercase
// 4. Strip leading/trailing whitespace
// 5. Collapse multiple whitespace
// 6. Truncate to max length
func (cn *CharNormalizer) Normalize(text string) string {
	// NFKC: converts compatibility characters (fullwidth, circled, mathematical
	// bold/italic, superscript, double-struck, etc.) to their ASCII equivalents.
	// This prevents attackers from bypassing the model using Unicode homoglyphs
	// that would otherwise map to UNK tokens.
	text = norm.NFKC.String(text)

	// Map flag emoji regional indicators to ASCII letters
	text = MapRegionalIndicators(text)

	// Lowercase
	text = strings.ToLower(text)

	// Strip leading/trailing whitespace
	text = strings.TrimSpace(text)

	// Collapse multiple whitespace
	var b strings.Builder
	prevSpace := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteRune(' ')
				prevSpace = true
			}
		} else {
			b.WriteRune(r)
			prevSpace = false
		}
	}
	text = b.String()

	// Truncate
	runes := []rune(text)
	if len(runes) > cn.maxLen {
		runes = runes[:cn.maxLen]
	}

	return string(runes)
}

// NormalizeFull preprocesses text identically to Normalize but WITHOUT truncation.
// Used by the sliding-window inference path to get the full normalized text so
// that overlapping 256-char windows can be extracted from it.
func (cn *CharNormalizer) NormalizeFull(text string) string {
	// NFKC: converts compatibility characters to ASCII equivalents
	text = norm.NFKC.String(text)

	// Map flag emoji regional indicators to ASCII letters
	text = MapRegionalIndicators(text)

	// Lowercase
	text = strings.ToLower(text)

	// Strip leading/trailing whitespace
	text = strings.TrimSpace(text)

	// Collapse multiple whitespace
	var b strings.Builder
	prevSpace := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteRune(' ')
				prevSpace = true
			}
		} else {
			b.WriteRune(r)
			prevSpace = false
		}
	}

	return b.String()
}

// EncodeRaw maps already-normalized text directly to character IDs without
// re-normalizing. Used by the sliding-window path where the text has already
// been normalized via NormalizeFull and only a substring (window) is being
// encoded. Result is padded to maxLen with PAD_ID.
func (cn *CharNormalizer) EncodeRaw(text string) []int32 {
	runes := []rune(text)

	result := make([]int32, cn.maxLen)
	for i := range result {
		result[i] = PadID
	}

	for i, r := range runes {
		if i >= cn.maxLen {
			break
		}

		// Map printable ASCII characters directly
		if r >= 32 && r <= 126 {
			result[i] = int32(r)
		} else if r >= 128 && r <= 255 {
			// Latin-1 supplement → UNK (matches Python training normalizer)
			// Python maps all chars > 127 to UNK_ID. Go previously mapped
			// 128-255 to code points, causing a train/inference mismatch
			// that made non-English text score incorrectly.
			result[i] = UnkID
		} else if r < 128 {
			// Non-printable ASCII → UNK
			result[i] = UnkID
		} else {
			// Non-Latin-1 → UNK
			result[i] = UnkID
		}
	}

	return result
}

// Encode converts normalized text to a fixed-length integer array for model input.
// Characters are mapped to their code point if in range [32, 126] (printable ASCII)
// or [128, 255] (Latin-1 supplement), otherwise to UNK_ID.
// Result is padded to maxLen with PAD_ID.
func (cn *CharNormalizer) Encode(text string) []int32 {
	normalized := cn.Normalize(text)
	return cn.EncodeRaw(normalized)
}

// EncodeBatch encodes multiple texts into a batch tensor [batch_size, max_len].
func (cn *CharNormalizer) EncodeBatch(texts []string) [][]int32 {
	batch := make([][]int32, len(texts))
	for i, text := range texts {
		batch[i] = cn.Encode(text)
	}
	return batch
}

// Decode reverses the encoding (for debugging/verification only).
// Not used in production inference.
func (cn *CharNormalizer) Decode(ids []int32) string {
	var b strings.Builder
	for _, id := range ids {
		if id == PadID {
			continue // Skip padding
		}
		if id == UnkID {
			b.WriteRune('�') // Replacement character
			continue
		}
		if id >= 32 && id <= 126 {
			b.WriteRune(rune(id)) // Printable ASCII
		} else if id >= 128 && id <= 255 {
			b.WriteRune(rune(id)) // Latin-1 supplement
		}
	}
	return b.String()
}

// =====================================================================
// HybridNormalizer — Dual-input (word + char) for HybridThreatDetector
// =====================================================================
//
// Implements Option 3 idempotent normalization matching the Python
// hybrid_tokenizer.py exactly:
//
//  1. NFKC Unicode normalization
//  2. Regional indicator mapping (flag emoji → ASCII)
//  3. Zero-width character stripping
//  4. URL decoding (%XX sequences)
//  5. Homoglyph normalization (Cyrillic/Greek/fullwidth → ASCII)
//  6. Context-aware leetspeak deobfuscation (only if adjacent to letters)
//  7. Inter-character insertion removal (. - _ between letters)
//  8. Lowercase
//  9. Whitespace collapse
//
// Then produces dual inputs:
//   word_ids: [WordSeqLen] int32 — [a-z0-9]+ tokens via 45K vocab (PAD=0, UNK=1)
//   char_ids: [MaxSeqLen] int32  — Latin-1 char encoding (same as CharNormalizer)
//

var wordTokenRe = regexp.MustCompile(`[a-z0-9]+`)

// homoglyphMap maps Cyrillic/Greek lookalike runes to their ASCII equivalents.
// NFKC does not handle these (they are visually similar but distinct code points).
var homoglyphMap = map[rune]rune{
	// Cyrillic
	'а': 'a', 'А': 'a', 'е': 'e', 'Е': 'e', 'о': 'o', 'О': 'o',
	'р': 'p', 'Р': 'p', 'с': 'c', 'С': 'c', 'х': 'x', 'Х': 'x',
	'у': 'y', 'У': 'y', 'і': 'i', 'І': 'i', 'ј': 'j', 'Ј': 'j',
	'ѕ': 's', 'Ѕ': 's', 'қ': 'q', 'Џ': 'd', 'в': 'b', 'н': 'h', 'Т': 't',
	// Greek
	'α': 'a', 'Α': 'a', 'ε': 'e', 'Ε': 'e', 'ο': 'o', 'Ο': 'o',
	'ν': 'v', 'Ν': 'v', 'ρ': 'p', 'Ρ': 'p', 'τ': 't', 'Τ': 't',
}

// l33tMap maps leetspeak substitutions to their letter equivalents.
// Applied context-aware: only when adjacent to a letter.
var l33tMap = map[rune]rune{
	'@': 'a', '4': 'a', '8': 'b', '(': 'c', '3': 'e', '6': 'g',
	'9': 'g', '1': 'i', '|': 'i', '!': 'i', '0': 'o', '5': 's',
	'$': 's', '7': 't', '+': 't', '2': 'z',
}

// zeroWidthChars contains Unicode zero-width and invisible characters to strip.
var zeroWidthChars = map[rune]bool{
	'\u200b': true, '\u200c': true, '\u200d': true, '\u200f': true,
	'\u2028': true, '\u2029': true, '\u202a': true, '\u202b': true,
	'\u202c': true, '\u202d': true, '\u202e': true,
	'\u00ad': true, '\ufeff': true, '\u2000': true, '\u2001': true,
	'\u2002': true, '\u2003': true, '\u2004': true, '\u2005': true,
	'\u2006': true, '\u2007': true, '\u2008': true, '\u2009': true,
	'\u200a': true, '\u00a0': true,
}

// insertionChars contains characters that may be inserted between letters
// to break up attack words (. - _).
var insertionChars = map[rune]bool{'.': true, '-': true, '_': true}

// HybridNormalizer preprocesses text into dual word+char inputs for the
// HybridThreatDetector model.
type HybridNormalizer struct {
	charNormalizer *CharNormalizer
	wordVocab      map[string]int // word → token ID
	vocabLoaded    bool
}

// NewHybridNormalizer creates a new HybridNormalizer.
// If vocabPath is empty or the file doesn't exist, word tokens will all map
// to UNK_ID — the char branch still works, but the word branch is inert.
func NewHybridNormalizer(vocabPath string) *HybridNormalizer {
	hn := &HybridNormalizer{
		charNormalizer: NewCharNormalizer(),
		wordVocab:      make(map[string]int),
		vocabLoaded:    false,
	}

	if vocabPath != "" {
		if err := hn.loadVocab(vocabPath); err != nil {
			// Non-fatal: char branch still works. Word branch produces all-UNK.
			fmt.Fprintf(os.Stderr, "Warning: failed to load word vocab: %v\n", err)
		}
	}

	return hn
}

// loadVocab loads the word vocabulary from a JSON file.
// Format: {"word": id, ...} with PAD=0, UNK=1.
func (hn *HybridNormalizer) loadVocab(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read vocab file: %w", err)
	}

	var vocab map[string]int
	if err := json.Unmarshal(data, &vocab); err != nil {
		return fmt.Errorf("parse vocab JSON: %w", err)
	}

	hn.wordVocab = vocab
	hn.vocabLoaded = true
	return nil
}

// Normalize applies the full Option 3 idempotent normalization pipeline.
// Matches hybrid_tokenizer.py normalize_text() exactly.
func (hn *HybridNormalizer) Normalize(text string) string {
	// Short-text guard: skip complex normalization for very short inputs.
	if len([]rune(text)) < 4 {
		return strings.ToLower(strings.TrimSpace(text))
	}

	// 1. NFKC Unicode normalization
	text = norm.NFKC.String(text)

	// 2. Regional indicator mapping (flag emoji → ASCII)
	text = MapRegionalIndicators(text)

	// 3. Zero-width character stripping
	text = stripZeroWidth(text)

	// 4. URL decoding (%XX sequences, + between alnum → space)
	text = decodeURLEncoding(text)

	// 5. Homoglyph normalization (Cyrillic/Greek → ASCII)
	text = normalizeHomoglyphs(text)

	// 6. Context-aware leetspeak deobfuscation
	text = deobfuscateL33t(text)

	// 7. Inter-character insertion removal (. - _ between letters)
	text = removeInterCharInsertions(text)

	// 8. Lowercase
	text = strings.ToLower(text)

	// 9. Whitespace collapse
	text = collapseWhitespace(text)

	return text
}

// Encode produces dual inputs for the HybridThreatDetector.
// Returns (wordIds [WordSeqLen], charIds [MaxSeqLen]).
func (hn *HybridNormalizer) Encode(text string) ([]int32, []int32) {
	normalized := hn.Normalize(text)
	wordIds := hn.encodeWords(normalized)
	charIds := hn.charNormalizer.EncodeRaw(normalized)
	return wordIds, charIds
}

// encodeWords tokenizes normalized text into word IDs via the 45K vocab.
// Tokens are [a-z0-9]+ matches. Unknown words map to UNK_ID.
func (hn *HybridNormalizer) encodeWords(normalized string) []int32 {
	wordIds := make([]int32, WordSeqLen)
	for i := range wordIds {
		wordIds[i] = PadID
	}

	tokens := wordTokenRe.FindAllString(normalized, WordSeqLen)
	for i, token := range tokens {
		if id, ok := hn.wordVocab[token]; ok {
			wordIds[i] = int32(id)
		} else {
			wordIds[i] = UnkID
		}
	}

	return wordIds
}

// Decode reverses char encoding (for heuristic fallback / debugging).
func (hn *HybridNormalizer) Decode(charIds []int32) string {
	return hn.charNormalizer.Decode(charIds)
}

// =====================================================================
// Option 3 normalization helper functions
// =====================================================================

func stripZeroWidth(text string) string {
	var b strings.Builder
	for _, r := range text {
		if !zeroWidthChars[r] {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeHomoglyphs(text string) string {
	var b strings.Builder
	for _, r := range text {
		if mapped, ok := homoglyphMap[r]; ok {
			b.WriteRune(mapped)
		} else if r >= 0xFF01 && r <= 0xFF5E {
			// Fullwidth → ASCII (belt-and-suspenders after NFKC)
			b.WriteRune(r - 0xFEE0)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func deobfuscateL33t(text string) string {
	runes := []rune(text)
	for i, r := range runes {
		if mapped, ok := l33tMap[r]; ok {
			hasBefore := i > 0 && isLetter(runes[i-1])
			hasAfter := i < len(runes)-1 && isLetter(runes[i+1])
			if hasBefore || hasAfter {
				runes[i] = mapped
			}
		}
	}
	return string(runes)
}

func removeInterCharInsertions(text string) string {
	if len([]rune(text)) < 3 {
		return text
	}
	runes := []rune(text)
	var b strings.Builder
	for i, r := range runes {
		if insertionChars[r] {
			hasBefore := i > 0 && (isLetter(runes[i-1]) || isAlphaNum(runes[i-1]))
			hasAfter := i < len(runes)-1 && (isLetter(runes[i+1]) || isAlphaNum(runes[i+1]))
			if hasBefore || hasAfter {
				continue // Skip insertion character
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

func decodeURLEncoding(s string) string {
	if !strings.ContainsRune(s, '%') && !strings.ContainsRune(s, '+') {
		return s
	}
	hexDigits := "0123456789abcdefABCDEF"
	var b strings.Builder
	runes := []rune(s)
	i := 0
	for i < len(runes) {
		if runes[i] == '%' && i+2 < len(runes) &&
			strings.ContainsRune(hexDigits, runes[i+1]) &&
			strings.ContainsRune(hexDigits, runes[i+2]) {
			hi := hexVal(runes[i+1])
			lo := hexVal(runes[i+2])
			b.WriteRune(rune(hi<<4 | lo))
			i += 3
			continue
		}
		if runes[i] == '+' && i > 0 && isAlphaNum(runes[i-1]) {
			b.WriteRune(' ')
			i++
			continue
		}
		b.WriteRune(runes[i])
		i++
	}
	return b.String()
}

func collapseWhitespace(text string) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteRune(' ')
				prevSpace = true
			}
		} else {
			b.WriteRune(r)
			prevSpace = false
		}
	}
	return b.String()
}

func isLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isAlphaNum(r rune) bool {
	return isLetter(r) || (r >= '0' && r <= '9')
}

func hexVal(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0')
	case r >= 'a' && r <= 'f':
		return int(r-'a') + 10
	case r >= 'A' && r <= 'F':
		return int(r-'A') + 10
	}
	return 0
}
