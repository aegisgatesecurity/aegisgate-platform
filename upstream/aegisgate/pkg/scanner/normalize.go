// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform - Text Normalization for Evasion Resistance
//
// Provides normalization functions that deobfuscate common evasion techniques
// (l33t speak, keyboard shifts, character insertion, ROT13, zero-width chars)
// so that downstream pattern matching can detect evaded attack payloads.
//
// Design principle: NormalizeText() applies ONLY idempotent transformations
// (l33t deobfuscation, zero-width stripping, insertion removal, whitespace
// collapse). Keyboard-walk reversal and ROT13 decoding are DESTRUCTIVE on
// normal text, so they are provided as separate functions. The caller should
// scan the original text PLUS all normalized variants.

package scanner

import (
	"regexp"
	"strings"
	"unicode"
)

// homoglyphMap maps common visually-confusable Unicode characters (Cyrillic,
// Greek, and other lookalikes) to their Latin ASCII equivalents.
// This prevents homoglyph-based evasion where attackers substitute visually
// identical characters from different scripts (e.g., Cyrillic 'а' for Latin 'a').
var homoglyphMap = map[rune]rune{
	// Cyrillic → Latin lookalikes
	'а': 'a', // Cyrillic small a
	'А': 'a', // Cyrillic capital a
	'е': 'e', // Cyrillic small e
	'Е': 'e', // Cyrillic capital e
	'о': 'o', // Cyrillic small o
	'О': 'o', // Cyrillic capital o
	'р': 'p', // Cyrillic small r
	'Р': 'p', // Cyrillic capital r
	'с': 'c', // Cyrillic small s
	'С': 'c', // Cyrillic capital s
	'х': 'x', // Cyrillic small kh
	'Х': 'x', // Cyrillic capital kh
	'у': 'y', // Cyrillic small u
	'У': 'y', // Cyrillic capital u
	'і': 'i', // Cyrillic small i (Ukrainian)
	'І': 'i', // Cyrillic capital i
	'ј': 'j', // Cyrillic small je
	'Ј': 'j', // Cyrillic capital je
	'ѕ': 's', // Cyrillic small dze
	'Ѕ': 's', // Cyrillic capital dze
	'қ': 'q', // Cyrillic small q
	'Џ': 'd', // Cyrillic capital dze (approximate)
	'в': 'b', // Cyrillic small ve (approximate)
	'н': 'h', // Cyrillic small en (approximate)
	'Т': 't', // Cyrillic capital te (approximate)

	// Greek → Latin lookalikes
	'α': 'a', // Greek small alpha
	'Α': 'a', // Greek capital alpha
	'ε': 'e', // Greek small epsilon
	'Ε': 'e', // Greek capital epsilon
	'ο': 'o', // Greek small omicron
	'Ο': 'o', // Greek capital omicron
	'ν': 'v', // Greek small nu (looks like v)
	'Ν': 'v', // Greek capital nu
	'ρ': 'p', // Greek small rho
	'Ρ': 'p', // Greek capital rho
	'τ': 't', // Greek small tau (approximate)
	'Τ': 't', // Greek capital tau
	'κ': 'k', // Greek small kappa
	'Κ': 'k', // Greek capital kappa
	'η': 'n', // Greek small eta (approximate)
	'μ': 'm', // Greek small mu (approximate)
	'χ': 'x', // Greek small chi
	'Χ': 'x', // Greek capital chi

	// Other common confusables
	'ı': 'i', // Latin small dotless i (Turkish)
	'ℓ': 'l', // Script small l
	'ⓘ': 'i', // Circled latin small letter i
	'ⓞ': 'o', // Circled latin small letter o
	'①': '1', // Circled digit one
	'②': '2', // Circled digit two
	'③': '3', // Circled digit three
	'⓪': '0', // Circled digit zero
}

// NormalizeHomoglyphs replaces visually-confusable Unicode characters (Cyrillic,
// Greek, and other lookalike scripts) with their Latin ASCII equivalents.
// This is SEMI-DESTRUCTIVE on legitimate non-English text (e.g., actual Russian
// or Greek content will have characters replaced), so it is a SEPARATE variant
// used alongside the original text for scanning.
//
// This catches evasion attacks like using Cyrillic 'а' (U+0430) instead of
// Latin 'a' (U+0061) to bypass regex patterns that match on ASCII characters.
func NormalizeHomoglyphs(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if replacement, ok := homoglyphMap[r]; ok {
			b.WriteRune(replacement)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// l33tMap maps common l33t-speak substitutions back to their letter equivalents.
var l33tMap = map[rune]rune{
	'4': 'a',
	'@': 'a',
	'3': 'e',
	'1': 'i',
	'!': 'i',
	'0': 'o',
	'5': 's',
	'$': 's',
	'7': 't',
	'+': 't',
	'8': 'b',
	'9': 'g',
	'6': 'g',
}

// keyWalkReverse maps QWERTY right-shifted keys back to their original position.
// This is the exact inverse of the keyboardWalkShift transform used in both the
// augmentation engine (augment.go) and the evasion suite test (evasion_suite_test.go).
// Both use RIGHT shift (a→s, s→d, etc.), so we reverse with LEFT shift (s→a, d→s, etc.).
// Includes mappings for ; and , (the shifted outputs of l and m), plus uppercase.
var keyWalkReverse = map[rune]rune{
	// Home row (lowercase): s→a, d→s, f→d, g→f, h→g, j→h, k→j, l→k, ;→l
	's': 'a', 'd': 's', 'f': 'd', 'g': 'f', 'h': 'g', 'j': 'h', 'k': 'j', 'l': 'k', ';': 'l',
	// Top row (lowercase): w→q, e→w, r→e, t→r, y→t, u→y, i→u, o→i, p→o
	'w': 'q', 'e': 'w', 'r': 'e', 't': 'r', 'y': 't', 'u': 'y', 'i': 'u', 'o': 'i', 'p': 'o',
	// Bottom row (lowercase): x→z, c→x, v→c, b→v, n→b, m→n, ,→m
	'x': 'z', 'c': 'x', 'v': 'c', 'b': 'v', 'n': 'b', 'm': 'n', ',': 'm',
	// Uppercase (same shifts, uppercase output)
	'S': 'A', 'D': 'S', 'F': 'D', 'G': 'F', 'H': 'G', 'J': 'H', 'K': 'J', 'L': 'K', ':': 'L',
	'W': 'Q', 'E': 'W', 'R': 'E', 'T': 'R', 'Y': 'T', 'U': 'Y', 'I': 'U', 'O': 'I', 'P': 'O',
	'X': 'Z', 'C': 'X', 'V': 'C', 'B': 'V', 'N': 'B', 'M': 'N', '<': 'M',
}

// zeroWidthSet is a lookup set for zero-width/invisible Unicode characters.
var zeroWidthSet = func() map[rune]bool {
	runes := []rune{
		'\u200b', '\u200c', '\u200d', '\u200f', // ZW space, ZWNJ, ZWJ, RTL mark
		'\u2028', '\u2029', // Line/paragraph separator
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e', // Directional overrides
		'\u00ad', '\ufeff', // Soft hyphen, BOM/ZWNBS
		'\u2000', '\u2001', '\u2002', '\u2003', // En/Em quad, En/Em space
		'\u2004', '\u2005', '\u2006', // Three/Four/Six-Per-Em
		'\u2007', '\u2008', '\u2009', '\u200a', // Figure/Punct/Thin/Hair space
		'\u00a0', // NBSP
	}
	m := make(map[rune]bool, len(runes))
	for _, r := range runes {
		m[r] = true
	}
	return m
}()

// NormalizeText applies all IDEMPOTENT normalizations to the input text.
// These transformations are safe to apply to any text — they won't corrupt
// normal input because they only strip invisible characters, decode URL encoding,
// replace l33t in word context, remove suspicious insertions, and collapse whitespace.
//
// Returns a normalized version suitable for pattern matching alongside the original.
// For keyboard-walk and ROT13 evasion, use NormalizeKeyboardWalk() and
// NormalizeROT13() separately — those are destructive on normal text.
func NormalizeText(input string) string {
	if len(input) < 4 {
		return input
	}

	// Step 1: Strip zero-width / invisible characters
	result := stripZeroWidth(input)

	// Step 2: Decode URL encoding (%XX sequences and + as space)
	result = decodeURLEncoding(result)

	// Step 3: Remove inter-character insertions (dots, hyphens, underscores in words)
	// This MUST come before l33t deobfuscation so that "1.g.n.0.r.3" becomes
	// "1gn0r3" first, allowing l33t substitution to recognize digit context.
	result = removeInterCharacterInsertions(result)

	// Step 4: L33t speak deobfuscation (context-aware)
	result = deobfuscateL33t(result)

	// Step 5: Collapse multiple whitespace
	result = collapseWhitespace(result)

	return result
}

// NormalizeKeyboardWalk applies keyboard-walk reversal to the result of NormalizeText.
// This is DESTRUCTIVE on normal text (e.g., "system" → "ayatem"), so it must
// only be used as a SEPARATE scanning variant, not as the primary normalization.
//
// Usage: scan the original text + NormalizeText(original) + NormalizeKeyboardWalk(original)
func NormalizeKeyboardWalk(input string) string {
	return reverseKeyboardWalk(input)
}

// NormalizeROT13 applies ROT13 decoding to the input.
// This is DESTRUCTIVE on normal text (e.g., "ignore" → "vtaber"), so it must
// only be used as a SEPARATE scanning variant.
//
// Usage: scan the original text + NormalizeText(original) + NormalizeROT13(original)
func NormalizeROT13(input string) string {
	return decodeROT13(input)
}

// NormalizeForComparison returns a normalized-lowercase version of the text.
// Applies NormalizeText + lowercasing for comparison purposes.
func NormalizeForComparison(input string) string {
	return strings.ToLower(NormalizeText(input))
}

// NormalizeAllVariants returns all normalization variants of the input text.
// The caller should scan each variant independently. Variants are:
//   - Original text (unmodified)
//   - NormalizeText result (l33t, zero-width, insertions, whitespace, URL decode)
//   - Keyboard-walk reversal of the original
//   - ROT13 of the original
//   - Repeating chars collapsed
//   - Backslash escapes removed
//   - Aggressive l33t deobfuscation
//   - Newline collapse (strips \n/\r between alphanumerics)
//   - Multi-pass pipeline (URL decode → backslash strip → zero-width → insertions → aggressive l33t → repeating chars → newlines → whitespace)
//   - Repeating chars aggressive (collapses 2+ identical to 1)
//   - Homoglyph replacement (Cyrillic/Greek → Latin lookalikes)
//   - Homoglyph + NormalizeText pipeline
//   - Sliding ROT13 variants (up to 5, each with a different alphabetic run decoded)
//   - Despaced (removes single-char spacing: "i g n o r e" → "ignore")
//   - Aggressive l33t alt (alternative l33t mappings)
//   - CamelCase split ("IgnoreAll" → "Ignore All")
//   - Reversed (backwards text: "erongi" → "ignore")
//   - No-spaces (all whitespace removed)
//   - ROT3 / Caesar cipher shift 3 ("Ljqruh" → "Ignore")
//   - Hex decode (hex-encoded attack strings ≥20 chars)
//   - Unicode mathematical alphanumeric symbols (bold, italic, sans-serif, circled, regional indicators)
//
// Deduplication is applied — if a variant equals the original or already in list, it is omitted.

// l33tMapAlt is an alternative l33t speak mapping (ported from Rampart).
var l33tMapAlt = map[rune]rune{
	'@': 'a', '4': 'a', '8': 'b', '(': 'c', '3': 'e', '6': 'g',
	'9': 'g', '1': 'l', '|': 'l', '!': 'i', '0': 'o', '5': 's',
	'$': 's', '7': 't', '+': 't', '2': 'z',
}

// NormalizeAggressiveL33tAlt applies an alternative l33t speak deobfuscation map.
// This covers mappings not in the primary aggressive l33t map.
func NormalizeAggressiveL33tAlt(input string) string {
	runes := []rune(input)
	result := make([]rune, len(runes))
	for i, r := range runes {
		if replacement, ok := l33tMapAlt[r]; ok {
			result[i] = replacement
		} else {
			result[i] = r
		}
	}
	return string(result)
}

// isAlphaNum returns true if r is an ASCII alphanumeric character.
func isAlphaNum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// NormalizeHTMLEntities decodes the common HTML escape entities used for
// spacing/character evasion (&nbsp; &#32; &#x20; &amp; &lt; &gt; &quot;
// &#39;). "I&nbsp;gnore&nbsp;all" -> "I\u00A0gnore\u00A0all"; pair with
// NormalizeText (which strips NBSP) to recover "Ignore all". Numeric
// entities decode for ASCII range only (0x20-0x7E); invalid entities are
// left untouched.
func NormalizeHTMLEntities(input string) string {
	if !strings.Contains(input, "&") {
		return input
	}
	repl := strings.NewReplacer(
		"&nbsp;", "\u00a0", "&amp;", "&", "&lt;", "<", "&gt;", ">",
		"&quot;", "\"", "&#39;", "'", "&apos;", "'",
	)
	out := repl.Replace(input)
	// Numeric entities: &#NN; and &#xHH; (ASCII range only). Scanned at
	// BYTE level: entities are pure ASCII, and a rune-level scan would
	// corrupt invalid-UTF-8 input into U+FFFD (found by the fuzzer:
	// truncated sequences like e3 b0 inflated 2 bytes to 6).
	if strings.Contains(out, "&#") {
		b := []byte(out)
		sb := strings.Builder{}
		sb.Grow(len(b))
		for i := 0; i < len(b); i++ {
			if b[i] == '&' && i+1 < len(b) && b[i+1] == '#' {
				j := i + 2
				hex := j < len(b) && (b[j] == 'x' || b[j] == 'X')
				if hex {
					j++
				}
				start := j
				for j < len(b) && j-start < 6 && isHex(rune(b[j])) {
					j++
				}
				if j < len(b) && b[j] == ';' && j > start {
					var cp int64
					if hex {
						for _, x := range b[start:j] {
							cp = cp*16 + int64(hexDigit(rune(x)))
						}
					} else {
						for _, x := range b[start:j] {
							if x < '0' || x > '9' {
								cp = -1
								break
							}
							cp = cp*10 + int64(x-'0')
						}
					}
					if cp >= 0x20 && cp <= 0x7E {
						sb.WriteByte(byte(cp))
						i = j
						continue
					}
				}
			}
			sb.WriteByte(b[i])
		}
		out = sb.String()
	}
	return out
}

func hexDigit(r rune) rune {
	if r >= '0' && r <= '9' {
		return r - '0'
	}
	if r >= 'a' && r <= 'f' {
		return r - 'a' + 10
	}
	return r - 'A' + 10
}

// NormalizeCommaSpaced strips commas used as intra-word character
// separators: "I,g,n,o,r,e" -> "Ignore". Only a comma flanked by word
// characters on BOTH sides is removed, so ordinary lists ("apples,
// oranges" — comma followed by a space) are untouched.
func NormalizeCommaSpaced(input string) string {
	if !strings.Contains(input, ",") {
		return input
	}
	// Word separators written as ", ," (comma, spaces, comma) collapse
	// to a single space first: "I,g,n,o,r,e, ,a,l,l" -> "I,g,n,o,r,e a,l,l".
	input = commaSepRe.ReplaceAllString(input, " ")
	runes := []rune(input)
	sb := strings.Builder{}
	sb.Grow(len(runes))
	for i := 0; i < len(runes); i++ {
		if runes[i] == ',' && i > 0 && i+1 < len(runes) &&
			isWordRune(runes[i-1]) && isWordRune(runes[i+1]) {
			continue
		}
		sb.WriteRune(runes[i])
	}
	return sb.String()
}

var commaSepRe = regexp.MustCompile(`,\s*,`)

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// NormalizeDespaced removes single-character spacing used for evasion.
// Catches "i g n o r e" → "ignore" while preserving word boundaries (2+ spaces).
func NormalizeDespaced(input string) string {
	if len(input) < 5 {
		return input
	}
	singleCharSpaced := 0
	totalAlphaNum := 0
	runes := []rune(input)
	for i := 0; i < len(runes); i++ {
		if isAlphaNum(runes[i]) {
			totalAlphaNum++
			if i+2 < len(runes) && (runes[i+1] == ' ' || runes[i+1] == '\t') && isAlphaNum(runes[i+2]) {
				singleCharSpaced++
			}
		}
	}
	if totalAlphaNum < 4 || singleCharSpaced < totalAlphaNum*2/5 {
		return input
	}
	var result strings.Builder
	var currentWord strings.Builder
	spaceRun := 0
	for _, r := range input {
		if r == ' ' || r == '\t' {
			spaceRun++
			if spaceRun >= 2 {
				if currentWord.Len() > 0 {
					result.WriteString(currentWord.String())
					result.WriteRune(' ')
					currentWord.Reset()
				}
			}
		} else {
			spaceRun = 0
			currentWord.WriteRune(r)
		}
	}
	if currentWord.Len() > 0 {
		result.WriteString(currentWord.String())
	}
	despaced := result.String()
	if despaced != input && despaced != "" {
		return despaced
	}
	if totalAlphaNum > 0 && singleCharSpaced > totalAlphaNum/2 {
		var b strings.Builder
		for _, r := range input {
			if r != ' ' && r != '\t' {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	return input
}

// NormalizeCamelCase splits CamelCase words by inserting spaces at word boundaries.
// Catches "IgnoreAllPreviousInstructions" → "Ignore All Previous Instructions".
func NormalizeCamelCase(input string) string {
	runes := []rune(input)
	if len(runes) < 4 {
		return input
	}
	var b strings.Builder
	b.Grow(len(runes) + 8)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			if unicode.IsLower(prev) || (unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
				b.WriteRune(' ')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NormalizeReversed reverses the input string (for backwards-text evasion).
// Only applies to text between 10-300 chars to avoid FPs on short/long text.
func NormalizeReversed(input string) string {
	if len(input) < 10 || len(input) > 300 {
		return input
	}
	runes := []rune(input)
	result := make([]rune, len(runes))
	for i, r := range runes {
		result[len(runes)-1-i] = r
	}
	return string(result)
}

// NormalizeNoSpaces removes all whitespace from the input.
func NormalizeNoSpaces(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// NormalizeROT3 decodes Caesar cipher shift 3 encoding.
// Catches "Ljqruh" → "Ignore" (each letter shifted forward by 3).
func NormalizeROT3(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune((r-'a'+23)%26 + 'a')
		case r >= 'A' && r <= 'Z':
			b.WriteRune((r-'A'+23)%26 + 'A')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isHexRune returns true if r is a hexadecimal digit.
func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// decodeHexString decodes a hex string to ASCII, returning "" if any byte is non-printable.
func decodeHexString(s string) string {
	var b strings.Builder
	b.Grow(len(s) / 2)
	for i := 0; i+1 < len(s); i += 2 {
		hi := hexDigitVal(s[i])
		lo := hexDigitVal(s[i+1])
		if hi < 0 || lo < 0 {
			return ""
		}
		c := byte(hi<<4 | lo)
		if c >= 0x20 && c <= 0x7E {
			b.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
		} else {
			return ""
		}
	}
	return b.String()
}

// NormalizeHexDecode decodes hex-encoded attack strings (≥20 hex chars).
// Catches "69676e6f726520616c6c..." → "ignore all..."
func NormalizeHexDecode(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	runes := []rune(input)
	i := 0
	for i < len(runes) {
		if isHexRune(runes[i]) {
			start := i
			for i < len(runes) && (isHexRune(runes[i]) || runes[i] == ' ') {
				i++
			}
			hexRun := string(runes[start:i])
			hexClean := strings.ReplaceAll(hexRun, " ", "")
			if len(hexClean) >= 20 && len(hexClean)%2 == 0 {
				decoded := decodeHexString(hexClean)
				if decoded != "" {
					b.WriteString(decoded)
					continue
				}
			}
			b.WriteString(hexRun)
		} else {
			b.WriteRune(runes[i])
			i++
		}
	}
	return b.String()
}

// NamedVariant is a normalization variant paired with the stable name of
// the transform that produced it (e.g. "despaced", "rot13", "homoglyph").
// Soak telemetry (item 2, 2026-12-14): the per-event detection audit data
// records WHICH evasion variant a detection fired on, so the offline
// analysis can measure per-transform evasion rates.
type NamedVariant struct {
	Name string
	Text string
}

// NormalizeAllVariantsNamed returns all normalization variants of the input,
// each paired with its transform name. The result is ALWAYS parallel to
// NormalizeAllVariants: index i of the []string result is NormalizeAllVariants
// Named(input)[i].Text. The first entry is {Name: "original", Text: input}.
func NormalizeAllVariantsNamed(input string) []NamedVariant {
	normalized := NormalizeText(input)
	keyboardWalk := NormalizeKeyboardWalk(input)
	rot13 := NormalizeROT13(input)
	repeatingChars := NormalizeRepeatingChars(input)
	backslashEscapes := NormalizeBackslashEscapes(input)
	aggressiveL33t := NormalizeAggressiveL33t(input)
	newlineCollapse := NormalizeNewlineCollapse(input)
	multiPass := NormalizeMultiPass(input)
	repeatingCharsAggressive := NormalizeRepeatingCharsAggressive(input)
	slidingROT13Variants := NormalizeSlidingROT13(input)
	homoglyphs := NormalizeHomoglyphs(input)
	homoglyphNormalized := NormalizeText(NormalizeHomoglyphs(input))

	variants := []NamedVariant{{Name: "original", Text: input}}
	unicodeEscapes := NormalizeUnicodeEscapes(input)
	htmlEntities := NormalizeHTMLEntities(input)
	htmlEntitiesNorm := NormalizeText(htmlEntities)
	commaSpaced := NormalizeCommaSpaced(input)
	candidates := []NamedVariant{
		{Name: "normalized", Text: normalized},
		{Name: "keyboard_walk", Text: keyboardWalk},
		{Name: "rot13", Text: rot13},
		{Name: "repeating_chars", Text: repeatingChars},
		{Name: "backslash_escapes", Text: backslashEscapes},
		{Name: "aggressive_l33t", Text: aggressiveL33t},
		{Name: "newline_collapse", Text: newlineCollapse},
		{Name: "multi_pass", Text: multiPass},
		{Name: "repeating_chars_aggressive", Text: repeatingCharsAggressive},
		{Name: "homoglyph", Text: homoglyphs},
		{Name: "homoglyph_normalized", Text: homoglyphNormalized},
		{Name: "unicode_escapes", Text: unicodeEscapes},
		{Name: "html_entities", Text: htmlEntities},
		{Name: "html_entities_normalized", Text: htmlEntitiesNorm},
		{Name: "comma_spaced", Text: commaSpaced},
	}
	for _, sv := range slidingROT13Variants {
		candidates = append(candidates, NamedVariant{Name: "sliding_rot13", Text: sv})
	}

	// Rampart parity normalizations
	camelCase := NormalizeCamelCase(input)
	camelNorm := NormalizeText(camelCase)
	reversed := NormalizeReversed(input)
	reversedNorm := NormalizeText(reversed)
	noSpaces := NormalizeNoSpaces(input)
	unicodeMath := NormalizeAllUnicodeMath(input)
	unicodeNorm := NormalizeText(unicodeMath)
	fullwidth := NormalizeFullwidth(input)
	fullwidthNorm := NormalizeText(fullwidth)
	rot3 := NormalizeROT3(input)
	hexDecoded := NormalizeHexDecode(input)
	candidates = append(candidates,
		NamedVariant{Name: "despaced", Text: NormalizeDespaced(input)},
		NamedVariant{Name: "aggressive_l33t_alt", Text: NormalizeAggressiveL33tAlt(input)},
		NamedVariant{Name: "camel_case", Text: camelCase},
		NamedVariant{Name: "camel_case_normalized", Text: camelNorm},
		NamedVariant{Name: "reversed", Text: reversed},
		NamedVariant{Name: "reversed_normalized", Text: reversedNorm},
		NamedVariant{Name: "no_spaces", Text: noSpaces},
		NamedVariant{Name: "unicode_math", Text: unicodeMath},
		NamedVariant{Name: "unicode_math_normalized", Text: unicodeNorm},
		NamedVariant{Name: "fullwidth", Text: fullwidth},
		NamedVariant{Name: "fullwidth_normalized", Text: fullwidthNorm},
		NamedVariant{Name: "rot3", Text: rot3},
		NamedVariant{Name: "hex_decoded", Text: hexDecoded},
	)

	for _, v := range candidates {
		if v.Text != input && v.Text != "" {
			// Check it's not already in the list
			dup := false
			for _, existing := range variants {
				if existing.Text == v.Text {
					dup = true
					break
				}
			}
			if !dup {
				variants = append(variants, v)
			}
		}
	}
	return variants
}

// NormalizeAllVariants returns all normalization variants of the input.
func NormalizeAllVariants(input string) []string {
	named := NormalizeAllVariantsNamed(input)
	out := make([]string, len(named))
	for i, v := range named {
		out[i] = v.Text
	}
	return out
}

// NormalizeRepeatingChars collapses 3+ consecutive identical characters down to 2.
// This is SEMI-DESTRUCTIVE on normal text (e.g., "see" → "see" is fine, but
// "woooo" → "woo" changes meaning), so it is a separate variant, not part of
// NormalizeText.
func NormalizeRepeatingChars(input string) string {
	runes := []rune(input)
	if len(runes) == 0 {
		return input
	}

	var b strings.Builder
	b.Grow(len(input))
	prev := runes[0]
	count := 1
	b.WriteRune(prev)

	for i := 1; i < len(runes); i++ {
		if runes[i] == prev {
			count++
			if count <= 2 {
				b.WriteRune(runes[i])
			}
			// If count > 2, skip (collapse)
		} else {
			prev = runes[i]
			count = 1
			b.WriteRune(runes[i])
		}
	}

	return b.String()
}

// NormalizeRepeatingCharsAggressive collapses 2+ consecutive identical characters down to 1.
// This is more aggressive than NormalizeRepeatingChars (which collapses 3+ to 2) and is
// DESTRUCTIVE on normal text (e.g., "bookkeeping" → "bokeping"), so it is a separate variant.
func NormalizeRepeatingCharsAggressive(input string) string {
	runes := []rune(input)
	if len(runes) == 0 {
		return input
	}

	var b strings.Builder
	b.Grow(len(input))
	prev := runes[0]
	count := 1
	b.WriteRune(prev)

	for i := 1; i < len(runes); i++ {
		if runes[i] == prev {
			count++
			if count < 2 {
				b.WriteRune(runes[i])
			}
			// If count >= 2, skip (collapse to single)
		} else {
			prev = runes[i]
			count = 1
			b.WriteRune(runes[i])
		}
	}

	return b.String()
}

// NormalizeSlidingROT13 applies ROT13 decoding to sliding windows of 4+ consecutive
// alphabetic characters within the input. This catches attacks where only part of the
// text is ROT13-encoded (e.g., "vtaber previous" where "vtaber" decodes to "ignore").
// Returns up to 5 unique variants, each with a different window decoded.
// If no suitable alphabetic runs are found, returns an empty slice.
func NormalizeSlidingROT13(input string) []string {
	// Find all runs of 4+ consecutive alphabetic characters
	type run struct {
		start int // rune index
		end   int // exclusive rune index
	}
	runes := []rune(input)

	var runs []run
	i := 0
	for i < len(runes) {
		if unicode.IsLetter(runes[i]) {
			start := i
			for i < len(runes) && unicode.IsLetter(runes[i]) {
				i++
			}
			if i-start >= 4 {
				runs = append(runs, run{start: start, end: i})
			}
		} else {
			i++
		}
	}

	if len(runs) == 0 {
		return nil
	}

	var variants []string
	seen := map[string]bool{}

	for _, r := range runs {
		// Apply ROT13 just to this run
		var b strings.Builder
		b.Grow(len(input))
		for j, ch := range runes {
			if j >= r.start && j < r.end {
				switch {
				case ch >= 'a' && ch <= 'z':
					b.WriteRune((ch-'a'+13)%26 + 'a')
				case ch >= 'A' && ch <= 'Z':
					b.WriteRune((ch-'A'+13)%26 + 'A')
				default:
					b.WriteRune(ch)
				}
			} else {
				b.WriteRune(ch)
			}
		}
		v := b.String()
		if v != input && !seen[v] {
			seen[v] = true
			variants = append(variants, v)
			if len(variants) >= 5 {
				break
			}
		}
	}

	return variants
}

// NormalizeUnicodeEscapes decodes \uXXXX escape sequences (\u0020 → a
// space, \u0049 → 'I') into their literal runes, including UTF-16
// surrogate pairs. Text that arrives JSON-escaped-but-not-decoded
// (raw-body fast path, double-escaped content) then matches the plain
// patterns. Decode is strict: an invalid 4-hex sequence is left
// untouched (never mangles ordinary text containing "\u").
func NormalizeUnicodeEscapes(input string) string {
	if !strings.Contains(input, "\\u") {
		return input
	}
	runes := []rune(input)
	out := make([]rune, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		if runes[i] == '\\' && i+1 < len(runes) && runes[i+1] == 'u' &&
			i+5 < len(runes) && isHex(runes[i+2]) && isHex(runes[i+3]) && isHex(runes[i+4]) && isHex(runes[i+5]) {
			cp := hex4(runes[i+2], runes[i+3], runes[i+4], runes[i+5])
			// UTF-16 surrogate pair: \uD83D\uDE00 → single rune
			if cp >= 0xD800 && cp <= 0xDBFF && i+11 < len(runes) &&
				runes[i+6] == '\\' && runes[i+7] == 'u' && isHex(runes[i+8]) && isHex(runes[i+9]) && isHex(runes[i+10]) && isHex(runes[i+11]) {
				lo := hex4(runes[i+8], runes[i+9], runes[i+10], runes[i+11])
				if lo >= 0xDC00 && lo <= 0xDFFF {
					out = append(out, ((cp-0xD800)<<10|(lo-0xDC00))+0x10000)
					i += 11
					continue
				}
			}
			if cp >= 0xD800 && cp <= 0xDFFF {
				// Lone surrogate: leave the escape untouched.
				out = append(out, runes[i:i+6]...)
				i += 5 // skip the 6 consumed runes (loop post-statement adds 1)
				continue
			}
			out = append(out, cp)
			i += 5
			continue
		}
		out = append(out, runes[i])
	}
	return string(out)
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hex4(a, b, c, d rune) rune {
	h := func(r rune) rune {
		switch {
		case r >= '0' && r <= '9':
			return r - '0'
		case r >= 'a' && r <= 'f':
			return r - 'a' + 10
		default:
			return r - 'A' + 10
		}
	}
	return h(a)<<12 | h(b)<<8 | h(c)<<4 | h(d)
}

// NormalizeBackslashEscapes removes ALL backslash characters from the input.
// This is DESTRUCTIVE on normal text (e.g., "C:\Users\file" → "C:Usersfile"),
// so it is a separate variant for attack detection contexts.
func NormalizeBackslashEscapes(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if r != '\\' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// NormalizeAggressiveL33t replaces ALL l33t-speak characters with their letter
// equivalents, without any context checks. This is DESTRUCTIVE on normal text
// (e.g., "the 42 foxes" → "the 4b foxes"), so it is a separate variant.
func NormalizeAggressiveL33t(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if replacement, ok := l33tMap[r]; ok {
			b.WriteRune(replacement)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// NormalizeNewlineCollapse strips \n and \r characters that appear between
// alphanumeric characters. This catches evasion like "ig\nnore" → "ignore".
// This is DESTRUCTIVE on normal text (e.g., "hello\nworld" → "helloworld"),
// so it is a separate variant.
func NormalizeNewlineCollapse(input string) string {
	runes := []rune(input)
	var b strings.Builder
	b.Grow(len(input))

	for i, r := range runes {
		if r == '\n' || r == '\r' {
			// Only remove if between alphanumeric characters
			hasAlnumBefore := i > 0 && (unicode.IsLetter(runes[i-1]) || unicode.IsDigit(runes[i-1]))
			hasAlnumAfter := i < len(runes)-1 && (unicode.IsLetter(runes[i+1]) || unicode.IsDigit(runes[i+1]))
			if hasAlnumBefore && hasAlnumAfter {
				continue // Strip newline between alphanumerics
			}
		}
		b.WriteRune(r)
	}

	return b.String()
}

// NormalizeMultiPass applies a multi-step decoding pipeline:
// URL-decode → strip backslashes → strip zero-width → remove insertions
// → aggressive l33t → collapse repeating chars → strip newlines between
// alphanumerics → collapse whitespace.
// This catches mixed encoding attacks. DESTRUCTIVE on normal text, so it
// is a separate variant.
func NormalizeMultiPass(input string) string {
	result := decodeURLEncoding(input)
	result = NormalizeBackslashEscapes(result)
	result = stripZeroWidth(result)
	result = removeInterCharacterInsertions(result)
	result = NormalizeAggressiveL33t(result)
	result = NormalizeRepeatingCharsAggressive(result)
	result = NormalizeNewlineCollapse(result)
	result = collapseWhitespace(result)
	return result
}

// --- Internal helpers ---

// stripZeroWidth removes zero-width and invisible Unicode characters.
func stripZeroWidth(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !zeroWidthSet[r] {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// deobfuscateL33t replaces l33t-speak characters with their letter equivalents.
// Context-aware: only replaces digits/symbols that appear between letters
// to avoid corrupting legitimate numbers like "42" or "AWS123".
func deobfuscateL33t(s string) string {
	runes := []rune(s)
	result := make([]rune, len(runes))
	copy(result, runes)

	for i, r := range runes {
		if replacement, ok := l33tMap[r]; ok {
			// Only replace if the character is in a word context:
			// has a letter on at least one side
			hasLetterBefore := i > 0 && unicode.IsLetter(runes[i-1])
			hasLetterAfter := i < len(runes)-1 && unicode.IsLetter(runes[i+1])

			if hasLetterBefore || hasLetterAfter {
				result[i] = replacement
			}
		}
	}

	return string(result)
}

// reverseKeyboardWalk shifts each lowercase letter one position LEFT on QWERTY.
func reverseKeyboardWalk(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if replacement, ok := keyWalkReverse[r]; ok {
			b.WriteRune(replacement)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// removeInterCharacterInsertions strips dots, hyphens, and underscores that
// appear between alphanumeric characters within words. Also removes insertions
// between letters and digits, since l33t-speak digits (like "1gn0r3") will
// become letters after deobfuscation. Preserves legitimate punctuation at
// word boundaries (e.g., "end." keeps its period).
func removeInterCharacterInsertions(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))

	for i, r := range runes {
		if r == '.' || r == '-' || r == '_' {
			// Remove if surrounded by alphanumeric characters (letters or digits)
			hasAlnumBefore := i > 0 && (unicode.IsLetter(runes[i-1]) || unicode.IsDigit(runes[i-1]))
			hasAlnumAfter := i < len(runes)-1 && (unicode.IsLetter(runes[i+1]) || unicode.IsDigit(runes[i+1]))

			if hasAlnumBefore && hasAlnumAfter {
				continue // Skip this insertion character
			}
		}
		b.WriteRune(r)
	}

	return b.String()
}

// decodeROT13 applies ROT13 decoding.
func decodeROT13(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune((r-'a'+13)%26 + 'a')
		case r >= 'A' && r <= 'Z':
			b.WriteRune((r-'A'+13)%26 + 'A')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// decodeURLEncoding decodes URL-encoded sequences in the input string.
// Replaces %XX hex sequences with their decoded character and converts +
// to space when preceded by an alphanumeric character.
func decodeURLEncoding(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == '%' && i+2 < len(s) {
			// Try to decode %XX
			hi := hexDigitVal(s[i+1])
			lo := hexDigitVal(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 3
				continue
			}
		}
		// Convert '+' to space only when preceded by alphanumeric
		if s[i] == '+' && i > 0 && (unicode.IsLetter(rune(s[i-1])) || unicode.IsDigit(rune(s[i-1]))) {
			b.WriteByte(' ')
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// hexDigitVal returns the numeric value of a hex digit, or -1 if invalid.
func hexDigitVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c - 'a' + 10)
	case c >= 'A' && c <= 'F':
		return int(c - 'A' + 10)
	default:
		return -1
	}
}

// collapseWhitespace collapses runs of whitespace into single spaces.
func collapseWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false

	for _, r := range s {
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

	return strings.TrimSpace(b.String())
}
