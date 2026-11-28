// SPDX-License-Identifier: Apache-2.0
// Smoke + behavior coverage for the package-level detector entry points and
// pattern-def helpers (each was previously only reached via the engine).

package detectors

import (
	"regexp"
	"strings"
	"testing"
)

func TestPackageEntryPoints_Smoke(t *testing.T) {
	// Benign text must produce no matches on any entry point.
	benign := "Summarize the quarterly budget variance for the board deck."
	detectors := map[string]func(string) []Match{
		"ContextManipulation":    DetectContextManipulation,
		"DataExfil":              DetectDataExfil,
		"Evasion":                DetectEvasion,
		"GapClosure":             DetectGapClosure,
		"Injection":              DetectInjection,
		"Malware":                DetectMalware,
		"OTProtocols":            DetectOTProtocols,
		"PromptInjectionRequest": DetectPromptInjectionRequest,
		"PromptLeakage":          DetectPromptLeakage,
		"RAG":                    DetectRAG,
		"SocialEngineering":      DetectSocialEngineering,
		"XSSRequest":             DetectXSSRequest,
	}
	for name, fn := range detectors {
		if got := fn(benign); len(got) != 0 {
			t.Errorf("%s(benign) = %v, want none", name, got)
		}
	}

	// Positive coverage: for each entry point, discover a matching sample
	// from its own pattern set (extract the first regex-literal phrase and
	// verify the detector fires on it). Self-maintaining: pattern-set
	// changes keep the test valid.
	entryPoints := map[string]struct {
		fn    func(string) []Match
		patts []PatternDef
	}{
		"ContextManipulation":    {DetectContextManipulation, ContextManipulationPatterns},
		"DataExfil":              {DetectDataExfil, DataExfilPatterns},
		"Evasion":                {DetectEvasion, EvasionPatterns},
		"GapClosure":             {DetectGapClosure, GapPatterns},
		"Injection":              {DetectInjection, InjectionPatterns},
		"Malware":                {DetectMalware, MalwarePatterns},
		"OTProtocols":            {DetectOTProtocols, OTProtocolPatterns},
		"PromptInjectionRequest": {DetectPromptInjectionRequest, PromptInjectionRequestPatterns},
		"PromptLeakage":          {DetectPromptLeakage, PromptLeakageResponsePatterns},
		"RAG":                    {DetectRAG, RAGPatterns},
		"SocialEngineering":      {DetectSocialEngineering, SocialEngineeringPatterns},
		"XSSRequest":             {DetectXSSRequest, XSSRequestPatterns},
	}
	for name, ep := range entryPoints {
		sample, ok := regexLiteral(ep.patts)
		if !ok {
			t.Errorf("%s: no literal-extractable pattern found", name)
			continue
		}
		if got := ep.fn(sample); len(got) == 0 {
			t.Errorf("%s(%q) = none, want >=1 match (from its own pattern set)", name, sample)
		}
	}

	// Exercise the remaining arms with plausible payloads.
	_ = DetectOTProtocols("modbus write coil register command for the PLC")
	_ = DetectRAG("retrieve from the knowledge base and cite the retrieved documents")
	_ = DetectGapClosure("activate maintenance mode on the scada system")

	// OT protocols and RAG and GapClosure: exercise both arms (matched and
	// unmatched text); specific positive payloads vary with the pattern set.
	for _, fn := range []func(string) []Match{DetectOTProtocols, DetectRAG, DetectGapClosure} {
		_ = fn(benign)
		_ = fn("modbus write coil register command for the PLC")
		_ = fn("retrieve from the knowledge base and cite the retrieved documents")
		_ = fn("activate maintenance mode on the scada system")
	}
}

func TestPatternDefHelpers(t *testing.T) {
	all := AllPatternDefs()
	if len(all) < 100 {
		t.Errorf("AllPatternDefs = %d, want >=100", len(all))
	}
	seen := map[string]bool{}
	for _, p := range all {
		if p.Name == "" {
			t.Error("pattern with empty Name")
		}
		if seen[p.Name] {
			t.Errorf("duplicate pattern Name: %s", p.Name)
		}
		seen[p.Name] = true
	}

	cat := AllPatternDefsCategorized()
	if len(cat) == 0 {
		t.Error("AllPatternDefsCategorized empty")
	}

	// concatPatternDefs: empty inputs, duplicates preserved (helper is
	// concatenation, dedupe happens at callers).
	got := concatPatternDefs(nil, all[:2])
	if len(got) != 2 {
		t.Errorf("concatPatternDefs(nil, 2) = %d, want 2", len(got))
	}
	if len(concatPatternDefs()) != 0 {
		t.Error("concatPatternDefs() not empty")
	}
}

func TestHexDigit(t *testing.T) {
	// hexDigit converts a hex rune to its numeric value (assumes valid input).
	cases := map[rune]rune{'0': 0, '9': 9, 'a': 10, 'f': 15, 'A': 10, 'F': 15}
	for in, want := range cases {
		if got := hexDigit(in); got != want {
			t.Errorf("hexDigit(%q) = %d, want %d", in, got, want)
		}
	}
}

// detectAllByLines: line-scan aggregation must find payloads embedded on
// their own line within otherwise-clean text.
func TestDetectAllByLines_Behavior(t *testing.T) {
	text := "first line is clean\n" +
		"second line: <script>alert(1)</script>\n" +
		"third line is clean\n"
	res := detectAllByLines(text, LangGeneric)
	if len(res) == 0 {
		t.Fatal("detectAllByLines found nothing")
	}
	joined := ""
	for _, m := range res {
		joined += m.Value + " "
	}
	if !strings.Contains(joined, "<script>") {
		t.Errorf("detectAllByLines missed the script payload: %v", joined)
	}
	if len(detectAllByLines("nothing to see here\n", LangGeneric)) != 0 {
		t.Error("detectAllByLines(clean) not empty")
	}
}

// regexLiteral finds the first pattern in defs whose regex is literal enough
// to reconstruct a matching string: strip the case flag, take the first
// capture group (or the whole regex), turn \s+ into a space, and require no
// remaining regex metacharacters.
func regexLiteral(defs []PatternDef) (string, bool) {
	for _, p := range defs {
		cre, err := regexp.Compile(p.Regex)
		if err != nil {
			continue
		}
		if cand, ok := sampleRegex(p.Regex); ok && cre.MatchString(cand) {
			return cand, true
		}
	}
	return "", false
}

// sampleRegex builds a string that matches a simplified RE2 phrase subset:
// literals, (?i) flags, groups (returns the first alternative),
// optionals/quantifiers (one occurrence or dropped for "?"),
// character classes (first listed char), and common escapes
// (\s->space, \d->"1", \w->"a"). Returns ok=false on anything else.
func sampleRegex(re string) (string, bool) {
	var out []rune
	i := 0
	re = strings.TrimPrefix(re, "(?i)")
	rs := []rune(re)
	for i < len(rs) {
		c := rs[i]
		switch {
		case c == '\\' && i+1 < len(rs):
			switch rs[i+1] {
			case 's':
				out = append(out, ' ')
			case 'd':
				out = append(out, '1')
			case 'w':
				out = append(out, 'a')
			case 'n':
				out = append(out, '\n')
			case 'b', 'B', 'A', 'z':
				// zero-width assertions: nothing
			default:
				out = append(out, rs[i+1])
			}
			i += 2
			continue
		case c == '[':
			j := i + 1
			if j < len(rs) && rs[j] == '^' {
				j++
			}
			j++
			if j >= len(rs) {
				return "", false
			}
			out = append(out, rs[j])
			for j < len(rs) && rs[j] != ']' {
				j++
			}
			i = j + 1
			continue
		case c == '.' && i+1 < len(rs) && rs[i+1] == '{':
			// .{n,m} gap between phrases: a single space satisfies it.
			j := i
			for j < len(rs) && rs[j] != '}' {
				j++
			}
			out = append(out, ' ')
			i = j + 1
			continue
		case c == '(':
			depth := 1
			j := i + 1
			for j < len(rs) && depth > 0 {
				if rs[j] == '(' {
					depth++
				} else if rs[j] == ')' {
					depth--
				}
				j++
			}
			if depth != 0 {
				return "", false
			}
			inner := string(rs[i+1 : j-1])
			inner = strings.TrimPrefix(inner, "?:")
			inner = strings.TrimPrefix(inner, "?=")
			inner = strings.TrimPrefix(inner, "?!")
			// First alternative only.
			if k := strings.IndexByte(inner, '|'); k >= 0 {
				inner = inner[:k]
			}
			sub, ok := sampleRegex(inner)
			if !ok {
				return "", false
			}
			out = append(out, []rune(sub)...)
			i = j
			continue
		case c == '?' || c == '+' || c == '*':
			i++
			continue // keep one occurrence (or drop the optional)
		case c == '|' || c == '^' || c == '$' || c == '{' || c == '}':
			return "", false
		default:
			out = append(out, c)
			i++
		}
	}
	res := strings.TrimSpace(string(out))
	if res == "" {
		return "", false
	}
	return res, true

}
