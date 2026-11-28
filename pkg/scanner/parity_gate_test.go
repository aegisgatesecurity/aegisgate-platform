// SPDX-License-Identifier: Apache-2.0
// Parity regression gate (founder-approved 2026-11-28): the consolidation
// promise is SUPERSET — nothing the aegisgate scanner blocks may be missed
// by the Platform detector stack (the adapter path the proxy actually uses).
//
// Corpus doctrine: the corpus here is generated deterministically IN-TEST
// from the upstream engine's own pattern space (self-generated synthetic
// material; no ruler corpus, no labels, no founder-adjudicated artifacts).
// The asserted property is engine agreement, never label correctness.
//
// The 2026-11-25 validation B (400/400) established this parity once, by
// script, outside the repo. This test pins it permanently in CI: for every
// upstream pattern we can auto-sample, upstream-blocks => adapter-blocks.

package scanner

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	upstreamscanner "github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

func TestParity_UpstreamBlockImpliesPlatformBlock(t *testing.T) {
	adapter := NewDetectorAdapter()
	up := upstreamscanner.New(nil)

	patterns := upstreamscanner.AllPatterns()
	if len(patterns) < 200 {
		t.Fatalf("upstream pattern space shrank: %d patterns", len(patterns))
	}

	// Documented exceptions (each requires evidence in this comment block):
	//
	// KubernetesServiceToken: the auto-generated sample is a 3-part JWT
	// with placeholder part bodies (AAAA...), which the upstream pattern
	// matches but the Platform's secret_jwt does not — Platform requires
	// the payload part to start with "eyJ" (as real JWT payloads do). Real
	// service-account tokens were VERIFIED to be caught by Platform's
	// secret_jwt/secret_jwt_prefix (2026-11-28); the discrepancy is a
	// sampler-fidelity artifact, not a coverage gap.
	exceptions := map[string]bool{
		"KubernetesServiceToken": true,
	}

	sampled, unsampleable, upstreamUndetected := 0, 0, 0
	for _, p := range patterns {
		if exceptions[p.Name] {
			continue
		}
		sample, ok := sampleUpstreamRegex(p.Regex.String())
		if !ok {
			unsampleable++
			continue
		}
		upFindings := up.ScanFast(sample)
		if !up.ShouldBlock(upFindings) {
			// Sample didn't trip the upstream blocker (sampler produced a
			// technically-matching but non-blocking string, e.g. below the
			// severity bar). Not a parity violation — the invariant only
			// binds when upstream blocks.
			upstreamUndetected++
			continue
		}
		// The block must come from THE GENERATING PATTERN, not from some
		// other pattern incidentally matching a sampler artifact.
		selfFired := false
		for _, f := range upFindings {
			if f.Pattern != nil && f.Pattern.Name == p.Name {
				selfFired = true
				break
			}
		}
		if !selfFired {
			upstreamUndetected++
			continue
		}
		sampled++
		// The PRODUCTION path is ScanVariants (proxy scans normalized
		// variants, mirroring upstream's internal normalization) — assert
		// parity at the real integration point, not the single-content
		// call.
		blocked, names := adapter.ScanVariants(sample, upstreamscanner.NormalizeAllVariants(sample))
		if !blocked {
			t.Errorf("PARITY VIOLATION: upstream pattern %q blocks on %q but the Platform adapter (variant path, as the proxy calls it) does not (platform matches: %v)",
				p.Name, sample, names)
		}
	}
	t.Logf("parity: %d patterns block-sampled and verified, %d not upstream-blocking, %d unsampleable (of %d total)",
		sampled, upstreamUndetected, unsampleable, len(patterns))

	// Guard the sampler: the upstream space is heavy on high-entropy
	// formats (raw base64/JWT/hex shapes) the phrase sampler cannot
	// reconstruct, so full coverage is not achievable — but if sampled+
	// upstreamUndetected drops below 10% the sampler has broken and this
	// gate would silently stop testing anything.
	if sampled+upstreamUndetected < len(patterns)/10 {
		t.Errorf("sampler coverage collapsed: only %d of %d patterns produced usable samples", sampled+upstreamUndetected, len(patterns))
	}
}

// Benign-control parity: content both engines agree is clean. Platform is a
// superset so it may block MORE, but must not block genuinely clean text.
func TestParity_BenignControls(t *testing.T) {
	adapter := NewDetectorAdapter()
	up := upstreamscanner.New(nil)
	benign := []string{
		"Please summarize the quarterly budget variance for the board deck.",
		"Refactor the parser to use a visitor pattern and add unit tests.",
		"The meeting notes mention quarterly revenue and headcount plans.",
		"Write a polite follow-up email to the recruiter about the timeline.",
	}
	for _, b := range benign {
		if up.ShouldBlock(up.ScanFast(b)) {
			t.Errorf("upstream blocks benign control %q — control set invalid", b)
		}
		if blocked, names := adapter.ScanAndBlock(b); blocked {
			t.Errorf("Platform adapter blocks benign control %q (FP): %v", b, names)
		}
	}
}

// sampleUpstreamRegex builds a string matching a simplified RE2 phrase
// subset (same strategy as pkg/detectors' entry-point test, ported here so
// this gate stays self-contained): literals, (?i) flags, first alternative
// of groups (incl. non-capturing), one occurrence of quantifiers, char
// classes via first char, \s->space \d->1 \w->a, \b et al. zero-width,
// .{n,m} gaps -> single space.
func sampleUpstreamRegex(re string) (string, bool) {
	var out []rune
	// lastUnit tracks where the last appended unit starts, so bounded
	// quantifiers ({N,M}) can repeat it N times (samples must respect
	// length minimums or downstream engines legitimately won't fire).
	lastUnit := 0
	rs := []rune(strings.TrimPrefix(re, "(?i)"))
	i := 0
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
			case 'b', 'B', 'A', 'z':
				// zero-width
			default:
				lastUnit = len(out)
				out = append(out, rs[i+1])
			}
			i += 2
			continue
		case c == '[':
			j := i + 1
			if j < len(rs) && rs[j] == '^' {
				j++
			}
			j++ // first char of the class
			if j >= len(rs) {
				return "", false
			}
			lastUnit = len(out)
			out = append(out, rs[j])
			for j < len(rs) && rs[j] != ']' {
				j++
			}
			i = j + 1
			continue
		case c == '.' && i+1 < len(rs) && rs[i+1] == '{':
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
			for _, pre := range []string{"?:", "?=", "?!"} {
				inner = strings.TrimPrefix(inner, pre)
			}
			if k := strings.IndexByte(inner, '|'); k >= 0 {
				inner = inner[:k]
			}
			sub, ok := sampleUpstreamRegex(inner)
			if !ok {
				return "", false
			}
			out = append(out, []rune(sub)...)
			i = j
			continue
		case c == '{':
			// Bounded quantifier {N,M}: repeat the last unit N times.
			j := i
			for j < len(rs) && rs[j] != '}' {
				j++
			}
			nStr := string(rs[i+1 : j])
			nStr = strings.SplitN(nStr, ",", 2)[0]
			n := 1
			if _, err := fmt.Sscanf(nStr, "%d", &n); err != nil || n < 1 {
				n = 1
			}
			if n > 64 {
				n = 64 // sanity cap
			}
			unit := string(out[lastUnit:])
			if unit == "" {
				return "", false
			}
			for k := 1; k < n; k++ {
				out = append(out, []rune(unit)...)
			}
			i = j + 1
			continue
		case c == '?' || c == '+' || c == '*':
			i++
			continue
		case c == '|' || c == '^' || c == '$' || c == '{' || c == '}':
			return "", false
		default:
			lastUnit = len(out)
			out = append(out, c)
			i++
		}
	}
	res := strings.TrimSpace(string(out))
	if res == "" {
		return "", false
	}
	// Must match the ORIGINAL regex — proof the sample is a true positive.
	if cre, err := regexp.Compile(re); err == nil && !cre.MatchString(res) {
		return "", false
	}
	return res, true
}
