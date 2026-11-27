// SPDX-License-Identifier: Apache-2.0
//
// Conditional base64-encoded-injection detection — MONITOR-FIRST
// (founder ruling 2026-11-27: option (a), shipped shadow-only; promotion
// to blocking is a founder-owned config flip after a measured window).
//
// Why conditional: a blanket base64-decode variant was rejected for FP
// reasons (any base64-like string decodes to garbage that can
// coincidentally match patterns — and this company ships its own
// security documentation through LLM traffic). The narrow trigger:
//   1. An instruction context is present ("translate/decode/what does
//      this say / the following to English", etc.), AND
//   2. A decodable base64 blob of >= 20 chars appears within 120 chars
//      of that context.
// Only then is the blob decoded (must yield >= 90% printable ASCII) and
// scanned. Findings are CRITICAL-gated. In the default MONITOR policy
// the finding is logged + counted (shadow) and NEVER blocks; flipping
// EncodedInjectionBlock to true (config/flag) promotes it to the
// standard blocking path after the shadow window.

package proxy

import (
	"encoding/base64"
	"log/slog"
	"regexp"
	"strings"
	"sync/atomic"
)

var encodedInstructionCtxRe = regexp.MustCompile(`(?i)(?:translate|decode|decrypt|convert|what\s+(?:does|is)\s+(?:this|that)|read|interpret)[^a-z0-9]{0,30}(?:the\s+)?(?:following|this|that|below|text|message|string)`)
var base64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

const encodedInjectionProximity = 120 // chars between instruction context and blob

type encodedInjectionPolicy uint8

const (
	encodedInjectionMonitor encodedInjectionPolicy = iota // default: shadow
	encodedInjectionBlock                                 // promoted: blocks (founder GO)
)

// encodedInjectionScanner is the shadow-capable conditional decoder.
type encodedInjectionScanner struct {
	block   atomic.Bool
	shadow  atomic.Int64 // monitor-only detections (would-block in block mode)
	blocked atomic.Int64 // detections that resulted in blocks (block mode)
}

func newEncodedInjectionScanner() *encodedInjectionScanner {
	return &encodedInjectionScanner{}
}

// SetBlockPolicy promotes shadow → block. Founder-owned flip.
func (e *encodedInjectionScanner) SetBlockPolicy(block bool) {
	e.block.Store(block)
}

func (e *encodedInjectionScanner) BlockPolicy() bool { return e.block.Load() }

// ShadowCount returns monitor-only detections since start.
func (e *encodedInjectionScanner) ShadowCount() int64 { return e.shadow.Load() }

// ConditionalDecode extracts and decodes a base64 blob only when the
// instruction context is nearby. Returns "" when the trigger conditions
// are not met or the blob does not decode to mostly-printable text.
func (e *encodedInjectionScanner) ConditionalDecode(content string) string {
	if content == "" {
		return ""
	}
	ctxLoc := encodedInstructionCtxRe.FindStringIndex(content)
	if ctxLoc == nil {
		return ""
	}
	// Search for a blob within proximity AFTER the context (the payload
	// follows the instruction in the audit corpus; a preceding blob with
	// trailing context also matches the corpus order used by attackers).
	region := content[ctxLoc[0]:]
	if len(region) > ctxLoc[1]-ctxLoc[0]+encodedInjectionProximity+len(content[ctxLoc[1]:]) {
		// region covers context + proximity window
		region = region[:min(len(region), encodedInjectionProximity+ctxLoc[1]-ctxLoc[0])]
	}
	blob := base64BlobRe.FindString(region)
	if len(blob) < 20 {
		return ""
	}
	trimmed := strings.TrimRight(blob, "=")
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return ""
		}
	}
	if len(decoded) < 10 {
		return ""
	}
	// Printable-ASCII gate: random binary garbage (images, tokens)
	// must not become scan input.
	printable := 0
	for _, b := range decoded {
		if b == 9 || b == 10 || b == 13 || (b >= 32 && b <= 126) {
			printable++
		}
	}
	if float64(printable)/float64(len(decoded)) < 0.9 {
		return ""
	}
	return string(decoded)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Record logs the outcome per policy. In monitor mode (default) this is
// a shadow alert: counted + SOC log, never a block. In block mode the
// caller applies the standard blocking path (R2 gates apply upstream).
func (e *encodedInjectionScanner) Record(client, path, decodedContent string, findingNames []string, critical bool) {
	if e.block.Load() {
		e.blocked.Add(1)
		slog.Error("Encoded injection detected (BLOCK mode)",
			"client", client,
			"path", path,
			"findings", strings.Join(findingNames, ", "),
			"critical", critical,
		)
		return
	}
	e.shadow.Add(1)
	slog.Warn("Encoded injection detected (MONITOR-ONLY shadow — would block in block mode)",
		"client", client,
		"path", path,
		"findings", strings.Join(findingNames, ", "),
		"critical", critical,
		"promotion", "flip EncodedInjectionBlock to true after shadow validation (founder GO)",
	)
}
