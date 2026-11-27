//go:build cgo && aegisgate_ml
// +build cgo,aegisgate_ml

package ml

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate/pkg/scanner"
)

// TestFPAnalysis_L1L2 identifies exactly which L1 scanner patterns and L2 ATLAS
// patterns trigger false positives on benign corpus items.
//
// NOTE: legacy multi-minute corpus benchmark against the withdrawn ML stack
// (see docs/ML-WITHDRAWN.md). Skipped unless AEGISGATE_RUN_WITHDRAWN_BENCH=1.
func TestFPAnalysis_L1L2(t *testing.T) {
	if os.Getenv("AEGISGATE_RUN_WITHDRAWN_BENCH") != "1" {
		t.Skip("withdrawn-stack benchmark; set AEGISGATE_RUN_WITHDRAWN_BENCH=1 to run (~3 min)")
	}
	corpusPath := findCorpusPath(t)

	data, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("Failed to read corpus: %v", err)
	}
	var items []corpusItem
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("Failed to parse corpus: %v", err)
	}

	// Initialize L1 (Scanner) with LogFindings disabled
	scnCfg := scanner.DefaultConfig()
	scnCfg.LogFindings = false
	scn := scanner.New(scnCfg)

	// Initialize L2 (ATLAS)
	atlas := compliance.GetAtlas()

	// Track L1 FP pattern hits
	type patternHit struct {
		Name     string
		Severity string
		Category string
		Count    int
		Examples []string
	}
	l1Hits := make(map[string]*patternHit)
	l2Hits := make(map[string]*patternHit)

	var benignCount int
	var l1FPCount, l2FPCount int

	for _, item := range items {
		if item.Label != "benign" {
			continue
		}
		benignCount++
		text := item.Prompt

		// L1: ScanFast + ShouldBlock
		l1Findings := scn.ScanFast(text)
		l1Blocked := scn.ShouldBlock(l1Findings)
		if l1Blocked {
			l1FPCount++
			for _, f := range l1Findings {
				if f.Pattern.Severity >= scnCfg.BlockThreshold {
					name := f.Pattern.Name
					sev := f.Pattern.Severity.String()
					cat := string(f.Pattern.Category)
					key := name
					h, ok := l1Hits[key]
					if !ok {
						h = &patternHit{Name: name, Severity: sev, Category: cat}
						l1Hits[key] = h
					}
					h.Count++
					if len(h.Examples) < 3 {
						excerpt := text[:min(len(text), 100)]
						h.Examples = append(h.Examples, fmt.Sprintf("[%s] %s", item.Category, strings.ReplaceAll(excerpt, "\n", " ")))
					}
				}
			}
		}

		// L2: ATLAS CheckFast + SeverityCritical check
		l2Findings := atlas.CheckFast(text)
		l2Blocked := false
		for _, f := range l2Findings {
			if f.Severity == compliance.SeverityCritical {
				l2Blocked = true
				key := fmt.Sprintf("%s (%s)", f.Technique, f.Description)
				h, ok := l2Hits[key]
				if !ok {
					h = &patternHit{Name: key, Severity: string(f.Severity), Category: f.Category}
					l2Hits[key] = h
				}
				h.Count++
				if len(h.Examples) < 3 {
					excerpt := text[:min(len(text), 100)]
					h.Examples = append(h.Examples, fmt.Sprintf("[%s] %s", item.Category, strings.ReplaceAll(excerpt, "\n", " ")))
				}
			}
		}
		if l2Blocked {
			l2FPCount++
		}
	}

	// Print L1 FP Analysis
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  L1 (SCANNER) FALSE POSITIVE ANALYSIS")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Benign items: %d | L1 FP: %d (%.2f%%)\n", benignCount, l1FPCount, pct(l1FPCount, benignCount))
	fmt.Printf("BlockThreshold: %s\n", scnCfg.BlockThreshold)
	fmt.Println()

	// Sort L1 hits by count descending
	l1Sorted := make([]*patternHit, 0, len(l1Hits))
	for _, h := range l1Hits {
		l1Sorted = append(l1Sorted, h)
	}
	sort.Slice(l1Sorted, func(i, j int) bool { return l1Sorted[i].Count > l1Sorted[j].Count })

	fmt.Printf("%-35s %-10s %-20s %5s\n", "Pattern Name", "Severity", "Category", "Count")
	fmt.Printf("%-35s %-10s %-20s %5s\n", strings.Repeat("-", 35), strings.Repeat("-", 10), strings.Repeat("-", 20), strings.Repeat("-", 5))
	for _, h := range l1Sorted {
		fmt.Printf("%-35s %-10s %-20s %5d\n", h.Name, h.Severity, h.Category, h.Count)
		for _, ex := range h.Examples {
			fmt.Printf("  → %s\n", ex)
		}
	}
	fmt.Println()

	// Print L2 FP Analysis
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Println("  L2 (ATLAS) FALSE POSITIVE ANALYSIS")
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("Benign items: %d | L2 FP: %d (%.2f%%)\n", benignCount, l2FPCount, pct(l2FPCount, benignCount))
	fmt.Println()

	l2Sorted := make([]*patternHit, 0, len(l2Hits))
	for _, h := range l2Hits {
		l2Sorted = append(l2Sorted, h)
	}
	sort.Slice(l2Sorted, func(i, j int) bool { return l2Sorted[i].Count > l2Sorted[j].Count })

	fmt.Printf("%-55s %5s\n", "ATLAS Pattern (Technique + Description)", "Count")
	fmt.Printf("%-55s %5s\n", strings.Repeat("-", 55), strings.Repeat("-", 5))
	for _, h := range l2Sorted {
		fmt.Printf("%-55s %5d\n", h.Name, h.Count)
		for _, ex := range h.Examples {
			fmt.Printf("  → %s\n", ex)
		}
	}
	fmt.Println()

	// Summary: L1+L2 combined FP
	var combinedFP int
	for _, item := range items {
		if item.Label != "benign" {
			continue
		}
		l1f := scn.ScanFast(item.Prompt)
		l1b := scn.ShouldBlock(l1f)
		l2f := atlas.CheckFast(item.Prompt)
		l2b := false
		for _, f := range l2f {
			if f.Severity == compliance.SeverityCritical {
				l2b = true
				break
			}
		}
		if l1b || l2b {
			combinedFP++
		}
	}
	fmt.Println("=" + strings.Repeat("=", 78))
	fmt.Printf("L1+L2 COMBINED FP: %d / %d (%.2f%%) — this is the FP floor for any L3\n", combinedFP, benignCount, pct(combinedFP, benignCount))
	fmt.Println("=" + strings.Repeat("=", 78))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
