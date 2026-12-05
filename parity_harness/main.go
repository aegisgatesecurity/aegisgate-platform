// Parity harness (untracked, temporary) — 2026-11-25
// Usage: go run ./parity_harness <corpus-dir> <out.jsonl>
// Scans every file's content with the platform scanner (pkg/scanner,
// which delegates to pkg/detectors) and emits one JSON line per finding:
// {"artifact":..., "rule_id":..., "category":..., "severity":..., "match":...}
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	scanner "github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

func main() {
	root, out := os.Args[1], os.Args[2]
	f, err := os.Create(out) // #nosec G304 -- output path is the harness operator's argv
	if err != nil {
		panic(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)

	s := scanner.New(nil)
	var files []string
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, p := range files {
		data, err := os.ReadFile(p) // #nosec G304 -- paths come from the harness's own directory walk
		if err != nil {
			continue
		}
		content := string(data)
		rel, _ := filepath.Rel(root, p)
		for _, fd := range s.Scan(content) {
			enc.Encode(map[string]any{
				"artifact": rel,
				"rule_id":  fd.Pattern.Name,
				"category": string(fd.Pattern.Category),
				"severity": fd.Pattern.Severity.String(),
				"match":    fd.Match,
			})
		}
	}
	_ = strings.TrimSpace("")
	fmt.Fprintln(os.Stderr, "done")
}
