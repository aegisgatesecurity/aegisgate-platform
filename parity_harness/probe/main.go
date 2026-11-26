package main

import (
	"fmt"
	"os"

	det "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	scanner "github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

func main() {
	data, _ := os.ReadFile(os.Args[1])
	s := scanner.New(nil)
	for _, f := range s.Scan(string(data)) {
		fmt.Printf("HARNESS %s %s\n", f.Pattern.Name, f.Match)
	}
	for _, m := range det.DetectAll(string(data)) {
		fmt.Printf("ENGINE %s %q\n", m.Category, m.Value)
	}
}
