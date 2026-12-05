// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-scanner/cmd/aegisgate-scanner
// (runScan / runScanHistory / outputResults — ported 2026-11-26 as Phase 1D
// wiring. Adapted to the consolidated packages: pkg/artifactscan drives
// scanning, pkg/output formats, pkg/baseline suppresses, pkg/scancache
// caches, pkg/config loads .aegisgate-scanner.yml. ML is withdrawn
// platform-wide, so ML flags are parsed but inert.)
// =========================================================================

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/artifactscan"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/baseline"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/config"
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/output"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/plugins"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scancache"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

// Exit codes (match the standalone scanner CLI).
const (
	scanExitOK       = 0
	scanExitError    = 1
	scanExitFindings = 2
)

// isScanSubcommand returns true if args look like the "aegisgate scan"
// or "aegisgate scan-history" subcommand.
func isScanSubcommand(args []string) bool {
	return len(args) > 0 && (args[0] == "scan" || args[0] == "scan-history")
}

func init() {
	if !isScanSubcommand(os.Args[1:]) {
		return
	}
	args := os.Args[1:]
	switch args[0] {
	case "scan":
		os.Exit(runScanCommand(args[1:]))
	case "scan-history":
		os.Exit(runScanHistoryCommand(args[1:]))
	}
}

// scanCLIOptions holds parsed CLI flags for the scan subcommand.
type scanCLIOptions struct {
	path             string
	configPath       string
	format           string
	outputFile       string
	minSeverity      string
	failOn           string
	disableRules     []string
	maxFindings      int
	baselinePath     string
	generateBaseline string
	diffBase         string
	extractArchives  bool
	cacheEnabled     bool
	cacheDir         string
	clearCache       bool
	concurrency      int
	ignorePaths      []string
	extensions       []string
	quiet            bool
	noColor          bool
}

// parseScanArgs parses the scan subcommand flags.
func parseScanArgs(args []string) (*scanCLIOptions, error) {
	opts := &scanCLIOptions{}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.StringVar(&opts.configPath, "config", "", "path to configuration file (.aegisgate-scanner.yml)")
	fs.StringVar(&opts.format, "format", "", "output format: text, json, jsonl, html, sarif, sbom, pr-comment, github-actions")
	fs.StringVar(&opts.outputFile, "output", "", "write output to file instead of stdout")
	fs.StringVar(&opts.minSeverity, "min-severity", "", "minimum severity to report: critical, high, medium, low")
	fs.StringVar(&opts.failOn, "fail-on", "", "minimum severity that fails the scan: critical, high, medium, low (default low)")
	fs.Func("disable-rule", "rule ID to disable (repeatable)", func(v string) error {
		opts.disableRules = append(opts.disableRules, v)
		return nil
	})
	fs.IntVar(&opts.maxFindings, "max-findings", 0, "maximum findings per file (0 = unlimited)")
	fs.StringVar(&opts.baselinePath, "baseline", "", "path to baseline file to suppress known findings")
	fs.StringVar(&opts.generateBaseline, "generate-baseline", "", "write current findings to a new baseline file and exit")
	fs.StringVar(&opts.diffBase, "diff", "", "only scan files changed relative to this git base branch")
	fs.BoolVar(&opts.extractArchives, "extract-archives", false, "extract and scan inside archives (zip, tar.gz, tar.bz2)")
	fs.BoolVar(&opts.cacheEnabled, "cache", false, "enable content-hash cache")
	fs.StringVar(&opts.cacheDir, "cache-dir", "", "path to the cache file (default <root>/.aegisgate-cache.json)")
	fs.BoolVar(&opts.clearCache, "clear-cache", false, "clear the cache file and exit")
	fs.IntVar(&opts.concurrency, "concurrency", 0, "number of parallel scan workers (0 = sequential)")
	fs.Func("ignore", "glob path to exclude from scanning (repeatable)", func(v string) error {
		opts.ignorePaths = append(opts.ignorePaths, v)
		return nil
	})
	fs.Func("extension", "restrict scanning to this file extension (repeatable)", func(v string) error {
		opts.extensions = append(opts.extensions, v)
		return nil
	})
	fs.BoolVar(&opts.quiet, "quiet", false, "suppress scan result output")
	fs.BoolVar(&opts.noColor, "no-color", false, "disable ANSI colors in text output")

	if err := fs.Parse(reorderScanArgs(args, boolFlagNames(fs))); err != nil {
		return nil, err
	}

	rest := fs.Args()
	if len(rest) > 1 {
		return nil, fmt.Errorf("expected at most one path argument, got %d", len(rest))
	}
	if len(rest) == 1 {
		opts.path = rest[0]
	} else {
		opts.path = "."
	}
	return opts, nil
}

// boolFlagNames returns the set of flag names that are boolean (don't
// consume a separate value argument).
func boolFlagNames(fs *flag.FlagSet) map[string]bool {
	names := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bv, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bv.IsBoolFlag() {
			names[f.Name] = true
		}
	})
	return names
}

// reorderScanArgs moves flags before positional arguments so the stdlib
// flag package (which stops parsing at the first positional) accepts
// both "scan --format json /path" and "scan /path --format json".
// Supports -f, --flag, --flag=value, and "-flag value" forms.
func reorderScanArgs(args []string, bools map[string]bool) []string {
	var flags, positional []string
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			i++
			continue
		}
		name := strings.TrimLeft(a, "-")
		if eq := strings.Index(name, "="); eq >= 0 {
			// --flag=value: self-contained.
			flags = append(flags, a)
			i++
			continue
		}
		flags = append(flags, a)
		i++
		// Boolean flags never consume the next token; value flags do
		// (if a bare token follows).
		if !bools[name] && i < len(args) && !strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			i++
		}
	}
	return append(flags, positional...)
}

// printScanUsage prints the scan subcommand usage.
func printScanUsage() {
	fmt.Fprintln(os.Stderr, `
Usage: aegisgate scan [path] [flags]

Scans a directory tree (or a single file) for security findings:
secrets, PII, prompt injection, dangerous functions, and more.

Path defaults to the current directory. Use "-" to scan stdin.

Flags:`)
}

// runScanCommand implements the "aegisgate scan" subcommand.
func runScanCommand(args []string) int {
	opts, err := parseScanArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		printScanUsage()
		return scanExitError
	}

	// Resolve scan root.
	root := opts.path
	absRoot, err := filepath.Abs(root)
	if err != nil {
		slog.Error("cannot resolve path", "path", root, "error", err)
		return scanExitError
	}

	// Load configuration (defaults + config file + CLI overrides).
	var cfg *config.Config
	if opts.configPath != "" {
		cfg, err = config.LoadFile(opts.configPath)
	} else {
		cfg, err = config.Load(absRoot)
	}
	if err != nil {
		slog.Error("configuration error", "error", err)
		return scanExitError
	}

	// Apply CLI overrides.
	if len(opts.ignorePaths) > 0 {
		cfg.IgnorePaths = append(cfg.IgnorePaths, opts.ignorePaths...)
	}
	if len(opts.extensions) > 0 {
		cfg.Extensions = opts.extensions
	}
	if opts.minSeverity != "" {
		cfg.MinSeverity = opts.minSeverity
	}
	if opts.format != "" {
		cfg.OutputFormat = opts.format
	}
	if len(opts.disableRules) > 0 {
		cfg.DisableRules = append(cfg.DisableRules, opts.disableRules...)
	}
	if opts.maxFindings > 0 {
		cfg.MaxFindingsPerFile = opts.maxFindings
	}
	if opts.baselinePath != "" {
		cfg.BaselinePath = opts.baselinePath
	}
	if opts.cacheEnabled {
		cfg.CacheEnabled = true
	}
	if opts.cacheDir != "" {
		cfg.CacheDir = opts.cacheDir
	}
	if opts.failOn != "" {
		cfg.FailOnSeverity = opts.failOn
	}

	// Register custom rules from config.
	if len(cfg.CustomRules) > 0 {
		customDefs := cfg.ToDetectorPatterns()
		if err := platformdetectors.RegisterCustomPatterns(customDefs); err != nil {
			slog.Error("invalid custom rule", "error", err)
			return scanExitError
		}
		slog.Debug("registered custom rules", "count", len(customDefs))
	}

	// Load and register plugins from .aegisgate-plugins/ directory.
	loadedPlugins, err := plugins.LoadPluginsFromDirWithDefault(absRoot)
	if err != nil {
		slog.Warn("failed to load plugins", "error", err)
	} else if len(loadedPlugins) > 0 {
		if err := plugins.RegisterPluginsWithDetector(loadedPlugins); err != nil {
			slog.Warn("failed to register plugins", "error", err)
		} else {
			totalRules := 0
			for _, p := range loadedPlugins {
				totalRules += len(p.Rules())
			}
			slog.Info("loaded plugins", "plugins", len(loadedPlugins), "rules", totalRules)
		}
	}

	// Handle --clear-cache.
	if opts.clearCache {
		cachePath := cfg.CacheDir
		if cachePath == "" {
			cachePath = filepath.Join(absRoot, ".aegisgate-cache.json")
		}
		if err := scancache.Clear(cachePath); err != nil {
			slog.Error("failed to clear cache", "error", err)
			return scanExitError
		}
		fmt.Printf("cache cleared: %s\n", cachePath)
		return scanExitOK
	}

	// Stdin mode: path is "-".
	if opts.path == "-" {
		return runScanStdin(opts, cfg)
	}

	// Walk files.
	walkResult, err := platformartifacts.Walk(cfg.ToWalkOptions(absRoot))
	if err != nil {
		slog.Error("file walk failed", "error", err)
		return scanExitError
	}

	// Diff scan: only scan files changed relative to the base branch.
	if opts.diffBase != "" {
		changedFiles, err := scanner.GetChangedFiles(opts.diffBase, absRoot)
		if err != nil {
			slog.Error("git diff failed", "error", err)
			return scanExitError
		}
		slog.Info("diff scan", "changed_files", len(changedFiles), "base", opts.diffBase)

		changedSet := make(map[string]bool)
		for _, f := range changedFiles {
			changedSet[f] = true
		}
		var filteredArts []platformartifacts.Artifact
		for _, art := range walkResult.Artifacts {
			if changedSet[art.Path] {
				filteredArts = append(filteredArts, art)
			}
		}
		walkResult.Artifacts = filteredArts
	}

	// Archive extraction: extract archives and scan their contents.
	if opts.extractArchives {
		var newArts []platformartifacts.Artifact
		for _, art := range walkResult.Artifacts {
			if platformartifacts.IsArchive(art.AbsPath) {
				extResult, err := platformartifacts.ExtractArchive(art.AbsPath)
				if err != nil {
					slog.Warn("failed to extract archive", "path", art.Path, "error", err)
					newArts = append(newArts, art)
					continue
				}
				defer extResult.Cleanup()

				extWalkOpts := cfg.ToWalkOptions(extResult.Dir)
				extWalkOpts.RespectGitIgnore = false
				extWalkResult, err := platformartifacts.Walk(extWalkOpts)
				if err != nil {
					slog.Warn("failed to walk extracted archive", "path", art.Path, "error", err)
					newArts = append(newArts, art)
					continue
				}
				for i := range extWalkResult.Artifacts {
					extWalkResult.Artifacts[i].Path = art.Path + "!" + extWalkResult.Artifacts[i].Path
				}
				newArts = append(newArts, extWalkResult.Artifacts...)
				slog.Info("extracted archive", "files", len(extWalkResult.Artifacts), "archive", art.Path)
			} else {
				newArts = append(newArts, art)
			}
		}
		walkResult.Artifacts = newArts
	}

	if len(walkResult.Artifacts) == 0 {
		fmt.Println("no supported AI artifacts found")
		return scanExitOK
	}

	// Build scan options.
	scanOpts := cfg.ToScanOptions()
	if opts.concurrency > 0 {
		scanOpts.Concurrency = opts.concurrency
	}

	// Set up the content-hash cache if enabled.
	var scanCache *scancache.Cache
	if cfg.CacheEnabled {
		cachePath := cfg.CacheDir
		if cachePath == "" {
			cachePath = filepath.Join(absRoot, ".aegisgate-cache.json")
		}
		header := artifactscan.ComputeCacheHeader(version)
		scanCache, err = scancache.Load(cachePath, header)
		if err != nil {
			slog.Warn("cache load failed, continuing without cache", "error", err)
			scanCache = nil
		} else {
			scanCache.MaxEntries = cfg.CacheMaxEntries
			scanCache.EvictNow()
			slog.Info("cache enabled", "path", cachePath, "entries", scanCache.EntryCount())
		}
	}

	// Scan artifacts.
	engine := artifactscan.New()
	result := engine.ScanArtifacts(walkResult.Artifacts, scanOpts, scanCache, nil)

	// Save cache if it was used.
	if scanCache != nil {
		hits, misses := scanCache.Stats()
		slog.Info("cache stats", "hits", hits, "misses", misses)
		if err := scanCache.Save(); err != nil {
			slog.Warn("cache save failed", "error", err)
		}
	}

	// Generate baseline mode: save current findings and exit.
	if opts.generateBaseline != "" {
		bl := baseline.FromFindings(result.Findings)
		if err := bl.Save(opts.generateBaseline); err != nil {
			slog.Error("failed to save baseline", "error", err)
			return scanExitError
		}
		fmt.Printf("baseline saved: %s (%d entries)\n", opts.generateBaseline, len(bl.Entries))
		return scanExitOK
	}

	// Apply baseline suppression.
	if cfg.BaselinePath != "" {
		bl, err := baseline.Load(cfg.BaselinePath)
		if err != nil {
			slog.Error("failed to load baseline", "error", err)
			return scanExitError
		}
		filtered, suppressed := bl.Filter(result.Findings)
		result.Findings = filtered
		result.Stats.TotalFindings = len(filtered)
		if suppressed > 0 {
			slog.Info("suppressed findings via baseline", "count", suppressed)
		}
	}

	// Output results.
	if err := outputScanResults(result, absRoot, cfg, opts); err != nil {
		slog.Error("output failed", "error", err)
		return scanExitError
	}

	// Exit code based on fail-on-severity.
	if result.Stats.TotalFindings > 0 {
		failSeverity := cfg.FailOnSeverity
		if failSeverity == "" {
			failSeverity = "low"
		}
		rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
		minRank, ok := rank[strings.ToLower(failSeverity)]
		if !ok {
			minRank = 1 // default: any finding fails
		}
		for _, f := range result.Findings {
			if r, ok := rank[strings.ToLower(string(f.Severity))]; ok && r >= minRank {
				return scanExitFindings
			}
		}
	}

	return scanExitOK
}

// runScanStdin scans content piped on stdin.
func runScanStdin(opts *scanCLIOptions, cfg *config.Config) int {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		slog.Error("failed to read stdin", "error", err)
		return scanExitError
	}

	art := platformartifacts.ReadArtifactFromContent("stdin.txt", data)
	engine := artifactscan.New()
	scanOpts := cfg.ToScanOptions()
	findings := engine.ScanArtifact(art, scanOpts, nil)

	result := &output.Report{
		Findings: findings,
		Stats: output.ScanStats{
			FilesScanned:      1,
			FilesWithFindings: boolToInt(len(findings) > 0),
			TotalFindings:     len(findings),
			BySeverity:        make(map[platformdetectors.Severity]int),
			ByCategory:        make(map[string]int),
			ByLayer:           make(map[string]int),
		},
	}
	for _, f := range findings {
		result.Stats.BySeverity[f.Severity]++
		result.Stats.ByCategory[f.Category]++
		result.Stats.ByLayer[f.DetectionLayer]++
	}

	if err := outputScanResults(result, ".", cfg, opts); err != nil {
		slog.Error("output failed", "error", err)
		return scanExitError
	}

	if len(findings) > 0 && cfg.FailOnSeverity != "none" {
		return scanExitFindings
	}
	return scanExitOK
}

// outputScanResults renders the scan report in the requested format.
// --quiet suppresses stdout output only; an explicit --output file is
// always written.
func outputScanResults(result *output.Report, root string, cfg *config.Config, opts *scanCLIOptions) error {
	format := cfg.OutputFormat
	if format == "" {
		format = "text"
	}

	var out []byte
	var textOut string
	useText := false

	switch format {
	case "json":
		out, _ = output.FormatJSON(result, root, version)
	case "jsonl":
		out, _ = output.FormatJSONL(result, root, version)
	case "html":
		out, _ = output.FormatHTML(result, root, version)
	case "sarif":
		out, _ = output.FormatSARIF(result, version)
	case "sbom":
		out, _ = output.FormatSBOM(result, root, version)
	case "pr-comment":
		out, _ = output.FormatPRComment(result, root, version)
	case "github-actions":
		out, _ = output.FormatGitHubActions(result, root, version)
	default: // text
		textOut = output.FormatText(result, root, version, !opts.noColor && cfg.ColorOutput)
		useText = true
	}

	if opts.outputFile != "" {
		f, err := os.Create(opts.outputFile)
		if err != nil {
			return err
		}
		defer f.Close()
		if useText {
			_, err = io.WriteString(f, textOut)
		} else {
			_, err = f.Write(out)
		}
		return err
	}

	if opts.quiet {
		return nil
	}

	if useText {
		fmt.Print(textOut)
	} else if len(out) > 0 {
		fmt.Println(string(out))
	}
	return nil
}

// boolToInt is a tiny helper (Go lacks a bool→int builtin).
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------
// scan-history subcommand
// ---------------------------------------------------------------------

// runScanHistoryCommand implements the "aegisgate scan-history" subcommand.
func runScanHistoryCommand(args []string) int {
	var (
		repoRoot   string
		maxCommits int
		maxDiff    int
		since      string
		baseBranch string
		format     string
		outputFile string
	)

	fs := flag.NewFlagSet("scan-history", flag.ContinueOnError)
	fs.StringVar(&repoRoot, "repo", ".", "path to the git repository root")
	fs.IntVar(&maxCommits, "max-commits", 0, "maximum number of commits to scan (0 = default 1000)")
	fs.IntVar(&maxDiff, "max-diff-size", 0, "maximum diff size per commit in bytes (0 = default 1MB)")
	fs.StringVar(&since, "since", "", "only scan commits after this date (RFC3339)")
	fs.StringVar(&baseBranch, "base", "", "only scan commits not reachable from this base branch")
	fs.StringVar(&format, "format", "text", "output format: text, json")
	fs.StringVar(&outputFile, "output", "", "write output to file instead of stdout")

	if err := fs.Parse(reorderScanArgs(args, boolFlagNames(fs))); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return scanExitError
	}

	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		slog.Error("cannot resolve repo path", "path", repoRoot, "error", err)
		return scanExitError
	}

	opts := scanner.DefaultHistoryOptions()
	if maxCommits > 0 {
		opts.MaxCommits = maxCommits
	}
	if maxDiff > 0 {
		opts.MaxDiffSize = int64(maxDiff)
	}
	if since != "" {
		parsed, err := time.Parse(time.RFC3339, since)
		if err != nil {
			slog.Error("invalid --since date", "since", since, "error", err)
			return scanExitError
		}
		opts.Since = parsed
	}
	if baseBranch != "" {
		opts.BaseBranch = baseBranch
	}

	histResult, err := scanner.ScanHistory(absRepo, opts)
	if err != nil {
		slog.Error("git history scan failed", "error", err)
		return scanExitError
	}

	// Materialize as a Report over the embedded GitFindings.
	report := &output.Report{
		Stats: output.ScanStats{
			FilesScanned:      histResult.CommitsScanned,
			FilesWithFindings: boolToInt(len(histResult.Findings) > 0),
			TotalFindings:     len(histResult.Findings),
			BySeverity:        make(map[platformdetectors.Severity]int),
			ByCategory:        make(map[string]int),
			ByLayer:           make(map[string]int),
		},
		Duration: histResult.Elapsed,
	}
	for _, hf := range histResult.Findings {
		report.Findings = append(report.Findings, hf.GitFinding)
		report.Stats.BySeverity[hf.Severity]++
		report.Stats.ByCategory[hf.Category]++
		report.Stats.ByLayer[hf.DetectionLayer]++
	}

	var out []byte
	switch format {
	case "json":
		// JSON emits the full history records (commit metadata included).
		out, err = json.MarshalIndent(histResult, "", "  ")
		if err != nil {
			slog.Error("json marshal failed", "error", err)
			return scanExitError
		}
	default:
		text := output.FormatText(report, absRepo, version, false)
		if len(histResult.Findings) == 0 {
			fmt.Printf("scanned %d commits: no findings\n", histResult.CommitsScanned)
		} else {
			fmt.Print(text)
		}
	}

	if outputFile != "" {
		if err := os.WriteFile(outputFile, out, 0o600); err != nil { // #nosec G306 -- scan output written with owner-only perms
			slog.Error("failed to write output", "error", err)
			return scanExitError
		}
	} else if len(out) > 0 {
		fmt.Println(string(out))
	}

	if len(histResult.Findings) > 0 {
		return scanExitFindings
	}
	return scanExitOK
}
