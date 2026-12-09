package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/rodela-ai/rodelacheck/internal/baseline"
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/all"
	"github.com/rodela-ai/rodelacheck/internal/config"
	"github.com/rodela-ai/rodelacheck/internal/engine"
	"github.com/rodela-ai/rodelacheck/internal/report"
	"github.com/rodela-ai/rodelacheck/internal/source"
	"github.com/rodela-ai/rodelacheck/internal/version"
)

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version.Full())
		return 0
	case "checks":
		return runChecks(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `rodelacheck: post-quantum readiness scanner

Usage:
  rodelacheck scan [path] [options]
  rodelacheck checks list
  rodelacheck checks explain <id>
  rodelacheck version

Run "rodelacheck scan --help" for scan options.
`)
}

func runChecks(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: rodelacheck checks list|explain <id>")
		return 2
	}
	registry, err := all.NewRegistry()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	switch args[0] {
	case "list":
		w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSEVERITY\tFAMILY\tPROFILES\tTITLE")
		for _, c := range registry.All() {
			meta := c.Meta()
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", meta.ID, meta.Severity, meta.Family, strings.Join(meta.Profiles, ","), meta.Title)
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		return 0
	case "explain":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: rodelacheck checks explain <id>")
			return 2
		}
		c, ok := registry.Get(args[1])
		if !ok {
			fmt.Fprintf(stderr, "error: unknown check %q\n", args[1])
			return 2
		}
		meta := c.Meta()
		fmt.Fprintf(stdout, "ID: %s\n", meta.ID)
		fmt.Fprintf(stdout, "Title: %s\n", meta.Title)
		fmt.Fprintf(stdout, "Severity: %s\n", meta.Severity)
		fmt.Fprintf(stdout, "Confidence: %s\n", meta.Confidence)
		fmt.Fprintf(stdout, "Family: %s\n", meta.Family)
		fmt.Fprintf(stdout, "Profiles: %s\n", strings.Join(meta.Profiles, ", "))
		if len(meta.Tags) > 0 {
			fmt.Fprintf(stdout, "Tags: %s\n", strings.Join(meta.Tags, ", "))
		}
		if len(meta.Globs) > 0 {
			fmt.Fprintf(stdout, "Globs: %s\n", strings.Join(meta.Globs, ", "))
		}
		fmt.Fprintf(stdout, "Description: %s\n", meta.Description)
		if meta.Remediation != "" {
			fmt.Fprintf(stdout, "Remediation: %s\n", meta.Remediation)
		}
		for _, reference := range meta.References {
			fmt.Fprintf(stdout, "Reference: %s\n", reference)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unknown checks command %q\n", args[0])
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		profileFlag       = fs.String("profile", "", "profile: nist, cnsa2, ai-resilience, auth-2029 or all")
		checksFlag        = fs.String("checks", "", "comma-separated check IDs")
		excludeFlag       = fs.String("exclude-checks", "", "comma-separated check IDs to exclude")
		formatFlag        = fs.String("format", "text", "output format: text, json, sarif or markdown")
		outputFlag        = fs.String("output", "-", "output file, or - for stdout")
		failOnFlag        = fs.String("fail-on", "", "fail at severity: info, low, medium, high, critical or none")
		baselineFlag      = fs.String("baseline", "", "baseline file to suppress known findings")
		writeBaselineFlag = fs.String("write-baseline", "", "write current findings as a baseline file")
		configFlag        = fs.String("config", "", "config file (default: rodelacheck.yaml in the scan root)")
		allFlag           = fs.Bool("all", false, "include untracked files in Git working-tree mode")
		revFlag           = fs.String("rev", "", "scan a Git revision without checkout")
		diffFlag          = fs.String("diff", "", "scan changed files in a Git diff base...head")
		workersFlag       = fs.Int("workers", runtime.NumCPU(), "number of scan workers")
	)
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: rodelacheck scan [path] [options]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(normalizeScanArgs(args)); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "error: scan accepts at most one path")
		return 2
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	format := strings.ToLower(*formatFlag)
	switch format {
	case "text", "json", "sarif", "markdown":
	default:
		fmt.Fprintf(stderr, "error: unknown format %q (want text, json, sarif or markdown)\n", *formatFlag)
		return 2
	}

	configPath := *configFlag
	if configPath == "" {
		candidate := filepath.Join(absRoot, "rodelacheck.yaml")
		if fileExists(candidate) {
			configPath = candidate
		}
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	profile := "nist"
	if cfg.Profile != "" {
		profile = cfg.Profile
	}
	if flagWasSet(fs, "profile") {
		profile = *profileFlag
	}
	failOn := "high"
	if cfg.FailOn != "" {
		failOn = cfg.FailOn
	}
	if flagWasSet(fs, "fail-on") {
		failOn = *failOnFlag
	}
	threshold, err := parseFailOn(failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	include := cfg.Checks
	if flagWasSet(fs, "checks") {
		include = splitList(*checksFlag)
	}
	exclude := cfg.Exclude
	if flagWasSet(fs, "exclude-checks") {
		exclude = splitList(*excludeFlag)
	}
	severityOverrides, err := cfg.ParsedSeverityOverrides()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if *revFlag != "" && *diffFlag != "" {
		fmt.Fprintln(stderr, "error: --rev and --diff are mutually exclusive")
		return 2
	}
	if (*revFlag != "" || *diffFlag != "") && *allFlag {
		fmt.Fprintln(stderr, "error: --all only applies to working-tree scans")
		return 2
	}

	registry, err := all.NewRegistry()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	for id := range severityOverrides {
		if _, ok := registry.Get(id); !ok {
			fmt.Fprintf(stderr, "error: unknown check ID %q in severity_overrides\n", id)
			return 2
		}
	}
	for _, id := range exclude {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := registry.Get(id); !ok {
			fmt.Fprintf(stderr, "error: unknown check ID %q in exclude\n", id)
			return 2
		}
	}
	selected, err := registry.Select(profile, include, exclude)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	src, err := buildSource(absRoot, *revFlag, *diffFlag, *allFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	defer src.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	result, err := engine.Run(ctx, engine.Options{
		Source:            src,
		Checks:            selected,
		Ignore:            cfg.Ignore,
		SeverityOverrides: severityOverrides,
		Workers:           *workersFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if *writeBaselineFlag != "" {
		if err := baseline.Save(*writeBaselineFlag, result.Findings); err != nil {
			fmt.Fprintf(stderr, "error: write baseline: %v\n", err)
			return 2
		}
	}
	hidden := 0
	if *baselineFlag != "" {
		b, err := baseline.Load(*baselineFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: load baseline: %v\n", err)
			return 2
		}
		result.Findings, hidden = baseline.Filter(result.Findings, b)
	}

	rep := report.New(result, profile, root, version.Version)
	rep.Summary.Baselined = hidden
	for _, c := range selected {
		rep.Rules = append(rep.Rules, c.Meta())
	}

	var output io.Writer = stdout
	if *outputFlag != "-" {
		file, err := os.Create(*outputFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		defer file.Close()
		output = file
	}
	switch format {
	case "text":
		err = report.WriteText(output, rep)
	case "json":
		err = report.WriteJSON(output, rep)
	case "sarif":
		err = report.WriteSARIF(output, rep)
	case "markdown":
		err = report.WriteMarkdown(output, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: write report: %v\n", err)
		return 2
	}
	if len(result.Errors) > 0 {
		return 2
	}
	if threshold == nil {
		return 0
	}
	for _, finding := range result.Findings {
		if finding.Severity.Rank() >= threshold.Rank() {
			return 1
		}
	}
	return 0
}

func buildSource(root, rev, diff string, all bool) (source.Source, error) {
	if rev != "" {
		if !source.GitAvailable() {
			return nil, fmt.Errorf("git is not available for --rev")
		}
		return source.NewGitRev(root, rev)
	}
	if diff != "" {
		if !source.GitAvailable() {
			return nil, fmt.Errorf("git is not available for --diff")
		}
		base, head, triple, err := parseDiff(diff)
		if err != nil {
			return nil, err
		}
		return source.NewGitDiff(root, base, head, triple)
	}
	if source.IsGitRepo(root) {
		return source.NewGitWorktree(root, all)
	}
	return source.NewDir(root)
}

func parseDiff(value string) (string, string, bool, error) {
	for _, separator := range []string{"...", ".."} {
		parts := strings.SplitN(value, separator, 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return parts[0], parts[1], separator == "...", nil
		}
	}
	return "", "", false, fmt.Errorf("invalid --diff %q (want base...head)", value)
}

func parseFailOn(value string) (*check.Severity, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "" {
		return nil, nil
	}
	severity, err := check.ParseSeverity(value)
	if err != nil {
		return nil, fmt.Errorf("invalid --fail-on: %w", err)
	}
	return &severity, nil
}

func splitList(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func normalizeScanArgs(args []string) []string {
	boolFlags := map[string]bool{
		"all":  true,
		"help": true,
		"h":    true,
	}
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			flags = append(flags, "--")
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if idx := strings.IndexByte(name, '='); idx >= 0 {
				name = name[:idx]
			}
			if !boolFlags[name] && !strings.Contains(arg, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}
