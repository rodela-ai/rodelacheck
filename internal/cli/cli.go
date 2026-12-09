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

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/baseline"
	"github.com/rodela-ai/rodelacheck/internal/config"
	"github.com/rodela-ai/rodelacheck/internal/datastore"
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
	case "algorithms":
		return runAlgorithms(args[1:], stdout, stderr)
	case "db":
		return runDB(args[1:], stdout, stderr)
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
	fmt.Fprint(w, `rodelacheck: algorithm-centric post-quantum readiness scanner

Usage:
  rodelacheck scan [path] [options]
  rodelacheck algorithms list
  rodelacheck algorithms explain <id>
  rodelacheck db info
  rodelacheck db verify
  rodelacheck db update [--url URL] [--sha256 HEX]
  rodelacheck version

Output formats:
  text, json, sarif, markdown (md), pdf, cbom

Examples:
  rodelacheck scan . --format text --color always
  rodelacheck scan . --format json --output report.json
  rodelacheck scan . --format markdown --output report.md
  rodelacheck scan . --format pdf --output report.pdf

Run "rodelacheck scan --help" for scan options.
`)
}

func runAlgorithms(args []string, stdout, stderr io.Writer) int {
	catalog, _, err := loadData("")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: rodelacheck algorithms list|explain <id>")
		return 2
	}
	switch args[0] {
	case "list":
		w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tFAMILY\tSTATUS\tNAME")
		for _, algorithmInfo := range catalog.All() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", algorithmInfo.ID, algorithmInfo.Family, algorithmInfo.Status, algorithmInfo.Name)
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		return 0
	case "explain":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: rodelacheck algorithms explain <id>")
			return 2
		}
		algorithmInfo, ok := catalog.ByID(args[1])
		if !ok {
			fmt.Fprintf(stderr, "error: unknown algorithm %q\n", args[1])
			return 2
		}
		fmt.Fprintf(stdout, "ID: %s\n", algorithmInfo.ID)
		fmt.Fprintf(stdout, "Name: %s\n", algorithmInfo.Name)
		fmt.Fprintf(stdout, "Family: %s\n", algorithmInfo.Family)
		fmt.Fprintf(stdout, "Status: %s\n", algorithmInfo.Status)
		if len(algorithmInfo.Aliases) > 0 {
			fmt.Fprintf(stdout, "Aliases: %s\n", strings.Join(algorithmInfo.Aliases, ", "))
		}
		if len(algorithmInfo.Standards) > 0 {
			fmt.Fprintf(stdout, "Standards: %s\n", strings.Join(algorithmInfo.Standards, ", "))
		}
		if algorithmInfo.Notes != "" {
			fmt.Fprintf(stdout, "Notes: %s\n", algorithmInfo.Notes)
		}
		for _, reference := range algorithmInfo.References {
			fmt.Fprintf(stdout, "Reference: %s\n", reference)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unknown algorithms command %q\n", args[0])
		return 2
	}
}

func runDB(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "update" {
		fs := flag.NewFlagSet("db update", flag.ContinueOnError)
		fs.SetOutput(stderr)
		url := fs.String("url", datastore.DefaultURL, "data archive URL or local file")
		sha := fs.String("sha256", "", "expected SHA256 of the data archive")
		if err := fs.Parse(args[1:]); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		store, err := datastore.Update(*url, *sha)
		if err != nil {
			fmt.Fprintf(stderr, "error: update data: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "data updated: version %s, source %s\n", store.Version, store.Dir)
		return 0
	}

	explicit := ""
	if len(args) > 0 {
		switch args[0] {
		case "info", "verify":
		default:
			fmt.Fprintf(stderr, "unknown db command %q\n", args[0])
			return 2
		}
	}
	for i := 1; i < len(args); i++ {
		if args[i] == "--data" && i+1 < len(args) {
			explicit = args[i+1]
			i++
		}
	}
	store, err := openData(explicit)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	catalog, patterns, err := loadStore(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if len(args) == 0 || args[0] == "info" {
		manifest, _ := datastore.Info(store)
		fmt.Fprintf(stdout, "source: %s\n", store.Source)
		fmt.Fprintf(stdout, "data version: %s\n", store.Version)
		fmt.Fprintf(stdout, "catalog version: %d\n", catalog.Version)
		fmt.Fprintf(stdout, "catalog updated: %s\n", catalog.Updated)
		fmt.Fprintf(stdout, "algorithms: %d\n", len(catalog.All()))
		fmt.Fprintf(stdout, "patterns: %d\n", len(patterns.IDs()))
		fmt.Fprintf(stdout, "manifest files: %d\n", len(manifest.Files))
		if status := datastore.CacheStatus(); status != "empty" {
			fmt.Fprintf(stdout, "cache: %s\n", status)
		}
		return 0
	}
	if args[0] == "verify" {
		manifest, err := datastore.Verify(store)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "data verified: version %s, %d files, %d algorithms, %d patterns\n", manifest.Version, len(manifest.Files), len(catalog.All()), len(patterns.IDs()))
		return 0
	}
	fmt.Fprintf(stderr, "unknown db command %q\n", args[0])
	return 2
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		profileFlag         = fs.String("profile", "", "report profile label (default: nist)")
		formatFlag          = fs.String("format", "text", "output format: text, json, sarif, markdown (md), pdf or cbom")
		colorFlag           = fs.String("color", "auto", "color output: auto, always or never")
		outputFlag          = fs.String("output", "-", "output file, or - for stdout")
		failOnFlag          = fs.String("fail-on", "", "fail policy: none, classical, hybrid, pqc, unknown or a minimum level 0-3")
		baselineFlag        = fs.String("baseline", "", "baseline file to suppress known occurrences")
		writeBaselineFlag   = fs.String("write-baseline", "", "write current occurrences as a baseline file")
		configFlag          = fs.String("config", "", "config file (default: rodelacheck.yaml in the scan root)")
		dataFlag            = fs.String("data", "", "catalog directory with MANIFEST.yaml, VERSION and algorithms.yaml")
		excludeAlgoFlag     = fs.String("exclude-algorithms", "", "comma-separated algorithm IDs to exclude")
		allFlag             = fs.Bool("all", false, "include untracked files in Git working-tree mode")
		revFlag             = fs.String("rev", "", "scan a Git revision without checkout")
		diffFlag            = fs.String("diff", "", "scan changed files in a Git diff base...head")
		workersFlag         = fs.Int("workers", runtime.NumCPU(), "number of scan workers")
		includeDeclaredFlag = fs.Bool("include-declared", false, "include text and prompt mentions as declared evidence")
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
	if format == "md" {
		format = "markdown"
	}
	switch format {
	case "text", "json", "sarif", "markdown", "pdf", "cbom":
	default:
		fmt.Fprintf(stderr, "error: unknown format %q (want text, json, sarif, markdown, md, pdf or cbom)\n", *formatFlag)
		return 2
	}
	colorMode := strings.ToLower(*colorFlag)
	switch colorMode {
	case "auto", "always", "never":
	default:
		fmt.Fprintf(stderr, "error: unknown color mode %q (want auto, always or never)\n", *colorFlag)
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
	failOn := "classical"
	if cfg.FailOn != "" {
		failOn = cfg.FailOn
	}
	if flagWasSet(fs, "fail-on") {
		failOn = *failOnFlag
	}
	policy, err := parseFailOn(failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	includeDeclared := cfg.IncludeDeclared
	if flagWasSet(fs, "include-declared") {
		includeDeclared = *includeDeclaredFlag
	}
	exclude := append([]string(nil), cfg.ExcludeAlgorithms...)
	if flagWasSet(fs, "exclude-algorithms") {
		exclude = splitList(*excludeAlgoFlag)
	}
	if *revFlag != "" && *diffFlag != "" {
		fmt.Fprintln(stderr, "error: --rev and --diff are mutually exclusive")
		return 2
	}
	if (*revFlag != "" || *diffFlag != "") && *allFlag {
		fmt.Fprintln(stderr, "error: --all only applies to working-tree scans")
		return 2
	}

	catalog, patterns, err := loadData(*dataFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	excluded := make(map[string]bool, len(exclude))
	for _, id := range exclude {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := catalog.ByID(id); !ok {
			fmt.Fprintf(stderr, "error: unknown algorithm ID %q in exclude_algorithms\n", id)
			return 2
		}
		excluded[id] = true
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
		Source:          src,
		Catalog:         catalog,
		Patterns:        patterns,
		Ignore:          cfg.Ignore,
		IncludeDeclared: includeDeclared,
		Workers:         *workersFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	result.Occurrences = filterExcluded(result.Occurrences, excluded)
	result.Verdict = algorithm.Evaluate(result.Occurrences)

	if *writeBaselineFlag != "" {
		if err := baseline.Save(*writeBaselineFlag, result.Occurrences); err != nil {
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
		result.Occurrences, hidden = baseline.Filter(result.Occurrences, b)
	}
	result.Verdict = algorithm.Evaluate(result.Occurrences)

	rep := report.New(result, profile, absRoot, version.Version)
	rep.Baselined = hidden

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
	useColor := colorMode == "always"
	if colorMode == "auto" {
		useColor = *outputFlag == "-" && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	}
	switch format {
	case "text":
		err = report.WriteTextOptions(output, rep, report.TextOptions{Color: useColor})
	case "json":
		err = report.WriteJSON(output, rep)
	case "sarif":
		err = report.WriteSARIF(output, rep)
	case "markdown":
		err = report.WriteMarkdown(output, rep)
	case "pdf":
		err = report.WritePDF(output, rep)
	case "cbom":
		err = report.WriteCBOM(output, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: write report: %v\n", err)
		return 2
	}
	if len(result.Errors) > 0 {
		return 2
	}
	if shouldFail(policy, result) {
		return 1
	}
	return 0
}

func openData(explicit string) (datastore.Store, error) {
	store, err := datastore.Open(explicit)
	if err != nil {
		return datastore.Store{}, err
	}
	if _, err := datastore.Verify(store); err != nil {
		return datastore.Store{}, err
	}
	return store, nil
}

func loadStore(store datastore.Store) (*algorithm.Catalog, *algorithm.PatternSet, error) {
	catalog, err := algorithm.LoadCatalogFS(store.FS, "algorithms.yaml")
	if err != nil {
		return nil, nil, err
	}
	patterns, err := algorithm.LoadPatternsFS(data.FS, "patterns", catalog)
	if err != nil {
		return nil, nil, err
	}
	return catalog, patterns, nil
}

func loadData(dir string) (*algorithm.Catalog, *algorithm.PatternSet, error) {
	store, err := openData(dir)
	if err != nil {
		return nil, nil, err
	}
	return loadStore(store)
}

type failPolicy struct {
	none      bool
	minLevel  int
	level     bool
	classical bool
	hybrid    bool
	pqc       bool
	unknown   bool
}

func parseFailOn(value string) (failPolicy, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "none" {
		return failPolicy{none: true}, nil
	}
	switch value {
	case "classical":
		return failPolicy{classical: true}, nil
	case "hybrid":
		return failPolicy{hybrid: true}, nil
	case "pqc":
		return failPolicy{pqc: true}, nil
	case "unknown":
		return failPolicy{unknown: true}, nil
	}
	if len(value) == 1 && value[0] >= '0' && value[0] <= '3' {
		return failPolicy{level: true, minLevel: int(value[0] - '0')}, nil
	}
	return failPolicy{}, fmt.Errorf("invalid --fail-on %q (want none, classical, hybrid, pqc, unknown or 0-3)", value)
}

func shouldFail(policy failPolicy, result engine.Result) bool {
	if policy.none {
		return false
	}
	if policy.level {
		return !result.Verdict.Known || result.Verdict.Level < policy.minLevel
	}
	for _, occurrence := range result.Occurrences {
		rank := occurrence.Status.RiskRank()
		if policy.classical && rank >= algorithm.StatusClassical.RiskRank() {
			return true
		}
		if policy.hybrid && rank >= algorithm.StatusWeakened.RiskRank() {
			return true
		}
		if policy.pqc && rank >= algorithm.StatusHybrid.RiskRank() {
			return true
		}
		if policy.unknown && occurrence.Status == algorithm.StatusUnknown {
			return true
		}
	}
	return false
}

func filterExcluded(occurrences []algorithm.Occurrence, excluded map[string]bool) []algorithm.Occurrence {
	if len(excluded) == 0 {
		return occurrences
	}
	out := make([]algorithm.Occurrence, 0, len(occurrences))
	for _, occurrence := range occurrences {
		if excluded[occurrence.AlgorithmID] {
			continue
		}
		out = append(out, occurrence)
	}
	return out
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

func isTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func normalizeScanArgs(args []string) []string {
	boolFlags := map[string]bool{
		"all":              true,
		"include-declared": true,
		"help":             true,
		"h":                true,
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
			if !boolFlags[name] && i+1 < len(args) && (args[i+1] == "-" || !strings.HasPrefix(args[i+1], "-")) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}
