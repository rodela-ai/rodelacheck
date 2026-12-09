package engine

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/extract"
	"github.com/rodela-ai/rodelacheck/internal/source"
)

type Options struct {
	Source          source.Source
	Catalog         *algorithm.Catalog
	Patterns        *algorithm.PatternSet
	Ignore          []string
	IncludeDeclared bool
	Workers         int
	MaxFileSize     int64
}

type Result struct {
	Occurrences   []algorithm.Occurrence
	Verdict       algorithm.Verdict
	Coverage      algorithm.Coverage
	FilesListed   int
	FilesScanned  int
	FilesSkipped  int
	Errors        []string
	Warnings      []string
	Commit        string
	CommitSubject string
}

type job struct {
	ref  source.FileRef
	kind algorithm.Kind
}

type workerResult struct {
	occurrences []algorithm.Occurrence
	scanned     int
	skipped     int
	kind        algorithm.Kind
	errors      []string
	warnings    []string
	notEval     string
}

const defaultMaxFileSize = 4 << 20

func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.Source == nil {
		return Result{}, fmt.Errorf("engine: no source")
	}
	if opts.Catalog == nil {
		return Result{}, fmt.Errorf("engine: no catalog")
	}
	if opts.Patterns == nil {
		return Result{}, fmt.Errorf("engine: no patterns")
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = defaultMaxFileSize
	}
	ignore, err := check.NewGlobSet(opts.Ignore)
	if err != nil {
		return Result{}, err
	}
	extractor := extract.NewPatternExtractor(opts.Catalog, opts.Patterns)
	refs, err := opts.Source.List(ctx)
	if err != nil {
		return Result{}, err
	}
	result := Result{FilesListed: len(refs)}
	if revisioned, ok := opts.Source.(source.Revisioned); ok {
		result.Commit, result.CommitSubject = revisioned.Revision()
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > 32 {
		workers = 32
	}
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan job, workers*2)
	results := make(chan workerResult, workers*2)
	var skipped int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				results <- runJob(ctx, opts, extractor, item)
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ref := range refs {
			if err := ctx.Err(); err != nil {
				return
			}
			if len(opts.Ignore) > 0 && ignore.Match(ref.Path) {
				atomic.AddInt64(&skipped, 1)
				continue
			}
			kind := extract.KindForPath(ref.Path)
			if kind == "" {
				atomic.AddInt64(&skipped, 1)
				continue
			}
			if kind == algorithm.KindText && !opts.IncludeDeclared {
				atomic.AddInt64(&skipped, 1)
				continue
			}
			select {
			case jobs <- job{ref: ref, kind: kind}:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	kinds := make(map[algorithm.Kind]bool)
	notEvaluated := make(map[string]bool)
	for worker := range results {
		result.Occurrences = append(result.Occurrences, worker.occurrences...)
		result.FilesScanned += worker.scanned
		result.FilesSkipped += worker.skipped
		result.Errors = append(result.Errors, worker.errors...)
		result.Warnings = append(result.Warnings, worker.warnings...)
		if worker.kind != "" {
			kinds[worker.kind] = true
		}
		if worker.notEval != "" {
			notEvaluated[worker.notEval] = true
		}
	}
	result.FilesSkipped += int(atomic.LoadInt64(&skipped))
	algorithm.SortOccurrences(result.Occurrences)
	if result.Commit != "" {
		for i := range result.Occurrences {
			result.Occurrences[i].Commit = result.Commit
			result.Occurrences[i].CommitSubject = result.CommitSubject
		}
	}
	result.Verdict = algorithm.Evaluate(result.Occurrences)
	sort.Strings(result.Errors)
	sort.Strings(result.Warnings)
	result.Coverage = algorithm.Coverage{
		FilesScanned: result.FilesScanned,
		FilesSkipped: result.FilesSkipped,
	}
	for kind := range kinds {
		result.Coverage.Kinds = append(result.Coverage.Kinds, string(kind))
	}
	sort.Strings(result.Coverage.Kinds)
	for reason := range notEvaluated {
		result.Coverage.NotEvaluated = append(result.Coverage.NotEvaluated, reason)
	}
	if !opts.IncludeDeclared {
		result.Coverage.NotEvaluated = append(result.Coverage.NotEvaluated, "declared text and prompts (disabled)")
	}
	sort.Strings(result.Coverage.NotEvaluated)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}

func runJob(ctx context.Context, opts Options, extractor *extract.PatternExtractor, item job) workerResult {
	var out workerResult
	out.kind = item.kind
	if err := ctx.Err(); err != nil {
		return out
	}
	if item.ref.Size > opts.MaxFileSize {
		out.skipped++
		out.warnings = append(out.warnings, fmt.Sprintf("%s: file larger than %d bytes, skipped", item.ref.Path, opts.MaxFileSize))
		return out
	}
	data, err := opts.Source.Read(ctx, item.ref.Path)
	if err != nil {
		out.errors = append(out.errors, fmt.Sprintf("%s: %v", item.ref.Path, err))
		return out
	}
	if int64(len(data)) > opts.MaxFileSize {
		out.skipped++
		out.warnings = append(out.warnings, fmt.Sprintf("%s: file larger than %d bytes, skipped", item.ref.Path, opts.MaxFileSize))
		return out
	}
	if isBinary(data) {
		out.skipped++
		out.notEval = "binary files"
		return out
	}
	out.scanned++
	occurrences, err := extractor.Extract(ctx, extract.Input{Path: item.ref.Path, Content: data, Kind: item.kind})
	if err != nil {
		out.errors = append(out.errors, fmt.Sprintf("%s: %v", item.ref.Path, err))
		return out
	}
	out.occurrences = occurrences
	return out
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}
