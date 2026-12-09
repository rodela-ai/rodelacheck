package engine

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/source"
)

type Options struct {
	Source            source.Source
	Checks            []check.Check
	Ignore            []string
	SeverityOverrides map[string]check.Severity
	Workers           int
	MaxFileSize       int64
}

type Result struct {
	Findings     []check.Finding
	FilesListed  int
	FilesScanned int
	FilesSkipped int
	Errors       []string
	Warnings     []string
}

type scheduled struct {
	check check.Check
	meta  check.Metadata
	globs *check.GlobSet
}

type job struct {
	ref    source.FileRef
	checks []*scheduled
}

type workerResult struct {
	findings []check.Finding
	scanned  int
	skipped  int
	errors   []string
	warnings []string
}

const defaultMaxFileSize = 4 << 20

func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.Source == nil {
		return Result{}, fmt.Errorf("engine: no source")
	}
	if len(opts.Checks) == 0 {
		return Result{}, fmt.Errorf("engine: no checks")
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = defaultMaxFileSize
	}
	ignore, err := check.NewGlobSet(opts.Ignore)
	if err != nil {
		return Result{}, err
	}
	scheduledChecks, err := buildSchedule(opts.Checks)
	if err != nil {
		return Result{}, err
	}
	refs, err := opts.Source.List(ctx)
	if err != nil {
		return Result{}, err
	}
	result := Result{FilesListed: len(refs)}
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
				results <- runJob(ctx, opts, item)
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
			applicable := applicableChecks(scheduledChecks, ref.Path)
			if len(applicable) == 0 {
				atomic.AddInt64(&skipped, 1)
				continue
			}
			select {
			case jobs <- job{ref: ref, checks: applicable}:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	for worker := range results {
		result.Findings = append(result.Findings, worker.findings...)
		result.FilesScanned += worker.scanned
		result.FilesSkipped += worker.skipped
		result.Errors = append(result.Errors, worker.errors...)
		result.Warnings = append(result.Warnings, worker.warnings...)
	}
	result.FilesSkipped += int(atomic.LoadInt64(&skipped))
	check.SortFindings(result.Findings)
	sort.Strings(result.Errors)
	sort.Strings(result.Warnings)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}

func buildSchedule(checks []check.Check) ([]*scheduled, error) {
	out := make([]*scheduled, 0, len(checks))
	for _, c := range checks {
		meta := c.Meta()
		globs, err := check.NewGlobSet(meta.Globs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", meta.ID, err)
		}
		out = append(out, &scheduled{check: c, meta: meta, globs: globs})
	}
	return out, nil
}

func applicableChecks(checks []*scheduled, path string) []*scheduled {
	var out []*scheduled
	for _, c := range checks {
		if c.globs.Match(path) {
			out = append(out, c)
		}
	}
	return out
}

func runJob(ctx context.Context, opts Options, item job) workerResult {
	var out workerResult
	if err := ctx.Err(); err != nil {
		return out
	}
	if item.ref.Size > opts.MaxFileSize {
		out.skipped++
		out.warnings = append(out.warnings, fmt.Sprintf("%s: archivo mayor de %d bytes, omitido", item.ref.Path, opts.MaxFileSize))
		return out
	}
	data, err := opts.Source.Read(ctx, item.ref.Path)
	if err != nil {
		out.errors = append(out.errors, fmt.Sprintf("%s: %v", item.ref.Path, err))
		return out
	}
	if int64(len(data)) > opts.MaxFileSize {
		out.skipped++
		out.warnings = append(out.warnings, fmt.Sprintf("%s: archivo mayor de %d bytes, omitido", item.ref.Path, opts.MaxFileSize))
		return out
	}
	out.scanned++
	binary := isBinary(data)
	for _, scheduled := range item.checks {
		if err := ctx.Err(); err != nil {
			return out
		}
		if binary && scheduled.meta.Family != "pki" {
			continue
		}
		findings, err := scheduled.check.Run(ctx, check.Input{Path: item.ref.Path, Content: data})
		if err != nil {
			out.errors = append(out.errors, fmt.Sprintf("%s: %s: %v", item.ref.Path, scheduled.meta.ID, err))
			continue
		}
		for _, finding := range findings {
			if override, ok := opts.SeverityOverrides[finding.CheckID]; ok {
				finding.Severity = override
			}
			out.findings = append(out.findings, finding)
		}
	}
	return out
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}
