package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/source"
	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func loadData(t *testing.T) (*algorithm.Catalog, *algorithm.PatternSet) {
	t.Helper()
	catalog, err := algorithm.LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	patterns, err := algorithm.LoadPatternsFS(data.FS, "patterns", catalog)
	if err != nil {
		t.Fatal(err)
	}
	return catalog, patterns
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEngineScansCodeAndOptionalDeclaredText(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n\nimport \"crypto/rsa\"\n")
	writeFile(t, dir, "README.md", "The service uses RSA.\n")
	catalog, patterns := loadData(t)
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	result, err := Run(context.Background(), Options{Source: src, Catalog: catalog, Patterns: patterns})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Occurrences) != 1 {
		t.Fatalf("declared text must be skipped by default: %+v", result.Occurrences)
	}
	result, err = Run(context.Background(), Options{Source: src, Catalog: catalog, Patterns: patterns, IncludeDeclared: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Occurrences) != 2 {
		t.Fatalf("expected code and declared text: %+v", result.Occurrences)
	}
	if result.Verdict.Level != 0 {
		t.Fatalf("unexpected verdict: %+v", result.Verdict)
	}
}

func TestEngineDoesNotReportDependencyVersions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/demo\n\ngo 1.21\n")
	writeFile(t, dir, "package.json", `{"engines":{"node":">=18"}}`)
	catalog, patterns := loadData(t)
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	result, err := Run(context.Background(), Options{Source: src, Catalog: catalog, Patterns: patterns})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Occurrences) != 0 {
		t.Fatalf("dependency versions must not become algorithm findings: %+v", result.Occurrences)
	}
}

func TestEngineSkipsBinaryAndSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "binary.bin"), []byte{0, 1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package main\nimport \"crypto/rsa\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(dir, "secret.go")); err != nil {
		t.Fatal(err)
	}
	catalog, patterns := loadData(t)
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	result, err := Run(context.Background(), Options{Source: src, Catalog: catalog, Patterns: patterns})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Occurrences) != 0 {
		t.Fatalf("symlink or binary produced occurrences: %+v", result.Occurrences)
	}
}

func TestEngineDoesNotExecuteRepositoryCode(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "executed")
	writeFile(t, dir, "scan.sh", "#!/bin/sh\ntouch "+marker+"\n")
	catalog, patterns := loadData(t)
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := Run(context.Background(), Options{Source: src, Catalog: catalog, Patterns: patterns}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("repository code was executed")
	}
}
