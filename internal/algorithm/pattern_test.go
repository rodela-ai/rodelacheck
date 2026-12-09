package algorithm

import (
	"testing"
	"testing/fstest"

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func TestPatternsLoadData(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	patterns, err := LoadPatternsFS(data.FS, "patterns", catalog)
	if err != nil {
		t.Fatal(err)
	}
	if len(patterns.IDs()) < 20 {
		t.Fatalf("patterns has %d entries, want at least 20", len(patterns.IDs()))
	}
	if len(patterns.Select(KindCode, "main.go")) == 0 {
		t.Fatal("expected code patterns for main.go")
	}
	if len(patterns.Select(KindConfig, "nginx.conf")) == 0 {
		t.Fatal("expected config patterns for nginx.conf")
	}
	if len(patterns.Select(KindText, "README.md")) == 0 {
		t.Fatal("expected text patterns for README.md")
	}
}

func TestPatternsRejectUnknownAlgorithm(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"patterns/bad.yaml": &fstest.MapFile{Data: []byte(`
version: 1
patterns:
  - id: bad
    artifact: code
    globs: ["*.go"]
    regex: 'RSA'
    algorithm: not-real
    context: code
    confidence: high
`)},
	}
	if _, err := LoadPatternsFS(fsys, "patterns", catalog); err == nil {
		t.Fatal("expected unknown algorithm error")
	}
}

func TestPatternsRejectInvalidRegex(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"patterns/bad.yaml": &fstest.MapFile{Data: []byte(`
version: 1
patterns:
  - id: bad
    artifact: code
    globs: ["*.go"]
    regex: '(unclosed'
    algorithm: rsa
    context: code
    confidence: high
`)},
	}
	if _, err := LoadPatternsFS(fsys, "patterns", catalog); err == nil {
		t.Fatal("expected invalid regex error")
	}
}

func TestPatternsSelectByKindAndGlob(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	patterns, err := LoadPatternsFS(data.FS, "patterns", catalog)
	if err != nil {
		t.Fatal(err)
	}
	code := patterns.Select(KindCode, "src/main.rs")
	if len(code) == 0 {
		t.Fatal("expected code pattern for main.rs")
	}
	for _, pattern := range patterns.Select(KindCode, "README.md") {
		if pattern.Artifact != KindCode {
			t.Fatalf("unexpected artifact %q", pattern.Artifact)
		}
	}
}
