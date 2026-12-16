package extract

import (
	"context"
	"testing"

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func loadPatterns(t *testing.T) (*algorithm.Catalog, *algorithm.PatternSet) {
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

func TestKindForPath(t *testing.T) {
	cases := map[string]algorithm.Kind{
		"src/main.rs":     algorithm.KindCode,
		"nginx.conf":      algorithm.KindConfig,
		"openapi.yaml":    algorithm.KindGateway,
		"README.md":       algorithm.KindText,
		"authorized_keys": algorithm.KindConfig,
	}
	for path, want := range cases {
		if got := KindForPath(path); got != want {
			t.Errorf("KindForPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestExtractRSAFromGo(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "main.go",
		Kind:    algorithm.KindCode,
		Content: []byte("package main\n\nimport \"crypto/rsa\"\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].AlgorithmID != "rsa" || occurrences[0].EvidenceKind != algorithm.EvidenceDirect {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestCompositeSSHSuppressesComponentMatches(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "main.go",
		Kind:    algorithm.KindCode,
		Content: []byte("const alg = \"ssh-mldsa44-ed25519 ssh-mldsa44-ed25519\"\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].AlgorithmID != "mldsa44-ed25519" {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestExtractCompositeFromSSHDConfig(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "sshd_config",
		Kind:    algorithm.KindConfig,
		Content: []byte("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].AlgorithmID != "mldsa44-ed25519" {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestExtractTLS12FromConfig(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "nginx.conf",
		Kind:    algorithm.KindConfig,
		Content: []byte("ssl_protocols TLSv1.2;\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].AlgorithmID != "tls-1.2" {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestExtractJWTFromGateway(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "openapi.yaml",
		Kind:    algorithm.KindGateway,
		Content: []byte("{\"alg\": \"RS256\"}\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].AlgorithmID != "rsa" {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestExtractTextIsDeclared(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "README.md",
		Kind:    algorithm.KindText,
		Content: []byte("The service uses RSA today.\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 1 || occurrences[0].EvidenceKind != algorithm.EvidenceDeclared {
		t.Fatalf("unexpected occurrences: %+v", occurrences)
	}
}

func TestExtractGenericGroupsDoesNotMatch(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "dependabot.yml",
		Kind:    algorithm.KindConfig,
		Content: []byte("groups:\n  - dependency-name: \"*\"\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 0 {
		t.Fatalf("generic groups must not match: %+v", occurrences)
	}
}

func TestExtractIgnoresCodeComments(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "main.go",
		Kind:    algorithm.KindCode,
		Content: []byte("// rsa.GenerateKey is only an example\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(occurrences) != 0 {
		t.Fatalf("comment produced an occurrence: %+v", occurrences)
	}
}

func TestExtractSSHHybrids(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	occurrences, err := extractor.Extract(context.Background(), Input{
		Path:    "sshd_config",
		Kind:    algorithm.KindConfig,
		Content: []byte("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, occurrence := range occurrences {
		seen[occurrence.AlgorithmID] = true
	}
	if !seen["x25519mlkem768"] || !seen["sntrup761x25519"] {
		t.Fatalf("expected both SSH hybrids: %+v", occurrences)
	}
}
