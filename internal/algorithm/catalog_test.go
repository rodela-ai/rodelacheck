package algorithm

import (
	"strings"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func TestCatalogLoadsTestdata(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.All()) < 30 {
		t.Fatalf("catalog has %d algorithms, want at least 30", len(catalog.All()))
	}
	rsa, ok := catalog.Lookup("RSA")
	if !ok || rsa.ID != "rsa" || rsa.Status != StatusQuantumBroken {
		t.Fatalf("unexpected RSA lookup: %+v %v", rsa, ok)
	}
	mlkem, ok := catalog.Lookup("ML-KEM-768")
	if !ok || mlkem.Status != StatusPQC {
		t.Fatalf("unexpected ML-KEM lookup: %+v %v", mlkem, ok)
	}
}

func TestCatalogUnknownReturnsFalse(t *testing.T) {
	catalog, err := LoadCatalogFS(testdata.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Lookup("not-a-real-algorithm"); ok {
		t.Fatal("unknown alias must not resolve")
	}
}

func TestCatalogRejectsDuplicateAlias(t *testing.T) {
	input := `
version: 1
updated: "2026-12-09"
algorithms:
  - id: one
    name: One
    family: signature
    status: pqc
    aliases: [shared]
    references: [https://example.com/one]
  - id: two
    name: Two
    family: signature
    status: pqc
    aliases: [SHARED]
    references: [https://example.com/two]
`
	if _, err := LoadCatalog(strings.NewReader(input)); err == nil {
		t.Fatal("expected duplicate alias error")
	}
}

func TestCatalogRejectsInvalidStatus(t *testing.T) {
	input := `
version: 1
algorithms:
  - id: bad
    name: Bad
    family: signature
    status: made-up
    references: [https://example.com]
`
	if _, err := LoadCatalog(strings.NewReader(input)); err == nil {
		t.Fatal("expected invalid status error")
	}
}
