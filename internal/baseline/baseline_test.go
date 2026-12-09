package baseline

import (
	"path/filepath"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

func sampleOccurrence() algorithm.Occurrence {
	return algorithm.Occurrence{
		AlgorithmID: "rsa",
		Path:        "main.go",
		Line:        3,
		Evidence:    "rsa.GenerateKey",
	}
}

func TestSaveAndFilter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	occurrences := []algorithm.Occurrence{sampleOccurrence()}
	if err := Save(path, occurrences); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	filtered, hidden := Filter(occurrences, loaded)
	if hidden != 1 || len(filtered) != 0 {
		t.Fatalf("unexpected filter result: hidden=%d filtered=%+v", hidden, filtered)
	}
}

func TestFilterDoesNotSuppressDifferentAlgorithm(t *testing.T) {
	b := New([]algorithm.Occurrence{sampleOccurrence()})
	other := sampleOccurrence()
	other.AlgorithmID = "ecdsa"
	filtered, hidden := Filter([]algorithm.Occurrence{other}, &b)
	if hidden != 0 || len(filtered) != 1 {
		t.Fatalf("unexpected filter result: hidden=%d filtered=%+v", hidden, filtered)
	}
}
