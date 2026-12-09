package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

const Version = 2

type Baseline struct {
	Version      int      `json:"version"`
	Fingerprints []string `json:"fingerprints"`
}

func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Version != Version {
		return nil, fmt.Errorf("%s: unsupported baseline version %d", path, b.Version)
	}
	return &b, nil
}

func Save(path string, occurrences []algorithm.Occurrence) error {
	b := New(occurrences)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func New(occurrences []algorithm.Occurrence) Baseline {
	seen := make(map[string]struct{}, len(occurrences))
	for _, occurrence := range occurrences {
		seen[Fingerprint(occurrence)] = struct{}{}
	}
	fingerprints := make([]string, 0, len(seen))
	for fingerprint := range seen {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	return Baseline{Version: Version, Fingerprints: fingerprints}
}

func Fingerprint(occurrence algorithm.Occurrence) string {
	sum := sha256.Sum256([]byte(occurrence.AlgorithmID + "|" + occurrence.Path + "|" + strconv.Itoa(occurrence.Line) + "|" + normalize(occurrence.Evidence)))
	return hex.EncodeToString(sum[:])
}

func Filter(occurrences []algorithm.Occurrence, b *Baseline) ([]algorithm.Occurrence, int) {
	if b == nil || len(b.Fingerprints) == 0 {
		return occurrences, 0
	}
	known := make(map[string]struct{}, len(b.Fingerprints))
	for _, fingerprint := range b.Fingerprints {
		known[fingerprint] = struct{}{}
	}
	out := make([]algorithm.Occurrence, 0, len(occurrences))
	hidden := 0
	for _, occurrence := range occurrences {
		if _, ok := known[Fingerprint(occurrence)]; ok {
			hidden++
			continue
		}
		out = append(out, occurrence)
	}
	return out, hidden
}

func normalize(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
}

var ErrNotFound = errors.New("baseline not found")
